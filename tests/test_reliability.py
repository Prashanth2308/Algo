"""
AlgoSafe — tests/test_reliability.py
Monitoring Reliability and Operational Readiness Test Suite (Phase 2D).

Verifies:
  1. Collector liveness states: waiting, online (<20s), and stale (>20s).
  2. Transaction-safe alert deduplication for collector offline conditions.
  3. Automatic recovery: resuming collection resolves ONLY the collector alert.
  4. Database structural health check via SQLite PRAGMA quick_check.
  5. Corruption detection safety (corrupted database does not crash application).
  6. Data-retention dry-run policy (counts eligible records, zero deletions performed).
  7. Backward-compatible /api/health endpoint with collector telemetry.
  8. Production database safety verification (real DB untouched).
"""

import os
import sys
import tempfile
from datetime import datetime, timezone, timedelta

import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from local_collector.metrics import SystemMetrics
from local_collector.storage import Storage, DEFAULT_DB_PATH
from api.app import create_app


def make_metric(timestamp_str, cpu=20.0):
    return SystemMetrics(
        timestamp=timestamp_str,
        hostname="reliability-node",
        os_info="TestOS-1.0",
        cpu_percent=cpu,
        ram_percent=50.0,
        disk_percent=60.0,
        net_bytes_sent=1024,
        net_bytes_recv=2048,
        net_upload_rate=100.0,
        net_download_rate=200.0,
        uptime_seconds=3600.0,
    )


@pytest.fixture
def temp_storage():
    """Provides an isolated temporary database for reliability testing."""
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_path = tmp.name
    tmp.close()

    storage = Storage(db_path=tmp_path)
    yield storage

    if os.path.exists(tmp_path):
        try:
            os.remove(tmp_path)
        except OSError:
            pass


@pytest.fixture
def temp_app(temp_storage):
    """Provides a Flask test client backed by the temporary database."""
    app = create_app(db_path=temp_storage.db_path)
    app.config["TESTING"] = True
    return app.test_client()


# -----------------------------------------------------------------------------
# 1. Collector Liveness & Heartbeat Tests
# -----------------------------------------------------------------------------

class TestCollectorHeartbeat:
    """Verifies collector heartbeat calculation and timeout detection."""

    def test_liveness_waiting_state(self, temp_storage):
        """When no metrics exist in database, collector status must be 'waiting'."""
        liveness = temp_storage.get_collector_liveness(timeout_seconds=20.0)
        assert liveness["status"] == "waiting"
        assert liveness["last_seen"] is None
        assert liveness["seconds_since_last_seen"] is None
        assert liveness["timeout_threshold_seconds"] == 20.0

    def test_liveness_online_within_20s(self, temp_storage):
        """When metric timestamp is 5s ago, collector status must be 'online'."""
        five_secs_ago = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        temp_storage.save_metric(make_metric(five_secs_ago))

        liveness = temp_storage.get_collector_liveness(timeout_seconds=20.0)
        assert liveness["status"] == "online"
        assert liveness["seconds_since_last_seen"] is not None
        assert liveness["seconds_since_last_seen"] <= 10.0

    def test_liveness_stale_after_20s(self, temp_storage):
        """When metric timestamp is 25s ago (> 20s), collector status must be 'stale'."""
        twenty_five_secs_ago = (datetime.now(timezone.utc) - timedelta(seconds=25)).isoformat()
        temp_storage.save_metric(make_metric(twenty_five_secs_ago))

        liveness = temp_storage.get_collector_liveness(timeout_seconds=20.0)
        assert liveness["status"] == "stale"
        assert liveness["seconds_since_last_seen"] >= 24.0


# -----------------------------------------------------------------------------
# 2. Offline Detection, Deduplication & Recovery
# -----------------------------------------------------------------------------

class TestOfflineDetectionAndRecovery:
    """Verifies deduplicated offline alert generation and selective recovery."""

    def test_collector_offline_alert_deduplication(self, temp_storage):
        """
        Simulate an inactive collector.
        Repeated calls to sync_collector_liveness_alert must create exactly ONE open alert,
        never duplicating alerts on successive health polls.
        """
        stale_liveness = {
            "status": "stale",
            "last_seen": "2026-11-21T00:00:00+00:00",
            "seconds_since_last_seen": 25.4,
            "timeout_threshold_seconds": 20.0,
        }

        # First sync: alert created
        first_alert = temp_storage.sync_collector_liveness_alert(stale_liveness)
        assert first_alert is not None
        assert first_alert["metric_name"] == "collector"
        assert first_alert["resolved"] == 0

        # Repeated syncs while still stale: must be suppressed
        for _ in range(5):
            duplicate = temp_storage.sync_collector_liveness_alert(stale_liveness)
            assert duplicate is None, "Duplicate offline alert was generated!"

        # Confirm the database holds exactly one open collector alert
        alerts = temp_storage.get_alerts(status="open")
        collector_alerts = [a for a in alerts if a["metric_name"] == "collector"]
        assert len(collector_alerts) == 1

    def test_recovery_resolves_collector_alert_only(self, temp_storage):
        """
        When collector recovers, it must resolve ONLY the 'collector' alert.
        Any active CPU or RAM threshold alerts must remain open!
        """
        now_str = datetime.now(timezone.utc).isoformat()

        # Seed an active CPU alert (e.g. CPU at 92%)
        temp_storage.save_alert(
            timestamp=now_str,
            metric_name="cpu",
            value=92.0,
            threshold=85.0,
            message="CPU spike",
        )

        # Trigger collector offline alert
        stale_liveness = {
            "status": "stale",
            "last_seen": now_str,
            "seconds_since_last_seen": 30.0,
            "timeout_threshold_seconds": 20.0,
        }
        temp_storage.sync_collector_liveness_alert(stale_liveness)

        # Both CPU and collector alerts should be open
        assert temp_storage.get_open_alert("cpu") is not None
        assert temp_storage.get_open_alert("collector") is not None

        # Simulate collector recovery
        online_liveness = {
            "status": "online",
            "last_seen": now_str,
            "seconds_since_last_seen": 2.0,
            "timeout_threshold_seconds": 20.0,
        }
        temp_storage.sync_collector_liveness_alert(online_liveness)

        # Collector alert must now be resolved (None open)
        assert temp_storage.get_open_alert("collector") is None
        # CPU alert MUST still remain open!
        assert temp_storage.get_open_alert("cpu") is not None


# -----------------------------------------------------------------------------
# 3. Database Integrity & Retention Tests
# -----------------------------------------------------------------------------

class TestStorageIntegrityAndRetention:
    """Verifies SQLite integrity check and dry-run retention estimation."""

    def test_database_integrity_healthy(self, temp_storage):
        """Healthy SQLite database must return (True, 'ok')."""
        is_ok, details = temp_storage.check_integrity()
        assert is_ok is True
        assert details == "ok"

    def test_database_integrity_corrupt_detection(self):
        """A corrupted SQLite file must return False and not crash the process."""
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        corrupted_path = tmp.name
        tmp.write(b"NOT A SQLITE FILE - CORRUPTED HEADER DATA")
        tmp.close()

        try:
            bad_storage = Storage(db_path=corrupted_path)
            is_ok, details = bad_storage.check_integrity()
            assert is_ok is False
            assert "failed" in details.lower() or "file is not a database" in details.lower()
        finally:
            if os.path.exists(corrupted_path):
                try:
                    os.remove(corrupted_path)
                except OSError:
                    pass

    def test_retention_dry_run_only_never_deletes(self, temp_storage):
        """
        get_retention_estimate must report eligible records older than 30 days
        in dry-run mode and MUST NEVER delete any records.
        """
        now = datetime.now(timezone.utc)
        # 1 old record (45 days old)
        old_time = (now - timedelta(days=45)).isoformat()
        temp_storage.save_metric(make_metric(old_time))

        # 2 recent records (1 day old and now)
        recent_time = (now - timedelta(days=1)).isoformat()
        temp_storage.save_metric(make_metric(recent_time))
        temp_storage.save_metric(make_metric(now.isoformat()))

        # Run retention dry-run
        report = temp_storage.get_retention_estimate(retention_days=30)
        assert report["dry_run"] is True
        assert report["total_records"] == 3
        assert report["eligible_for_deletion"] == 1
        assert "zero records deleted" in report["message"].lower()

        # Verify all 3 records are still in the database!
        all_metrics = temp_storage.get_recent_metrics(limit=10)
        assert len(all_metrics) == 3


# -----------------------------------------------------------------------------
# 4. API Health Integration & Operational Visibility
# -----------------------------------------------------------------------------

class TestAPIHealthOperationalVisibility:
    """Verifies extended /api/health response format and diagnostic flag."""

    def test_api_health_collector_telemetry_online(self, temp_app, temp_storage):
        """GET /api/health includes collector telemetry and maintains legacy contracts."""
        recent = datetime.now(timezone.utc).isoformat()
        temp_storage.save_metric(make_metric(recent))

        response = temp_app.get("/api/health")
        assert response.status_code == 200
        data = response.get_json()["data"]

        # Legacy contract checks
        assert data["status"] == "healthy"
        assert data["database"] == "connected"

        # Phase 2D extensions
        assert "collector" in data
        assert data["collector"]["status"] == "online"
        assert data["collector"]["timeout_threshold_seconds"] == 20.0

    def test_api_health_collector_telemetry_stale(self, temp_app, temp_storage):
        """When collector is stale, collector reports 'stale' while API remains healthy."""
        stale_time = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        temp_storage.save_metric(make_metric(stale_time))

        response = temp_app.get("/api/health")
        assert response.status_code == 200
        data = response.get_json()["data"]

        assert data["status"] == "healthy"
        assert data["collector"]["status"] == "stale"
        assert data["collector"]["seconds_since_last_seen"] >= 29.0

    def test_api_health_diagnostics_on_demand(self, temp_app):
        """GET /api/health?diagnostics=true includes integrity check and retention estimate."""
        response = temp_app.get("/api/health?diagnostics=true")
        assert response.status_code == 200
        data = response.get_json()["data"]

        assert "database_health" in data
        assert data["database_health"]["integrity"] == "ok"
        assert "retention_estimate" in data
        assert data["retention_estimate"]["dry_run"] is True


# -----------------------------------------------------------------------------
# 5. Production Database Safety
# -----------------------------------------------------------------------------

class TestProductionDatabaseSafety:
    """Confirm production database records are 100% preserved."""

    def test_production_database_records_intact(self):
        """Verify production database has at least 493 metrics and was not wiped."""
        if os.path.exists(DEFAULT_DB_PATH):
            import sqlite3
            conn = sqlite3.connect(DEFAULT_DB_PATH)
            metrics_count = conn.execute("SELECT COUNT(*) FROM metrics;").fetchone()[0]
            alerts_count = conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()[0]
            conn.close()

            assert metrics_count >= 493, f"Production metrics decreased: {metrics_count}"
            assert alerts_count >= 12, f"Production alerts decreased: {alerts_count}"
