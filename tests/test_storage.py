"""
AlgoSafe — tests/test_storage.py
Tests for the SQLite storage layer (storage.py).

Uses an in-memory database (:memory:) so no files are created or left behind.

Covers:
  - Database tables are created on first run.
  - Metrics are saved and retrieved correctly.
  - All 10 metric fields are stored and retrieved intact.
  - Multiple metrics are returned in correct order (newest first).
  - Alerts are saved with resolved=0 (open) by default.
  - Alerts can be resolved.
  - get_open_alert() returns None when no open alert exists.
  - get_open_alert() returns the alert when one is open.
"""

import pytest
from local_collector.storage import Storage
from local_collector.metrics import SystemMetrics


# ------------------------------------------------------------------
# Helper: build a test metric with configurable overrides
# ------------------------------------------------------------------

def make_test_metric(**overrides) -> SystemMetrics:
    """Return a SystemMetrics with safe default values, overridable per-test."""
    defaults = dict(
        timestamp="2026-11-20T16:00:00+00:00",
        hostname="test-host",
        os_info="TestOS 1.0",
        cpu_percent=50.0,
        ram_percent=60.0,
        disk_percent=70.0,
        net_bytes_sent=1000,
        net_bytes_recv=2000,
        net_upload_rate=100.0,
        net_download_rate=200.0,
        uptime_seconds=3600.0,
    )
    defaults.update(overrides)
    return SystemMetrics(**defaults)


# ------------------------------------------------------------------
# Shared fixture: fresh in-memory database per test
# ------------------------------------------------------------------

@pytest.fixture
def storage():
    """Provide a clean in-memory SQLite Storage instance for each test."""
    return Storage(db_path=":memory:")


# ------------------------------------------------------------------
# Tests: Database initialisation
# ------------------------------------------------------------------

class TestDatabaseSetup:
    """Verify that tables are created correctly on first use."""

    def test_metrics_table_exists(self, storage):
        """The 'metrics' table must be present after initialization."""
        with storage._get_connection() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='metrics'"
            ).fetchone()
        assert row is not None, "metrics table was not created"

    def test_alerts_table_exists(self, storage):
        """The 'alerts' table must be present after initialization."""
        with storage._get_connection() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'"
            ).fetchone()
        assert row is not None, "alerts table was not created"

    def test_metrics_table_starts_empty(self, storage):
        """A brand-new database must have zero metric rows."""
        rows = storage.get_recent_metrics(limit=100)
        assert rows == []

    def test_alerts_table_starts_empty(self, storage):
        """A brand-new database must have zero alert rows."""
        rows = storage.get_recent_alerts(limit=100)
        assert rows == []


# ------------------------------------------------------------------
# Tests: Saving and retrieving metrics
# ------------------------------------------------------------------

class TestMetricStorage:
    """Verify that metrics are saved and retrieved correctly."""

    def test_save_metric_returns_integer_id(self, storage):
        """save_metric() must return a positive integer row ID."""
        row_id = storage.save_metric(make_test_metric())
        assert isinstance(row_id, int)
        assert row_id > 0

    def test_saved_metric_is_retrievable(self, storage):
        """A saved metric must appear in get_recent_metrics()."""
        storage.save_metric(make_test_metric(cpu_percent=42.5))
        rows = storage.get_recent_metrics(limit=1)
        assert len(rows) == 1
        assert rows[0]["cpu_percent"] == 42.5

    def test_all_metric_fields_stored_correctly(self, storage):
        """Every field in SystemMetrics must round-trip through the database intact."""
        metric = make_test_metric()
        storage.save_metric(metric)
        rows = storage.get_recent_metrics(limit=1)
        row = rows[0]

        assert row["timestamp"] == metric.timestamp
        assert row["hostname"] == metric.hostname
        assert row["os_info"] == metric.os_info
        assert row["cpu_percent"] == metric.cpu_percent
        assert row["ram_percent"] == metric.ram_percent
        assert row["disk_percent"] == metric.disk_percent
        assert row["net_bytes_sent"] == metric.net_bytes_sent
        assert row["net_bytes_recv"] == metric.net_bytes_recv
        assert row["net_upload_rate"] == metric.net_upload_rate
        assert row["net_download_rate"] == metric.net_download_rate
        assert row["uptime_seconds"] == metric.uptime_seconds

    def test_multiple_metrics_returned_newest_first(self, storage):
        """get_recent_metrics() must return rows newest-first (by ID)."""
        storage.save_metric(make_test_metric(cpu_percent=10.0))
        storage.save_metric(make_test_metric(cpu_percent=20.0))
        storage.save_metric(make_test_metric(cpu_percent=30.0))
        rows = storage.get_recent_metrics(limit=3)
        assert rows[0]["cpu_percent"] == 30.0
        assert rows[1]["cpu_percent"] == 20.0
        assert rows[2]["cpu_percent"] == 10.0

    def test_limit_parameter_respected(self, storage):
        """get_recent_metrics(limit=2) must return at most 2 rows."""
        for i in range(5):
            storage.save_metric(make_test_metric(cpu_percent=float(i * 10)))
        rows = storage.get_recent_metrics(limit=2)
        assert len(rows) == 2


# ------------------------------------------------------------------
# Tests: Alert storage and resolution
# ------------------------------------------------------------------

class TestAlertStorage:
    """Verify alert creation, retrieval, and resolution."""

    def test_save_alert_returns_integer_id(self, storage):
        """save_alert() must return a positive integer row ID."""
        alert_id = storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="cpu",
            value=90.0,
            threshold=85.0,
            message="AlgoSafe Alert: CPU usage is 90.0% (threshold: 85%)",
        )
        assert isinstance(alert_id, int)
        assert alert_id > 0

    def test_new_alert_has_resolved_zero(self, storage):
        """A newly created alert must have resolved=0 (open)."""
        storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="cpu",
            value=90.0,
            threshold=85.0,
            message="test alert",
        )
        rows = storage.get_recent_alerts(limit=1)
        assert rows[0]["resolved"] == 0

    def test_get_open_alert_returns_none_when_no_open_alert(self, storage):
        """get_open_alert() must return None when no open alert exists."""
        result = storage.get_open_alert("cpu")
        assert result is None

    def test_get_open_alert_returns_alert_when_open(self, storage):
        """get_open_alert() must return the open alert dict."""
        storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="ram",
            value=88.0,
            threshold=85.0,
            message="RAM alert",
        )
        result = storage.get_open_alert("ram")
        assert result is not None
        assert result["metric_name"] == "ram"
        assert result["resolved"] == 0

    def test_resolve_alert_marks_as_resolved(self, storage):
        """After resolve_alert(), the alert must have resolved=1."""
        storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="disk",
            value=95.0,
            threshold=90.0,
            message="disk alert",
        )
        storage.resolve_alert("disk")
        rows = storage.get_recent_alerts(limit=1)
        assert rows[0]["resolved"] == 1

    def test_get_open_alert_returns_none_after_resolution(self, storage):
        """After resolution, get_open_alert() must return None again."""
        storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="cpu",
            value=92.0,
            threshold=85.0,
            message="cpu alert",
        )
        storage.resolve_alert("cpu")
        result = storage.get_open_alert("cpu")
        assert result is None

    def test_resolve_on_missing_alert_does_not_raise(self, storage):
        """Calling resolve_alert() when no open alert exists must not crash."""
        # Should complete silently with no rows affected
        storage.resolve_alert("cpu")  # No alert exists yet

    def test_open_alert_for_one_metric_does_not_affect_another(self, storage):
        """An open CPU alert must not affect RAM's get_open_alert()."""
        storage.save_alert(
            timestamp="2026-11-20T16:00:00+00:00",
            metric_name="cpu",
            value=90.0,
            threshold=85.0,
            message="cpu alert",
        )
        # RAM has no open alert
        result = storage.get_open_alert("ram")
        assert result is None

    def test_save_and_update_ai_anomaly(self, storage):
        """AI anomaly records are inserted with status='open' and updated in place."""
        aid = storage.save_ai_anomaly(
            timestamp="2026-11-20T16:00:00+00:00",
            anomaly_score=0.75,
            severity="medium",
            explanation="CPU elevated divergence",
            top_contributors='[{"feature": "cpu_percent", "z_score": 3.0}]',
        )
        assert aid > 0

        latest = storage.get_latest_ai_anomaly()
        assert latest is not None
        assert latest["id"] == aid
        assert latest["status"] == "open"
        assert latest["severity"] == "medium"
        assert latest["anomaly_score"] == 0.75

        # Update in place
        storage.update_ai_anomaly(
            anomaly_id=aid,
            last_seen="2026-11-20T16:00:10+00:00",
            anomaly_score=0.96,
            severity="critical",
            explanation="Severe multi-metric divergence",
            top_contributors='[{"feature": "cpu_percent", "z_score": 5.0}]',
        )

        updated = storage.get_latest_ai_anomaly()
        assert updated["severity"] == "critical"
        assert updated["anomaly_score"] == 0.96
        assert updated["last_seen"] == "2026-11-20T16:00:10+00:00"

        # Resolve
        storage.resolve_ai_anomaly(aid)
        resolved = storage.get_latest_ai_anomaly()
        assert resolved["status"] == "resolved"
        assert resolved["resolved_at"] is not None

        # Filter check
        assert len(storage.get_ai_anomalies(status="open")) == 0
        assert len(storage.get_ai_anomalies(status="resolved")) == 1
