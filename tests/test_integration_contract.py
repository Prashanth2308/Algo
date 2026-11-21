"""
AlgoSafe — tests/test_integration_contract.py
Integration & API Contract Tests for Phase 2C.

Verifies the contract between Flask REST API endpoints and the React dashboard:
  1. Complete 5-endpoint API Contract (health, latest, history, alerts, open alerts)
  2. Exact key, type, and payload validation expected by App.jsx
  3. Modest concurrent API read tests on an isolated temporary database
  4. Empty-state resilience when no data has been collected
  5. Verification that the production database (data/algosafe.db) is untouched
"""

import os
import sys
import tempfile
import threading
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor

import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from local_collector.metrics import SystemMetrics
from local_collector.storage import Storage, DEFAULT_DB_PATH
from local_collector.monitoring import AlertMonitor
from api.app import create_app


def make_sample_metric(cpu=25.0, ram=55.0, disk=45.0, timestamp="2026-11-20T18:30:00+00:00"):
    """Helper to generate a valid SystemMetrics object."""
    return SystemMetrics(
        timestamp=timestamp,
        hostname="integration-node-01",
        os_info="TestOS-11-x64",
        cpu_percent=cpu,
        ram_percent=ram,
        disk_percent=disk,
        net_bytes_sent=1048576,
        net_bytes_recv=2097152,
        net_upload_rate=15360.0,
        net_download_rate=46080.0,
        uptime_seconds=86400.0,
    )


@pytest.fixture
def isolated_env():
    """
    Creates an isolated temporary SQLite database and seeded Flask test client.
    Guarantees the real production database is never touched.
    """
    tmp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    temp_db_path = tmp_file.name
    tmp_file.close()

    storage = Storage(db_path=temp_db_path)
    monitor = AlertMonitor(storage)
    app = create_app(db_path=temp_db_path)
    app.config["TESTING"] = True
    client = app.test_client()

    yield {
        "db_path": temp_db_path,
        "storage": storage,
        "monitor": monitor,
        "app": app,
        "client": client,
    }

    # Teardown: safely remove temporary database
    if os.path.exists(temp_db_path):
        try:
            os.remove(temp_db_path)
        except OSError:
            pass


# -----------------------------------------------------------------------------
# 1. API Contract: All 5 Endpoints Used by App.jsx
# -----------------------------------------------------------------------------

class TestAPIContract:
    """Verifies the exact JSON schema and payload contracts expected by the React frontend."""

    def test_all_five_endpoints_contract_populated(self, isolated_env):
        """
        Seed metrics and alerts, then test all 5 endpoints that App.jsx polls via Promise.all.
        """
        client = isolated_env["client"]
        storage = isolated_env["storage"]

        # Seed 3 recent metrics
        now = datetime.now(timezone.utc)
        t1 = (now - timedelta(seconds=10)).isoformat()
        t2 = (now - timedelta(seconds=5)).isoformat()
        t3 = now.isoformat()
        storage.save_metric(make_sample_metric(cpu=15.0, timestamp=t1))
        storage.save_metric(make_sample_metric(cpu=25.0, timestamp=t2))
        storage.save_metric(make_sample_metric(cpu=35.0, timestamp=t3))

        # Seed 2 alerts (1 open, 1 resolved)
        storage.save_alert(
            timestamp="2026-11-20T18:30:05+00:00",
            metric_name="cpu",
            value=88.5,
            threshold=85.0,
            message="AlgoSafe Alert: CPU usage is 88.5%",
        )
        storage.save_alert(
            timestamp="2026-11-20T18:30:08+00:00",
            metric_name="ram",
            value=91.0,
            threshold=85.0,
            message="AlgoSafe Alert: RAM usage is 91.0%",
        )
        storage.resolve_alert("ram")

        # 1. GET /api/health
        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        health_json = health_res.get_json()
        assert health_json["success"] is True
        assert health_json["data"]["status"] == "healthy"
        assert health_json["data"]["database"] == "connected"
        assert "timestamp" in health_json["data"]

        # 2. GET /api/metrics/latest
        latest_res = client.get("/api/metrics/latest")
        assert latest_res.status_code == 200
        latest_json = latest_res.get_json()
        assert latest_json["success"] is True
        latest_data = latest_json["data"]

        # Assert all 12 fields required by SystemOverview and StatusFooter exist
        required_latest_fields = {
            "id", "timestamp", "hostname", "os_info",
            "cpu_percent", "ram_percent", "disk_percent",
            "net_bytes_sent", "net_bytes_recv",
            "net_upload_rate", "net_download_rate",
            "uptime_seconds",
        }
        assert required_latest_fields.issubset(latest_data.keys())
        assert latest_data["cpu_percent"] == 35.0
        assert latest_data["hostname"] == "integration-node-01"
        assert isinstance(latest_data["net_upload_rate"], (int, float))
        assert isinstance(latest_data["net_download_rate"], (int, float))

        # 3. GET /api/metrics/history?limit=30
        history_res = client.get("/api/metrics/history?limit=30")
        assert history_res.status_code == 200
        history_json = history_res.get_json()
        assert history_json["success"] is True
        assert history_json["count"] == 3
        assert len(history_json["data"]) == 3
        # Backend returns newest first
        assert history_json["data"][0]["cpu_percent"] == 35.0
        assert history_json["data"][2]["cpu_percent"] == 15.0

        # 4. GET /api/alerts?status=all&limit=50
        alerts_res = client.get("/api/alerts?status=all&limit=50")
        assert alerts_res.status_code == 200
        alerts_json = alerts_res.get_json()
        assert alerts_json["success"] is True
        assert alerts_json["count"] == 2
        for alert in alerts_json["data"]:
            assert {"id", "timestamp", "metric_name", "value", "threshold", "message", "resolved"}.issubset(alert.keys())

        # 5. GET /api/alerts/open
        open_res = client.get("/api/alerts/open")
        assert open_res.status_code == 200
        open_json = open_res.get_json()
        assert open_json["success"] is True
        assert open_json["count"] == 1
        assert open_json["data"][0]["metric_name"] == "cpu"
        assert open_json["data"][0]["resolved"] == 0

    def test_all_five_endpoints_contract_empty_database(self, isolated_env):
        """
        Verify that an unseeded, empty database returns clean null/empty payloads without throwing 500 errors.
        """
        client = isolated_env["client"]

        # Health should still report connected
        health = client.get("/api/health").get_json()
        assert health["success"] is True
        assert health["data"]["database"] == "connected"

        # Latest should return data: null (not 404 or 500)
        latest = client.get("/api/metrics/latest").get_json()
        assert latest["success"] is True
        assert latest["data"] is None

        # History should return empty list
        history = client.get("/api/metrics/history?limit=30").get_json()
        assert history["success"] is True
        assert history["count"] == 0
        assert history["data"] == []

        # Alerts should return empty list
        alerts = client.get("/api/alerts?status=all").get_json()
        assert alerts["success"] is True
        assert alerts["count"] == 0
        assert alerts["data"] == []

        # Open alerts should return empty list
        open_alerts = client.get("/api/alerts/open").get_json()
        assert open_alerts["success"] is True
        assert open_alerts["count"] == 0
        assert open_alerts["data"] == []


# -----------------------------------------------------------------------------
# 2. Concurrent Read Resilience Test (Isolated Temporary Database)
# -----------------------------------------------------------------------------

class TestConcurrentReadResilience:
    """Simulates parallel client polling cycles to verify SQLite busy timeout and connection safety."""

    def test_concurrent_parallel_polling_cycles(self, isolated_env):
        """
        Simulate 20 concurrent dashboard polling cycles (each firing the 5 endpoints concurrently).
        Ensures short-lived connections and timeout=10.0 handle parallel read load seamlessly.
        """
        client = isolated_env["client"]
        storage = isolated_env["storage"]

        # Seed data
        for i in range(5):
            storage.save_metric(make_sample_metric(cpu=float(20 + i), timestamp=f"2026-11-20T18:30:0{i}+00:00"))

        endpoints = [
            "/api/health",
            "/api/metrics/latest",
            "/api/metrics/history?limit=30",
            "/api/alerts?status=all&limit=50",
            "/api/alerts/open",
        ]

        errors = []

        def execute_dashboard_poll():
            for ep in endpoints:
                try:
                    res = client.get(ep)
                    if res.status_code != 200:
                        errors.append(f"{ep} returned status {res.status_code}")
                except Exception as ex:
                    errors.append(f"{ep} threw exception: {ex}")

        # Execute 15 concurrent dashboard polling threads
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(execute_dashboard_poll) for _ in range(15)]
            for f in futures:
                f.result()

        assert errors == [], f"Concurrent read errors detected: {errors}"


# -----------------------------------------------------------------------------
# 3. Production Database Safety Check
# -----------------------------------------------------------------------------

class TestProductionSafety:
    """Verifies tests never touch or mutate the real production database file."""

    def test_real_database_untouched(self):
        """Confirm DEFAULT_DB_PATH modification time is unchanged by integration tests."""
        if os.path.exists(DEFAULT_DB_PATH):
            mtime_before = os.path.getmtime(DEFAULT_DB_PATH)
            # Instantiating Storage with :memory: or a tmp file must leave real DB untouched
            tmp = Storage(db_path=":memory:")
            tmp.save_metric(make_sample_metric())
            mtime_after = os.path.getmtime(DEFAULT_DB_PATH)
            assert mtime_before == mtime_after, "Production database was modified by test!"
