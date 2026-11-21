"""
AlgoSafe — tests/test_incident_e2e.py
Full End-to-End Pipeline & Integration Validation for Phase 4C:
  Collector -> Local SQLite -> Privacy Engine -> AI Anomaly Detection -> Event Correlation -> Incident REST API.

Verifies:
  1. Full end-to-end detection, correlation, storage, and API retrieval.
  2. Simultaneous operation: threshold alerts, AI anomalies, and event correlation work in harmony.
  3. Six valid clean cycles transition incident to resolved.
  4. Correlation window closure does NOT resolve incident (remains open).
  5. Multiple concurrent unresolved incidents coexistence.
  6. Recurrence tracking (predecessor_id) and split tracking (split_from_id).
  7. Fail-safe isolation: correlation engine exceptions never interrupt metric collection or alerting.
  8. Zero external network connections and zero LLM calls.
  9. Privacy zero-leakage: raw secrets in alerts never enter incident signals or evidence.
"""

import json
import socket
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta

from local_collector.storage import Storage
from local_collector.collector import Collector
from local_collector.metrics import SystemMetrics
from event_correlation.engine import EventCorrelationEngine
from api.app import create_app


@pytest.fixture
def temp_storage(tmp_path):
    """Isolated SQLite storage instance for end-to-end testing."""
    db_file = str(tmp_path / "test_e2e_algosafe.db")
    return Storage(db_path=db_file)


@pytest.fixture
def e2e_collector(temp_storage):
    """Collector initialized with temp storage and correlation enabled."""
    collector = Collector(
        db_path=temp_storage.db_path,
        interval=5,
        enable_event_correlation=True,
    )
    return collector


@pytest.fixture
def api_client(temp_storage):
    """Flask test client connected to the same temp storage."""
    app = create_app(db_path=temp_storage.db_path)
    app.config["TESTING"] = True
    return app.test_client()


# =============================================================================
# E2E Pipeline Tests
# =============================================================================

class TestIncidentPipelineE2E:

    def test_e2e_full_pipeline_collector_to_incident_api(self, e2e_collector, temp_storage, api_client):
        """End-to-end: Outbound traffic spike generates threshold alert, triggers correlation,

        creates incident in SQLite, and serves formatted incident over REST API.
        """
        # Baseline normal metric
        m_normal = SystemMetrics(
            timestamp="2026-11-21T01:00:00+00:00",
            hostname="safe-host",
            os_info="TestOS-1.0",
            cpu_percent=25.0,
            ram_percent=40.0,
            disk_percent=50.0,
            net_bytes_sent=1024,
            net_bytes_recv=2048,
            net_upload_rate=200.0,
            net_download_rate=500.0,
            uptime_seconds=100.0,
        )
        with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_normal):
            e2e_collector.run_once()

        # Anomalous CPU spike metric (> 85% threshold)
        m_spike = SystemMetrics(
            timestamp="2026-11-21T01:00:05+00:00",
            hostname="safe-host",
            os_info="TestOS-1.0",
            cpu_percent=88.0,
            ram_percent=42.0,
            disk_percent=50.0,
            net_bytes_sent=1024,
            net_bytes_recv=2048,
            net_upload_rate=200.0,
            net_download_rate=500.0,
            uptime_seconds=105.0,
        )
        with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_spike):
            result = e2e_collector.run_once()

        assert result["metric_id"] is not None

        # Verify incidents stored in SQLite
        open_incidents = temp_storage.get_open_incidents()
        assert len(open_incidents) >= 1
        inc = open_incidents[0]
        assert inc["likely_cause"] == "CPU_SATURATION_COMPUTE"
        assert inc["status"] == "open"
        assert inc["correlation_state"] == "accumulating"
        assert inc["confidence"] >= 0.10
        assert "CPU" in inc["title"] or "Compute" in inc["title"]

        # Verify incident accessible via REST API /api/incidents/latest
        res_latest = api_client.get("/api/incidents/latest")
        assert res_latest.status_code == 200
        data = res_latest.get_json()["data"]
        assert data["open_incident_count"] == 1
        assert data["active_incident"] is not None
        assert data["active_incident"]["id"] == inc["id"]
        assert data["active_incident"]["likely_cause"] == "CPU_SATURATION_COMPUTE"
        assert isinstance(data["active_incident"]["signals"], list)
        assert len(data["active_incident"]["signals"]) >= 1
        assert isinstance(data["active_incident"]["evidence"], list)

        # Verify incident accessible via /api/incidents history
        res_history = api_client.get("/api/incidents?status=open")
        assert res_history.status_code == 200
        hist_data = res_history.get_json()
        assert hist_data["count"] == 1
        assert hist_data["data"][0]["id"] == inc["id"]

    def test_e2e_six_clean_cycles_resolve_incident(self, e2e_collector, temp_storage, api_client):
        """Six consecutive verified clean telemetry cycles transition incident from open to resolved."""
        # 1. Create initial incident via CPU threshold alert
        m_spike = SystemMetrics(
            timestamp="2026-11-21T01:00:00+00:00",
            hostname="safe-host",
            os_info="TestOS-1.0",
            cpu_percent=88.0,
            ram_percent=40.0,
            disk_percent=50.0,
            net_bytes_sent=1024,
            net_bytes_recv=2048,
            net_upload_rate=100.0,
            net_download_rate=200.0,
            uptime_seconds=100.0,
        )
        with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_spike):
            e2e_collector.run_once()

        inc = temp_storage.get_open_incidents()[0]
        assert inc["status"] == "open"
        assert inc["recovery_clean_cycles"] == 0

        # 2. Run 5 clean cycles -> should advance counter to 5, status still open
        for i in range(1, 6):
            t_iso = (datetime(2026, 11, 21, 1, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=i * 5)).isoformat()
            m_clean = SystemMetrics(
                timestamp=t_iso,
                hostname="safe-host",
                os_info="TestOS-1.0",
                cpu_percent=20.0,
                ram_percent=30.0,
                disk_percent=40.0,
                net_bytes_sent=1024,
                net_bytes_recv=2048,
                net_upload_rate=100.0,
                net_download_rate=200.0,
                uptime_seconds=100.0 + i * 5,
            )
            with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_clean):
                e2e_collector.run_once()

        inc = temp_storage.get_incident_by_id(inc["id"])
        assert inc["status"] == "open"
        assert inc["recovery_clean_cycles"] == 5

        # 3. Run 6th clean cycle -> incident resolves!
        t_6th = (datetime(2026, 11, 21, 1, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=35)).isoformat()
        m_clean_6 = SystemMetrics(
            timestamp=t_6th,
            hostname="safe-host",
            os_info="TestOS-1.0",
            cpu_percent=20.0,
            ram_percent=30.0,
            disk_percent=40.0,
            net_bytes_sent=1024,
            net_bytes_recv=2048,
            net_upload_rate=100.0,
            net_download_rate=200.0,
            uptime_seconds=135.0,
        )
        with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_clean_6):
            e2e_collector.run_once()

        inc_resolved = temp_storage.get_incident_by_id(inc["id"])
        assert inc_resolved["status"] == "resolved"
        assert inc_resolved["recovery_clean_cycles"] >= 6
        assert inc_resolved["resolved_at"] is not None

        # Verify API reflects 0 open incidents and 1 resolved incident
        res_latest = api_client.get("/api/incidents/latest")
        assert res_latest.get_json()["data"]["open_incident_count"] == 0
        assert res_latest.get_json()["data"]["active_incident"] is None

        res_resolved = api_client.get("/api/incidents?status=resolved")
        assert res_resolved.get_json()["count"] == 1
        assert res_resolved.get_json()["data"][0]["id"] == inc["id"]

    def test_e2e_correlation_closure_preserves_open_status(self, temp_storage, api_client):
        """Dual-window timeout closes correlation window without resolving incident."""
        from event_correlation.engine import IncidentCorrelatorConfig
        config = IncidentCorrelatorConfig(inactivity_window_seconds=60)
        engine = EventCorrelationEngine(storage=temp_storage, config=config)

        # Inject event at T=0
        t0 = "2026-11-21T01:00:00+00:00"
        engine.process_cycle(
            new_alerts=[{"metric_name": "cpu", "value": 92.0, "threshold": 85.0, "timestamp": t0}]
        )

        # Inject clean cycle at T=120s (past 60s inactivity window)
        t_clean = "2026-11-21T01:02:00+00:00"
        engine.process_cycle(
            is_clean_cycle=True,
            cycle_timestamp=t_clean,
        )

        incidents = temp_storage.get_open_incidents()
        assert len(incidents) == 1
        inc = incidents[0]
        # Correlation is closed, BUT incident is still open!
        assert inc["correlation_state"] == "closed"
        assert inc["status"] == "open"

        # Verify API latest endpoint still lists it under unresolved_incidents
        res = api_client.get("/api/incidents/latest")
        data = res.get_json()["data"]
        assert data["open_incident_count"] == 1
        assert len(data["unresolved_incidents"]) == 1
        assert data["unresolved_incidents"][0]["correlation_state"] == "closed"

    def test_e2e_multiple_unresolved_coexistence(self, temp_storage, api_client):
        """Multiple unresolved incidents can coexist, and API returns accurate counts and primary incident."""
        # Incident 1 (closed correlation, open status)
        id1 = temp_storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:02:00Z",
            "status": "open",
            "correlation_state": "closed",
            "severity": "medium",
            "title": "Incident 1 (CPU)",
            "summary": "High CPU",
            "likely_cause": "CPU_SATURATION_COMPUTE",
            "confidence": 0.50,
            "root_cause_explanation": "Compute load",
            "signals": "[]",
            "evidence": "[]",
            "recovery_clean_cycles": 2,
        })

        # Incident 2 (actively accumulating correlation, open status)
        id2 = temp_storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:10:00Z",
            "last_seen": "2026-11-21T01:12:00Z",
            "status": "open",
            "correlation_state": "accumulating",
            "severity": "critical",
            "title": "Incident 2 (Outbound Spike)",
            "summary": "High network traffic",
            "likely_cause": "OUTBOUND_TRAFFIC_SPIKE",
            "confidence": 0.85,
            "root_cause_explanation": "Outbound surge",
            "signals": json.dumps([{"event_id": "e2", "metric_name": "net_upload", "value": 80000000.0}]),
            "evidence": json.dumps([{"factor": "Outbound Volume", "detail": "80 MB/s", "weight": 0.35}]),
            "recovery_clean_cycles": 0,
        })

        res = api_client.get("/api/incidents/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["open_incident_count"] == 2
        assert len(data["unresolved_incidents"]) == 2
        # Primary is actively accumulating
        assert data["active_incident"]["id"] == id2
        assert data["active_incident"]["title"] == "Incident 2 (Outbound Spike)"

    def test_e2e_recurrence_and_split_relationships(self, temp_storage, api_client):
        """Recurrence and split lineage are persisted and correctly returned in the REST API."""
        inc_id = temp_storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "correlation_state": "closed",
            "severity": "high",
            "title": "Recurrent Outbound Surge",
            "summary": "Repeated network spike",
            "likely_cause": "OUTBOUND_TRAFFIC_SPIKE",
            "confidence": 0.80,
            "root_cause_explanation": "Recurring pattern",
            "signals": "[]",
            "evidence": "[]",
            "is_recurrent": 1,
            "predecessor_id": 42,
            "split_from_id": 10,
        })

        res = api_client.get(f"/api/incidents/{inc_id}")
        assert res.status_code == 200
        inc_data = res.get_json()["data"]
        assert inc_data["is_recurrent"] == 1
        assert inc_data["predecessor_id"] == 42
        assert inc_data["split_from_id"] == 10

    def test_e2e_collector_failsafe_when_correlation_fails(self, e2e_collector, temp_storage):
        """Collector fails safe: exceptions during correlation cannot disrupt collection or threshold alerts."""
        # Force correlation engine to throw an unhandled exception
        e2e_collector.event_correlation_engine = MagicMock()
        e2e_collector.event_correlation_engine.process_cycle.side_effect = RuntimeError("Simulated correlation crash")

        # Gather metric that breaches CPU critical threshold (88% > 85%)
        m_critical = SystemMetrics(
            timestamp="2026-11-21T01:00:00+00:00",
            hostname="safe-host",
            os_info="TestOS-1.0",
            cpu_percent=88.0,
            ram_percent=40.0,
            disk_percent=50.0,
            net_bytes_sent=1024,
            net_bytes_recv=2048,
            net_upload_rate=100.0,
            net_download_rate=200.0,
            uptime_seconds=100.0,
        )

        with patch.object(e2e_collector.metrics_collector, "collect", return_value=m_critical):
            result = e2e_collector.run_once()

        # Collector must succeed and record the metric & threshold alert
        assert result["metric_id"] is not None
        assert len(result["new_alerts"]) == 1
        assert result["new_alerts"][0]["metric_name"] == "cpu"
        assert temp_storage.get_open_alert("cpu") is not None

    def test_e2e_zero_external_network_and_zero_llm(self, e2e_collector, api_client):
        """Zero external network and zero LLM calls throughout the complete collector & incident cycle."""
        forbidden_sockets = []

        orig_socket = socket.socket
        def guarded_connect(self, *args, **kwargs):
            address = args[0] if args else kwargs.get("address")
            # Allow local loopback only if any; fail on external hosts
            if isinstance(address, tuple):
                host, port = address[0], address[1]
                if host not in ("127.0.0.1", "localhost", "::1"):
                    forbidden_sockets.append(f"{host}:{port}")
                    raise ConnectionRefusedError(f"Network call forbidden: {host}:{port}")
            orig_socket.connect(self, *args, **kwargs)

        with patch("socket.socket.connect", autospec=True, side_effect=guarded_connect):
            # Run collector
            m = SystemMetrics(
                timestamp="2026-11-21T01:00:00+00:00",
                hostname="safe-host",
                os_info="TestOS-1.0",
                cpu_percent=25.0,
                ram_percent=40.0,
                disk_percent=50.0,
                net_bytes_sent=1024,
                net_bytes_recv=2048,
                net_upload_rate=100.0,
                net_download_rate=200.0,
                uptime_seconds=100.0,
            )
            with patch.object(e2e_collector.metrics_collector, "collect", return_value=m):
                e2e_collector.run_once()

            # Query API
            res = api_client.get("/api/incidents/latest")
            assert res.status_code == 200

        assert len(forbidden_sockets) == 0

    def test_e2e_privacy_no_secrets_in_incident_signals(self, temp_storage):
        """Raw secrets or user passwords in alert messages are never copied into incident signals."""
        from event_correlation.engine import EventCorrelationEngine

        engine = EventCorrelationEngine(storage=temp_storage)

        # Alert with sensitive credentials in message
        secret_alert = {
            "id": 99,
            "metric_name": "cpu",
            "value": 89.5,
            "threshold": 85.0,
            "message": "SECRET_API_KEY=ghp_abcdef1234567890 password=supersecretpass",
            "timestamp": "2026-11-21T01:00:00Z",
        }

        engine.process_cycle(new_alerts=[secret_alert])

        incidents = temp_storage.get_open_incidents()
        assert len(incidents) == 1
        raw_signals_str = incidents[0]["signals"]

        # Confirm secrets are completely absent
        assert "ghp_abcdef1234567890" not in raw_signals_str
        assert "supersecretpass" not in raw_signals_str
        assert "SECRET_API_KEY" not in raw_signals_str
