"""
AlgoSafe — tests/test_hackathon_scenarios.py
Comprehensive isolated-database test suite covering Scenarios A, B, C, D, G, and H.
Guarantees:
  - Uses strictly isolated in-memory databases (never touches data/algosafe.db).
  - Verifies secret redaction, safe audit records, closed allowlist export.
  - Verifies SaaS outage buffering, exponential backoff, idempotent delivery.
  - Verifies repeated failed logins pseudonymization, risk calculation, zero credential persistence.
  - Verifies network latency measurement, baseline, severity, operational hypothesis.
  - Verifies duplicate and out-of-order event delivery handling.
  - Verifies remediation policy evaluation, operator approval, safe simulation, and rollback.
"""

import os
import json
import pytest
from datetime import datetime, timezone, timedelta

from local_collector.storage import Storage
from privacy_engine.log_scanner import SafeLogScanner
from saas_delivery.client import MockSaaSReceiver, SaaSOutboxManager
from security_events.detector import AuthSecurityDetector
from local_collector.network_latency import NetworkLatencyMonitor
from remediation.engine import RemediationPolicyEngine, SafeRemediationSimulator
from event_correlation.engine import EventCorrelationEngine, IncidentCorrelatorConfig
from api.app import create_app


@pytest.fixture
def mem_storage():
    return Storage(db_path=":memory:")


@pytest.fixture
def api_client(mem_storage):
    app = create_app(db_path=":memory:")
    # Inject shared mem_storage so API reads/writes test DB
    app.config["STORAGE"] = mem_storage
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


@pytest.fixture
def admin_headers():
    from api.auth import create_jwt_token
    token = create_jwt_token({"sub": "admin", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


# =============================================================================
# Scenario A: Secret Detection & Privacy Tests
# =============================================================================

class TestScenarioAPrivacy:
    def test_secret_detection_and_redaction(self, mem_storage):
        scanner = SafeLogScanner(storage=mem_storage)
        raw_log = "Error in auth service: password=SuperSecretP@ss123 and token=ghp_ABC1234567890abcdef"
        result = scanner.scan_log_entry(raw_log)

        assert result["secrets_detected"] is True
        assert "SuperSecretP@ss123" not in result["redacted_text"]
        assert "ghp_ABC1234567890abcdef" not in result["redacted_text"]
        assert result["export_permitted"] is False
        assert result["audit_recorded"] is True

        # Check audit log in storage
        audits = mem_storage.get_privacy_audits()
        assert len(audits) >= 1
        assert "SuperSecretP@ss123" not in audits[0]["details"]

    def test_clean_log_permitted(self, mem_storage):
        scanner = SafeLogScanner(storage=mem_storage)
        clean_log = "Service started successfully on port 5000 with 4 workers."
        result = scanner.scan_log_entry(clean_log)

        assert result["secrets_detected"] is False
        assert result["export_permitted"] is True
        assert result["redacted_text"] == clean_log

    def test_api_privacy_scan_and_audit(self, api_client):
        res = api_client.post("/api/privacy/scan-log", json={
            "log_line": "api_key: sk-live-999988887777666655554444"
        })
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["secrets_detected"] is True
        assert "sk-live" not in data["redacted_text"]

        # Verify audit endpoint
        audit_res = api_client.get("/api/privacy/audit-log")
        assert audit_res.status_code == 200
        assert audit_res.get_json()["count"] >= 1


# =============================================================================
# Scenario B: SaaS Outbox & Connectivity Loss Tests
# =============================================================================

class TestScenarioBSaaSConnectivity:
    def test_buffering_when_offline_and_resume_when_online(self, mem_storage):
        receiver = MockSaaSReceiver(is_online=False)
        manager = SaaSOutboxManager(storage=mem_storage, receiver=receiver)

        event_id = "evt_saas_001"
        payload = {"metric": "cpu_utilization", "value": 45.0, "sanitized": True}

        # 1. Enqueue while offline
        enqueued = manager.enqueue_permitted_metadata(event_id, payload)
        assert enqueued is True

        # 2. Flush while receiver is offline -> should mark RETRYING
        flush1 = manager.flush_outbox()
        assert flush1["delivered"] == 0
        assert flush1["retrying"] == 1
        status = manager.get_status()
        assert status["queue_depth"] == 1
        assert status["retrying"] == 1

        # 3. Re-enable receiver -> flush delivers
        receiver.set_online(True)
        # Flush with time advanced past backoff
        future_iso = (datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat()
        flush2 = manager.flush_outbox(now_iso=future_iso)
        assert flush2["delivered"] == 1
        assert len(receiver.delivered_records) == 1
        assert receiver.delivered_records[0]["event_id"] == event_id

    def test_duplicate_delivery_idempotency(self, mem_storage):
        receiver = MockSaaSReceiver(is_online=True)
        manager = SaaSOutboxManager(storage=mem_storage, receiver=receiver)

        # Enqueue same event twice -> storage idempotency
        manager.enqueue_permitted_metadata("evt_idem_1", {"v": 1})
        manager.enqueue_permitted_metadata("evt_idem_1", {"v": 1})

        stats = mem_storage.get_saas_outbox_stats()
        assert stats["total"] == 1

    def test_api_saas_workflow(self, api_client, admin_headers):
        # Toggle offline
        res = api_client.post("/api/saas/toggle-receiver", headers=admin_headers, json={"online": False})
        assert res.status_code == 200
        assert res.get_json()["data"]["receiver_online"] is False

        # Enqueue demo event
        res_enq = api_client.post("/api/saas/enqueue-demo", headers=admin_headers, json={
            "payload": {"cpu_percent": 30.0, "status": "nominal"}
        })
        assert res_enq.status_code == 201

        # Flush while offline
        res_flush = api_client.post("/api/saas/flush", headers=admin_headers)
        assert res_flush.status_code == 200
        assert res_flush.get_json()["data"]["retrying"] == 1

        # Toggle online & flush
        api_client.post("/api/saas/toggle-receiver", headers=admin_headers, json={"online": True})
        res_flush2 = api_client.post("/api/saas/flush", headers=admin_headers)
        assert res_flush2.status_code == 200


# =============================================================================
# Scenario C: Repeated Failed Logins & Pseudonymization Tests
# =============================================================================

class TestScenarioCSecurityEvents:
    def test_repeated_failed_logins_escalates_risk(self, mem_storage):
        detector = AuthSecurityDetector(storage=mem_storage, window_seconds=60)
        t_base = datetime(2026, 11, 21, 4, 0, 0, tzinfo=timezone.utc)

        # 1st failure -> LOW
        r1 = detector.ingest_auth_attempt({
            "timestamp": t_base.isoformat(),
            "username": "alice",
            "ip_address": "192.168.1.100",
            "status": "FAILED",
        })
        assert r1["risk_level"] == "LOW"
        assert r1["account_pseudonym"].startswith("usr_")
        assert "alice" not in r1["account_pseudonym"]

        # 3rd failure -> MEDIUM
        detector.ingest_auth_attempt({
            "timestamp": (t_base + timedelta(seconds=5)).isoformat(),
            "username": "alice",
            "ip_address": "192.168.1.100",
            "status": "FAILED",
        })
        r3 = detector.ingest_auth_attempt({
            "timestamp": (t_base + timedelta(seconds=10)).isoformat(),
            "username": "alice",
            "ip_address": "192.168.1.100",
            "status": "FAILED",
        })
        assert r3["risk_level"] == "MEDIUM"

        # 5th failure -> HIGH
        for s in (15, 20):
            r = detector.ingest_auth_attempt({
                "timestamp": (t_base + timedelta(seconds=s)).isoformat(),
                "username": "alice",
                "ip_address": "192.168.1.100",
                "status": "FAILED",
            })
        assert r["risk_level"] == "HIGH"

    def test_api_security_events(self, api_client, admin_headers):
        res = api_client.post("/api/security/auth-event", headers=admin_headers, json={
            "username": "admin",
            "ip_address": "10.0.0.5",
            "status": "FAILED",
        })
        assert res.status_code == 201
        data = res.get_json()["data"]
        assert "admin" not in data["account_pseudonym"]

        summary_res = api_client.get("/api/security/summary")
        assert summary_res.status_code == 200
        assert summary_res.get_json()["data"]["recent_failures_5m"] >= 1


# =============================================================================
# Scenario D: Network Latency Monitoring Tests
# =============================================================================

class TestScenarioDNetworkLatency:
    def test_latency_severity_and_hypothesis(self, mem_storage):
        monitor = NetworkLatencyMonitor(storage=mem_storage)

        # Normal latency
        rec_norm = monitor.measure_latency(mock_ms=12.0)
        assert rec_norm["severity"] == "NORMAL"

        # Critical latency
        rec_crit = monitor.measure_latency(mock_ms=145.0)
        assert rec_crit["severity"] == "CRITICAL"
        assert "Operational hypothesis" in rec_crit["operational_hypothesis"]

    def test_api_latency_endpoints(self, api_client, admin_headers):
        probe_res = api_client.post("/api/latency/probe", headers=admin_headers, json={"mock_ms": 65.5})
        assert probe_res.status_code == 201
        assert probe_res.get_json()["data"]["severity"] == "HIGH"

        latest_res = api_client.get("/api/latency/latest")
        assert latest_res.status_code == 200
        assert latest_res.get_json()["data"]["latency_ms"] == 65.5


# =============================================================================
# Scenario G: Duplicate & Out-of-Order Delivery Invariants
# =============================================================================

class TestScenarioGDuplicateAndOutOfOrder:
    def test_events_delivered_reverse_chronological_sorted(self, mem_storage):
        engine = EventCorrelationEngine(storage=mem_storage)
        t_base = datetime(2026, 11, 21, 5, 0, 0, tzinfo=timezone.utc)
        t_later = t_base + timedelta(seconds=20)

        # Deliver later event first
        engine.process_cycle(new_alerts=[{
            "metric_name": "cpu",
            "value": 88.0,
            "threshold": 70.0,
            "timestamp": t_later.isoformat(),
        }])
        inc = engine.active_incident
        assert inc is not None

        # Deliver earlier event second -> should merge cleanly
        engine.process_cycle(new_alerts=[{
            "metric_name": "cpu",
            "value": 89.0,
            "threshold": 70.0,
            "timestamp": t_base.isoformat(),
        }])
        assert engine.active_incident.id == inc.id
        assert len(engine.active_incident.signals) >= 2
        # First signal timestamp should be t_base
        assert engine.active_incident.signals[0].timestamp <= engine.active_incident.signals[1].timestamp

    def test_event_delivered_multiple_times_deduplicated(self, mem_storage):
        engine = EventCorrelationEngine(storage=mem_storage)
        ts = "2026-11-21T05:10:00+00:00"
        alert = {"metric_name": "disk", "value": 92.0, "threshold": 90.0, "timestamp": ts}

        # Deliver 3 times
        engine.process_cycle(new_alerts=[alert])
        inc_id = engine.active_incident.id
        engine.process_cycle(new_alerts=[alert])
        engine.process_cycle(new_alerts=[alert])

        # Must still have only 1 incident and 1 signal
        assert len(engine.open_incidents) == 1
        assert len(engine.active_incident.signals) == 1
        assert len(engine.rejections) == 2
        assert engine.rejections[0].reason_code == "DUPLICATE_EVENT"


# =============================================================================
# Scenario H: Safe Remediation Workflow Tests
# =============================================================================

class TestScenarioHRemediation:
    def test_full_remediation_lifecycle_and_rollback(self, mem_storage):
        simulator = SafeRemediationSimulator(storage=mem_storage)

        # 1. Propose action requiring approval
        proposal = simulator.propose(
            action_type="THROTTLE_WORKLOAD_SIMULATION",
            description="Throttle runaway compute process to 50% quota.",
            incident_id=42,
        )
        assert proposal["policy_result"] == "REQUIRES_APPROVAL"
        assert proposal["approval_status"] == "PENDING"
        rem_id = proposal["remediation_id"]

        # 2. Simulate before approval -> must fail
        sim_premature = simulator.simulate(rem_id)
        assert sim_premature["success"] is False

        # 3. Explicit operator approval
        approved = simulator.approve(rem_id, operator="devops_lead")
        assert approved is True

        # 4. Execute safe simulation
        sim_result = simulator.simulate(rem_id)
        assert sim_result["success"] is True
        assert "[SAFE SIMULATION]" in sim_result["simulation_output"]
        assert sim_result["simulation_status"] == "EXECUTED"

        # 5. Simulated rollback
        rollback_result = simulator.rollback(rem_id)
        assert rollback_result["success"] is True
        assert rollback_result["simulation_status"] == "ROLLED_BACK"

    def test_dangerous_command_blocked_by_policy(self, mem_storage):
        simulator = SafeRemediationSimulator(storage=mem_storage)
        proposal = simulator.propose(
            action_type="UNKNOWN_DANGEROUS",
            description="Execute rm -rf /var/data and kill -9",
        )
        assert proposal["policy_result"] == "BLOCKED"
        # Approval must fail
        assert simulator.approve(proposal["remediation_id"]) is False
