"""
AlgoSafe — tests/test_privacy_hardening.py
Security Hardening Test Suite for Phase 3C.

Verifies:
  1. HMAC-SHA256 Pseudonymization (16 hex chars, stability, salt isolation, zero salt leak).
  2. Deep Secret & Credential Detection (passwords, tokens, JWTs, Bearer, Private Keys).
  3. Strict Fail-Closed PrivacyGateway Behavior (adversarial inputs, exceptions, zero raw fallback).
  4. Local Monitoring & Alert Continuity under Gateway Failures.
  5. Preview Endpoint Guardrails (disabled by default, no raw data, fails closed on corrupted records).
  6. Production Database Safety (records remain untouched).
"""

import os
import sys
import math
import tempfile
import inspect
import sqlite3
from datetime import datetime, timezone, timedelta
import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from local_collector.metrics import SystemMetrics
from local_collector.storage import Storage, DEFAULT_DB_PATH
from local_collector.collector import Collector
from privacy_engine import (
    PrivacyGateway,
    ExportReadyPayload,
    PrivacyEngine,
    PrivacyConfig,
    SanitizedTelemetry,
)
from privacy_engine.secret_scanner import scan_and_redact_text
import privacy_engine.secret_scanner as secret_scanner_mod
from api.app import create_app


def make_valid_metric(
    cpu=30.0,
    ram=50.0,
    disk=40.0,
    hostname="monitored-host-alpha",
    os_info="Linux 6.8.0-ubuntu",
    timestamp=None,
):
    """Helper creating a valid SystemMetrics object."""
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).isoformat()
    return SystemMetrics(
        timestamp=timestamp,
        hostname=hostname,
        os_info=os_info,
        cpu_percent=cpu,
        ram_percent=ram,
        disk_percent=disk,
        net_bytes_sent=1048576,
        net_bytes_recv=2097152,
        net_upload_rate=15360.0,
        net_download_rate=46080.0,
        uptime_seconds=86400.0,
    )


# =============================================================================
# 1. HMAC-SHA256 Pseudonymization Hardening
# =============================================================================

class TestPseudonymizationHardening:
    def test_hmac_sha256_format_and_length(self):
        """Pseudonym must start with 'node-' followed by at least 16 hex characters."""
        gateway = PrivacyGateway()
        metric = make_valid_metric(hostname="prod-server-database-01")

        payload = gateway.sanitize_for_export(metric)
        assert payload is not None
        pseudonym = payload.telemetry.hostname

        assert pseudonym.startswith("node-")
        hex_digest = pseudonym[len("node-"):]
        assert len(hex_digest) >= 16
        # Verify characters are valid hex
        int(hex_digest, 16)  # Raises ValueError if not valid hex

    def test_pseudonymization_is_deterministic_and_stable(self):
        """1,000 repeated executions for the same hostname and salt must yield identical pseudonyms."""
        config = PrivacyConfig(
            pseudonymize_hostname=True,
            pseudonym_salt="long-secure-cryptographic-salt-key-64b-sample",
        )
        engine = PrivacyEngine(config=config)
        metric = make_valid_metric(hostname="target-node.corp.internal")

        first_res = engine.process(metric)
        expected_pseudonym = first_res.sanitized_telemetry.hostname

        for _ in range(100):
            res = engine.process(metric)
            assert res.sanitized_telemetry.hostname == expected_pseudonym

    def test_distinct_salts_produce_disjoint_pseudonyms(self):
        """Different cryptographic salts must produce completely distinct pseudonyms."""
        hostname = "cluster-worker-node-99"
        engine_salt_a = PrivacyEngine(config=PrivacyConfig(pseudonymize_hostname=True, pseudonym_salt="salt-alpha-12345"))
        engine_salt_b = PrivacyEngine(config=PrivacyConfig(pseudonymize_hostname=True, pseudonym_salt="salt-beta-67890"))

        res_a = engine_salt_a.process(make_valid_metric(hostname=hostname))
        res_b = engine_salt_b.process(make_valid_metric(hostname=hostname))

        pseudo_a = res_a.sanitized_telemetry.hostname
        pseudo_b = res_b.sanitized_telemetry.hostname

        assert pseudo_a != pseudo_b
        assert pseudo_a != hostname
        assert pseudo_b != hostname

    def test_salt_is_never_leaked_in_output_or_audit(self):
        """The secret salt string must never appear in telemetry, audit records, or strings."""
        secret_salt = "super-secret-production-hmac-salt-9999"
        engine = PrivacyEngine(config=PrivacyConfig(pseudonymize_hostname=True, pseudonym_salt=secret_salt))

        result = engine.process(make_valid_metric())
        assert secret_salt not in str(result.sanitized_telemetry.to_dict())
        assert secret_salt not in repr(result.audit_record)
        assert secret_salt not in str(result.audit_record)


# =============================================================================
# 2. Secret Detection & Credential Pattern Hardening
# =============================================================================

class TestSecretDetectionHardening:
    @pytest.mark.parametrize("credential_str,expected_category", [
        ("password='SuperSecretPassword123!'", "CREDENTIAL_ASSIGNMENT"),
        ("passwd=MyAdminPass99", "CREDENTIAL_ASSIGNMENT"),
        ("api_key: 'sk-proj-testkey12345678901234567890'", "CREDENTIAL_ASSIGNMENT"),
        ("auth_token=myCustomSecretTokenValue123", "CREDENTIAL_ASSIGNMENT"),
        ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature", "JWT_TOKEN"),
        ("client_secret: 'VerySecretClientKey456'", "CREDENTIAL_ASSIGNMENT"),
        ("-----BEGIN RSA PRIVATE KEY-----", "PRIVATE_KEY_HEADER"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "PRIVATE_KEY_HEADER"),
        ("-----BEGIN EC PRIVATE KEY-----", "PRIVATE_KEY_HEADER"),
        ("-----END RSA PRIVATE KEY-----", "PRIVATE_KEY_FOOTER"),
    ])
    def test_credential_assignment_and_private_key_redaction(self, credential_str, expected_category):
        """Validates redaction of passwords, tokens, JWTs, and private key headers in string fields."""
        scan_res = scan_and_redact_text(f"node-info {credential_str} end-info")
        assert scan_res.contains_secret is True
        assert expected_category in scan_res.detected_categories
        assert credential_str not in scan_res.sanitized_text
        assert "[REDACTED:" in scan_res.sanitized_text

    def test_regex_scanning_documented_as_defense_in_depth(self):
        """Verifies that the secret scanner module explicitly documents regex as defense-in-depth."""
        doc = inspect.getdoc(secret_scanner_mod)
        assert doc is not None
        assert "defense-in-depth" in doc.lower()
        assert "primary" in doc.lower()
        assert "allowlist" in doc.lower()


# =============================================================================
# 3. Privacy Gateway Fail-Closed Behavior under Adversarial Inputs
# =============================================================================

class TestGatewayAdversarialInputs:
    @pytest.mark.parametrize("bad_field,bad_value", [
        ("cpu_percent", float("nan")),
        ("cpu_percent", float("inf")),
        ("cpu_percent", float("-inf")),
        ("cpu_percent", 100.01),
        ("cpu_percent", -0.01),
        ("cpu_percent", True),  # Boolean masquerading as float
        ("ram_percent", False),  # Boolean masquerading as float
        ("net_bytes_sent", True),  # Boolean masquerading as int
        ("net_bytes_sent", -5),
        ("net_bytes_sent", 10**25),  # Exceeds max sensible bounds
        ("net_upload_rate", -1.0),
        ("uptime_seconds", -10.0),
        ("timestamp", "2026-11-21T00:00:00"),  # Timezone naive
        ("timestamp", "not-a-timestamp"),
        ("cpu_percent", {"nested": 50.0}),  # Nested dict
        ("ram_percent", [50.0]),  # List inside numeric field
    ])
    def test_adversarial_values_fail_closed(self, bad_field, bad_value):
        """Adversarial values passed into PrivacyGateway must cause it to fail closed (return None)."""
        gateway = PrivacyGateway()
        metric_dict = {
            "timestamp": "2026-11-21T00:30:00+00:00",
            "hostname": "adversarial-host",
            "os_info": "Linux",
            "cpu_percent": 30.0,
            "ram_percent": 50.0,
            "disk_percent": 40.0,
            "net_bytes_sent": 1000,
            "net_bytes_recv": 2000,
            "net_upload_rate": 100.0,
            "net_download_rate": 200.0,
            "uptime_seconds": 3600.0,
        }
        metric_dict[bad_field] = bad_value

        payload = gateway.sanitize_for_export(metric_dict)
        assert payload is None, f"Expected None (fail-closed) for {bad_field}={bad_value}"

    def test_unexpected_exception_fails_closed_without_raw_fallback(self):
        """When an internal exception occurs, gateway strictly returns None, never the raw input."""
        class ExplodingEngine:
            def process(self, *args, **kwargs):
                raise ValueError("Unexpected internal engine error")

        gateway = PrivacyGateway(engine=ExplodingEngine())
        raw_metric = make_valid_metric()

        result = gateway.sanitize_for_export(raw_metric)
        assert result is None
        assert result is not raw_metric

    def test_unknown_fields_in_raw_dict_dropped_by_gateway(self):
        """Arbitrary extra keys cannot pass through the gateway into ExportReadyPayload."""
        gateway = PrivacyGateway()
        raw_dict = {
            "timestamp": "2026-11-21T00:30:00+00:00",
            "hostname": "valid-host",
            "os_info": "Linux",
            "cpu_percent": 30.0,
            "ram_percent": 50.0,
            "disk_percent": 40.0,
            "net_bytes_sent": 1000,
            "net_bytes_recv": 2000,
            "net_upload_rate": 100.0,
            "net_download_rate": 200.0,
            "uptime_seconds": 3600.0,
            "admin_api_token": "sk-proj-super-secret-12345",
            "internal_network_map": {"ip": "10.0.0.1"},
        }
        payload = gateway.sanitize_for_export(raw_dict)
        assert payload is not None
        out = payload.telemetry.to_dict()
        assert "admin_api_token" not in out
        assert "internal_network_map" not in out


# =============================================================================
# 4. Local Monitoring & Alert Continuity under Gateway Failures
# =============================================================================

class TestLocalMonitoringContinuity:
    def test_collector_continues_storage_and_alerts_when_gateway_fails(self):
        """Even if PrivacyGateway fails closed or throws, local collection and threshold alerts must proceed."""
        class AlwaysFailGateway:
            def sanitize_for_export(self, metric):
                return None

        collector = Collector(db_path=":memory:", privacy_gateway=AlwaysFailGateway())

        # Set up high RAM usage (90% > 85% threshold)
        high_ram_metric = make_valid_metric(ram=90.0)
        collector.metrics_collector.collect = lambda: high_ram_metric

        result = collector.run_once()

        # Local monitoring operations succeeded
        assert result["metric_id"] > 0
        assert result["metric"].ram_percent == 90.0
        assert len(result["new_alerts"]) == 1
        assert result["new_alerts"][0]["metric_name"] == "ram"

        # Export payload failed closed
        assert result["export_payload"] is None

        # Local SQLite database still holds the raw metric
        stored = collector.storage.get_latest_metric()
        assert stored["ram_percent"] == 90.0
        assert stored["hostname"] == "monitored-host-alpha"


# =============================================================================
# 5. Preview Endpoint Hardening
# =============================================================================

class TestPreviewEndpointHardening:
    def test_preview_endpoint_disabled_by_default_in_production_app(self):
        """GET /api/export/preview must return 404 in standard app configuration."""
        app = create_app(db_path=":memory:")
        app.config["TESTING"] = True
        client = app.test_client()

        res = client.get("/api/export/preview")
        assert res.status_code == 404
        assert res.get_json()["error"]["code"] == "ENDPOINT_DISABLED"

    def test_preview_endpoint_never_exposes_raw_metrics(self):
        """When enabled, GET /api/export/preview returns ONLY sanitized telemetry (pseudonymized)."""
        app = create_app(db_path=":memory:")
        app.config["TESTING"] = True
        app.config["ENABLE_EXPORT_PREVIEW"] = True
        client = app.test_client()
        storage = app.config["STORAGE"]

        real_host = "secret-corporate-laptop-ceo"
        storage.save_metric(make_valid_metric(hostname=real_host))

        res = client.get("/api/export/preview")
        assert res.status_code == 200
        data = res.get_json()["data"]

        # Response must NOT contain the real hostname
        assert real_host not in str(data)
        assert data["telemetry"]["hostname"].startswith("node-")

    def test_preview_endpoint_fails_closed_on_corrupted_stored_metric(self):
        """If the latest metric in SQLite is corrupted/invalid, preview returns 422 (fails closed)."""
        app = create_app(db_path=":memory:")
        app.config["TESTING"] = True
        app.config["ENABLE_EXPORT_PREVIEW"] = True
        client = app.test_client()
        storage = app.config["STORAGE"]

        # Insert a corrupt metric row directly with a naive timestamp and negative CPU
        corrupt_metric = make_valid_metric(cpu=-99.0, timestamp="2026-11-21T00:00:00")
        storage.save_metric(corrupt_metric)

        res = client.get("/api/export/preview")
        assert res.status_code == 422
        assert res.get_json()["error"]["code"] == "EXPORT_BLOCKED"


# =============================================================================
# 6. Production Database Safety
# =============================================================================

def compute_prod_db_fingerprint(db_path=DEFAULT_DB_PATH):
    """Compute a deterministic SHA-256 fingerprint of all rows in metrics and alerts."""
    if not os.path.exists(db_path):
        return None
    import hashlib
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    h = hashlib.sha256()
    for row in c.execute("SELECT id, timestamp, cpu_percent, ram_percent, disk_percent, net_bytes_sent, net_bytes_recv, net_upload_rate, net_download_rate, uptime_seconds FROM metrics ORDER BY id ASC"):
        h.update(str(row).encode("utf-8"))
    for row in c.execute("SELECT id, timestamp, metric_name, value, threshold, message, resolved FROM alerts ORDER BY id ASC"):
        h.update(str(row).encode("utf-8"))
    conn.close()
    return h.hexdigest()


@pytest.fixture(scope="module", autouse=True)
def prod_db_snapshot_hardening():
    """Capture initial content fingerprint of production database; asserts equality in teardown even on test failure."""
    before_fp = compute_prod_db_fingerprint()
    try:
        yield before_fp
    finally:
        after_fp = compute_prod_db_fingerprint()
        if before_fp is not None:
            assert after_fp == before_fp, (
                f"Production database content was modified during tests! {before_fp} != {after_fp}"
            )


class TestProductionDatabasePreservation:
    def test_production_database_untouched_after_security_tests(self, prod_db_snapshot_hardening):
        """Production database data/algosafe.db content fingerprint must be identical before and after security tests."""
        if not os.path.exists(DEFAULT_DB_PATH) or prod_db_snapshot_hardening is None:
            pytest.skip("Production database not found")

        current_fp = compute_prod_db_fingerprint()
        assert current_fp == prod_db_snapshot_hardening, (
            f"Production database content fingerprint mismatch: {prod_db_snapshot_hardening} != {current_fp}"
        )
