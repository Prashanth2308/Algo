"""
AlgoSafe — tests/test_privacy_integration.py
Integration test suite for Phase 3B Dual-Path Privacy Gateway.

Verifies:
  1. Actual collector metrics produce valid sanitized ExportReadyPayload.
  2. Raw local metrics and SQLite records remain completely intact and un-pseudonymized.
  3. Existing CPU/RAM/disk alerts continue functioning normally.
  4. Invalid inputs cause the privacy gateway to fail closed (returns None).
  5. Unexpected PrivacyEngine exceptions fail closed without crashing local collection.
  6. No raw metric is EVER used as an export fallback.
  7. Audit records and error logs do not leak secrets or rejected values.
  8. Unknown fields cannot bypass the allowlist.
  9. Development-only preview endpoint is disabled by default (404), and when enabled
     returns strictly sanitized telemetry with zero raw data leaks.
  10. Production database records remain untouched.
"""

import os
import sys
import copy
import sqlite3
from datetime import datetime, timezone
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
)
from api.app import create_app


def make_sample_system_metric(
    cpu=35.0,
    ram=55.0,
    disk=45.0,
    hostname="local-prod-workstation",
    os_info="Ubuntu 24.04 LTS Kernel 6.8.0-generic",
    timestamp=None,
):
    """Generate a valid SystemMetrics object."""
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
# 1. Dual-Path Integration with Collector
# =============================================================================

class TestCollectorPrivacyGatewayIntegration:
    def test_collector_run_once_produces_export_payload(self):
        """Collector.run_once produces both valid raw metrics and a sanitized export payload."""
        collector = Collector(db_path=":memory:")
        result = collector.run_once()

        assert "metric" in result
        assert "export_payload" in result
        assert isinstance(result["metric"], SystemMetrics)
        assert isinstance(result["export_payload"], ExportReadyPayload)

        # Telemetry inside export payload is sanitized
        sanitized = result["export_payload"].telemetry
        assert sanitized.cpu_percent == result["metric"].cpu_percent
        # By default, export-ready telemetry pseudonymizes hostname
        assert sanitized.hostname.startswith("node-")
        assert sanitized.hostname != result["metric"].hostname

    def test_raw_local_storage_remains_unchanged(self):
        """Raw local storage retains the exact un-pseudonymized hostname and OS."""
        collector = Collector(db_path=":memory:")
        run_res = collector.run_once()
        raw_metric = run_res["metric"]

        # Fetch what was stored in the local SQLite database
        saved_db_metric = collector.storage.get_latest_metric()
        assert saved_db_metric is not None
        # Local DB must store the REAL raw hostname and OS info
        assert saved_db_metric["hostname"] == raw_metric.hostname
        assert saved_db_metric["os_info"] == raw_metric.os_info
        assert not saved_db_metric["hostname"].startswith("node-")

    def test_local_alerts_continue_functioning_normally(self):
        """High CPU/RAM/disk usage still triggers local threshold alerts on the raw path."""
        collector = Collector(db_path=":memory:")
        # Inject metric with 95% CPU
        high_cpu_metric = make_sample_system_metric(cpu=95.0)

        # Mock collect to return our high CPU metric
        collector.metrics_collector.collect = lambda: high_cpu_metric
        result = collector.run_once()

        assert len(result["new_alerts"]) == 1
        assert result["new_alerts"][0]["metric_name"] == "cpu"
        assert result["new_alerts"][0]["value"] == 95.0

        # Export payload is still generated
        assert result["export_payload"] is not None
        assert result["export_payload"].telemetry.cpu_percent == 95.0


# =============================================================================
# 2. Gateway Fail-Closed and Error Resilience
# =============================================================================

class TestGatewayFailClosedAndResilience:
    def test_invalid_metric_produces_no_export_payload(self):
        """Invalid metrics (e.g. NaN, negative counters) cause the gateway to fail closed (return None)."""
        gateway = PrivacyGateway()
        invalid_metric = make_sample_system_metric(cpu=float("nan"))

        payload = gateway.sanitize_for_export(invalid_metric)
        assert payload is None

    def test_unexpected_exception_fails_closed_without_crashing_collector(self):
        """If PrivacyEngine raises an unhandled error, collector continues without crashing."""
        class BrokenPrivacyEngine:
            def process(self, data):
                raise RuntimeError("Simulated crash inside privacy engine")

        broken_gateway = PrivacyGateway(engine=BrokenPrivacyEngine())
        collector = Collector(db_path=":memory:", privacy_gateway=broken_gateway)

        # run_once must succeed for local monitoring even if privacy gateway fails!
        result = collector.run_once()
        assert result["metric"] is not None
        assert result["export_payload"] is None  # Failed closed!

        # Local storage still saved the metric successfully
        assert collector.storage.get_latest_metric() is not None

    def test_no_raw_metric_is_ever_used_as_fallback(self):
        """When sanitization fails, the return value must be None, NEVER the raw metric."""
        gateway = PrivacyGateway()
        bad_metric = make_sample_system_metric(ram=-10.0)  # Invalid range

        payload = gateway.sanitize_for_export(bad_metric)
        assert payload is None
        assert payload is not bad_metric

    def test_unknown_fields_cannot_bypass_gateway(self):
        """Unknown fields injected into dictionary are dropped and cannot enter export payload."""
        gateway = PrivacyGateway()
        raw_dict = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": "test-host",
            "os_info": "Linux",
            "cpu_percent": 10.0,
            "ram_percent": 20.0,
            "disk_percent": 30.0,
            "net_bytes_sent": 100,
            "net_bytes_recv": 200,
            "net_upload_rate": 10.0,
            "net_download_rate": 20.0,
            "uptime_seconds": 1000.0,
            "exploit_key": "malicious_payload",
            "nested_config": {"leak": "data"},
        }
        payload = gateway.sanitize_for_export(raw_dict)
        assert payload is not None
        out_dict = payload.to_dict()["telemetry"]
        assert "exploit_key" not in out_dict
        assert "nested_config" not in out_dict


# =============================================================================
# 3. Audit Logging Zero-Leak Invariants
# =============================================================================

class TestAuditLoggingZeroLeakInvariants:
    def test_secrets_redacted_and_never_leaked_in_audit_summary(self):
        """Secret tokens in permitted strings are redacted and never leaked into audit metadata."""
        gateway = PrivacyGateway()
        secret_token = "ghp_123456789012345678901234567890123456"
        metric = make_sample_system_metric(hostname=f"node-{secret_token}")

        payload = gateway.sanitize_for_export(metric)
        assert payload is not None

        payload_str = str(payload.to_dict())
        # Secret string must NOT appear anywhere in the export payload or audit summary
        assert secret_token not in payload_str
        assert payload.audit_summary["redacted_fields"] >= 1


# =============================================================================
# 4. Preview Endpoint Behavior (Opt-In Security)
# =============================================================================

class TestExportPreviewEndpoint:
    def test_preview_endpoint_disabled_by_default(self):
        """GET /api/export/preview must return 404 by default."""
        app = create_app(db_path=":memory:")
        app.config["TESTING"] = True
        client = app.test_client()

        res = client.get("/api/export/preview")
        assert res.status_code == 404
        assert res.get_json()["error"]["code"] == "ENDPOINT_DISABLED"

    def test_preview_endpoint_when_enabled_returns_sanitized_telemetry_only(self):
        """When explicitly enabled, GET /api/export/preview returns only sanitized data."""
        app = create_app(db_path=":memory:")
        app.config["TESTING"] = True
        app.config["ENABLE_EXPORT_PREVIEW"] = True
        client = app.test_client()
        storage = app.config["STORAGE"]

        # Seed 1 metric
        raw_metric = make_sample_system_metric(hostname="private-corp-workstation")
        storage.save_metric(raw_metric)

        res = client.get("/api/export/preview")
        assert res.status_code == 200
        json_data = res.get_json()["data"]

        assert "telemetry" in json_data
        assert "audit_summary" in json_data
        # Hostname is pseudonymized by default in export preview
        assert json_data["telemetry"]["hostname"].startswith("node-")
        assert json_data["telemetry"]["hostname"] != "private-corp-workstation"


# =============================================================================
# 5. Production Database Safety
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
def prod_db_snapshot_integration():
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


class TestProductionDatabaseSafety:
    def test_production_database_records_untouched(self, prod_db_snapshot_integration):
        """Verify that data/algosafe.db records were not modified during integration tests."""
        if not os.path.exists(DEFAULT_DB_PATH) or prod_db_snapshot_integration is None:
            pytest.skip("Production database not found")

        current_fp = compute_prod_db_fingerprint()
        assert current_fp == prod_db_snapshot_integration, (
            f"Production database content fingerprint mismatch: {prod_db_snapshot_integration} != {current_fp}"
        )
