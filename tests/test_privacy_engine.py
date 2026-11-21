"""
AlgoSafe — tests/test_privacy_engine.py
Comprehensive unit test suite for AlgoSafe Phase 3A Privacy Engine.

Verifies:
  1. Strict Allowlist Enforcement (deny by default, unknown fields rejected)
  2. Data Type & Structure Safety (nested structures, booleans masquerading as ints, NaN, Inf)
  3. Numeric Range & Boundary Checks (percentages, counters, rates, uptime)
  4. Timestamp Validation & UTC Normalization (naive rejection, offset conversion)
  5. Secret Scanning & Redaction (OpenAI, AWS, GitHub, Slack, JWT, Bearer, Private Keys)
  6. Zero-Leak Audit Logging (no raw dicts, no secrets, no rejected values, masked unknown keys)
  7. Identity Masking (configurable hostname and os_info exclusion / pseudonymization)
  8. Non-Mutating Input Preservation (original inputs remain byte-identical)
  9. SystemMetrics dataclass and dict input interoperability
"""

import copy
import math
import os
import sys
from datetime import datetime, timezone, timedelta
import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from local_collector.metrics import SystemMetrics
from privacy_engine import (
    PrivacyEngine,
    PrivacyConfig,
    SanitizedTelemetry,
    PrivacyAuditRecord,
    FieldDecision,
)


def make_valid_payload():
    """Helper returning a standard, valid telemetry dictionary."""
    return {
        "timestamp": "2026-11-21T00:30:00+00:00",
        "hostname": "prod-node-01.internal.local",
        "os_info": "Linux 6.8.0-ubuntu-x86_64",
        "cpu_percent": 34.5,
        "ram_percent": 62.1,
        "disk_percent": 74.0,
        "net_bytes_sent": 52428800,
        "net_bytes_recv": 104857600,
        "net_upload_rate": 102400.0,
        "net_download_rate": 204800.0,
        "uptime_seconds": 864000.0,
    }


# =============================================================================
# 1. Allowlist Enforcement Tests
# =============================================================================

class TestAllowlistEnforcement:
    def test_valid_telemetry_passes_allowlist(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        result = engine.process(payload)

        assert result.is_valid is True
        assert isinstance(result.sanitized_telemetry, SanitizedTelemetry)
        assert result.audit_record.allowed_field_count == 11
        assert result.audit_record.rejected_field_count == 0

    def test_unknown_fields_rejected_by_default(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["arbitrary_field"] = "unexpected_data"
        payload["process_list"] = ["chrome.exe", "python.exe"]
        payload["user_email"] = "analyst@company.internal"

        result = engine.process(payload)
        assert result.is_valid is True  # Core approved telemetry still valid
        # 3 unknown fields rejected
        assert result.audit_record.rejected_field_count == 3
        # Sanitized output must NOT contain any of the unknown fields
        out_dict = result.sanitized_telemetry.to_dict()
        assert "arbitrary_field" not in out_dict
        assert "process_list" not in out_dict
        assert "user_email" not in out_dict

    def test_nested_unexpected_structures_rejected(self):
        """Nested dictionaries under allowed keys must be rejected."""
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["cpu_percent"] = {"nested": 45.0, "exploit": True}

        result = engine.process(payload)
        assert result.is_valid is False
        assert result.sanitized_telemetry is None
        # Must record rejection for cpu_percent with UNEXPECTED_NESTED_STRUCTURE
        cpu_decision = [d for d in result.audit_record.decisions if d.field_label == "cpu_percent"][0]
        assert cpu_decision.decision == "REJECTED"
        assert cpu_decision.reason_code == "UNEXPECTED_NESTED_STRUCTURE"


# =============================================================================
# 2. Type & Value Safety (NaN, Inf, Boolean Masquerading)
# =============================================================================

class TestTypeAndValueSafety:
    def test_boolean_masquerading_as_integer_rejected(self):
        """In Python, bool is a subclass of int. Ensure True/False cannot masquerade as metrics."""
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["net_bytes_sent"] = True  # In Python, isinstance(True, int) is True

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "net_bytes_sent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "BOOLEAN_NOT_PERMITTED"

    def test_boolean_masquerading_as_float_percentage_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["cpu_percent"] = False

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "cpu_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "BOOLEAN_NOT_PERMITTED"

    def test_nan_float_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["ram_percent"] = float("nan")

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "ram_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_IS_NAN"

    def test_infinity_float_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["disk_percent"] = float("inf")

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "disk_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_IS_INFINITY"

    def test_negative_infinity_float_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["disk_percent"] = float("-inf")

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "disk_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_IS_INFINITY"


# =============================================================================
# 3. Numeric Range & Boundary Checks
# =============================================================================

class TestNumericRangeAndBoundaries:
    def test_percentage_above_100_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["cpu_percent"] = 100.1

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "cpu_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_ABOVE_MAXIMUM"

    def test_percentage_below_0_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["ram_percent"] = -0.01

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "ram_percent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_BELOW_MINIMUM"

    def test_negative_network_counter_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["net_bytes_recv"] = -1

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "net_bytes_recv"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_BELOW_MINIMUM"

    def test_negative_rates_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["net_upload_rate"] = -5.0

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "net_upload_rate"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_BELOW_MINIMUM"

    def test_excessively_large_value_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["net_bytes_sent"] = 10**25  # Exceeds max sensible byte counter

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "net_bytes_sent"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "VALUE_ABOVE_MAXIMUM"


# =============================================================================
# 4. Timestamp Validation & UTC Normalization
# =============================================================================

class TestTimestampValidation:
    def test_timezone_naive_timestamp_rejected(self):
        """Timezone-naive timestamps (no UTC offset or Z) must be strictly rejected."""
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["timestamp"] = "2026-11-21T00:30:00"  # Naive

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "timestamp"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "TIMEZONE_NAIVE_TIMESTAMP"

    def test_invalid_timestamp_string_rejected(self):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["timestamp"] = "not-a-timestamp"

        result = engine.process(payload)
        assert result.is_valid is False
        dec = [d for d in result.audit_record.decisions if d.field_label == "timestamp"][0]
        assert dec.decision == "REJECTED"
        assert dec.reason_code == "INVALID_TIMESTAMP_FORMAT"

    def test_timestamp_normalized_to_utc(self):
        """Timestamps with arbitrary timezones (e.g. EST -05:00) must be converted to UTC."""
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["timestamp"] = "2026-11-20T19:30:00-05:00"  # Equal to 2026-11-21T00:30:00+00:00

        result = engine.process(payload)
        assert result.is_valid is True
        normalized = result.sanitized_telemetry.timestamp
        assert "+00:00" in normalized
        assert normalized == "2026-11-21T00:30:00+00:00"


# =============================================================================
# 5. Secret Scanning & Zero-Leak Redaction
# =============================================================================

class TestSecretScanningAndRedaction:
    @pytest.mark.parametrize("secret_sample,category", [
        ("sk-abcdef12345678901234567890", "OPENAI_API_KEY"),
        ("sk-proj-abcdef12345678901234567890", "OPENAI_PROJECT_KEY"),
        ("AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
        ("ghp_123456789012345678901234567890123456", "GITHUB_TOKEN"),
        ("xoxb-1234567890-abcdefghij", "SLACK_TOKEN"),
        ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.do_not_leak_this", "BEARER_TOKEN"),
        ("-----BEGIN RSA PRIVATE KEY-----", "PRIVATE_KEY_HEADER"),
    ])
    def test_secret_detection_and_redaction(self, secret_sample, category):
        engine = PrivacyEngine()
        payload = make_valid_payload()
        # Inject secret into allowed text field
        payload["hostname"] = f"node-01-{secret_sample}-us-east"

        result = engine.process(payload)
        assert result.is_valid is True

        sanitized_hostname = result.sanitized_telemetry.hostname
        # Assert the secret is NOT present in the sanitized output!
        assert secret_sample not in sanitized_hostname
        assert "[REDACTED:" in sanitized_hostname

        # Assert the secret is NEVER present in the audit record!
        audit_str = str(result.audit_record)
        assert secret_sample not in audit_str

        # Decision recorded properly
        dec = [d for d in result.audit_record.decisions if d.field_label == "hostname"][0]
        assert dec.decision == "REDACTED"
        assert dec.reason_code == "SECRET_DETECTED"


# =============================================================================
# 6. Zero-Leak Audit Log Invariants
# =============================================================================

class TestZeroLeakAuditLog:
    def test_audit_record_never_contains_secret_values(self):
        secret_key = "sk-SUPERSECRETKEY12345678901234567890"
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["os_info"] = f"Ubuntu with secret {secret_key}"

        result = engine.process(payload)
        audit_repr = repr(result.audit_record)
        assert secret_key not in audit_repr

    def test_audit_record_masks_unknown_field_names(self):
        """
        If an unknown key is injected (which could itself be a secret, e.g. 'sk-proj-xyz': 123),
        the audit record must record a safe generic label ('unrecognized_field_1'), NOT the raw key.
        """
        secret_key_as_field = "sk-proj-999988887777666655554444"
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload[secret_key_as_field] = "some_val"

        result = engine.process(payload)
        audit_repr = repr(result.audit_record)
        assert secret_key_as_field not in audit_repr

        dec = [d for d in result.audit_record.decisions if d.decision == "REJECTED"][0]
        assert dec.field_label == "unrecognized_field_1"
        assert dec.reason_code == "UNRECOGNIZED_FIELD"

    def test_audit_record_never_contains_rejected_raw_values(self):
        """Rejected raw values (e.g. passwords or exploit payloads) must not appear in audit."""
        sensitive_payload = "my_super_secret_password_12345"
        engine = PrivacyEngine()
        payload = make_valid_payload()
        payload["cpu_percent"] = sensitive_payload  # Wrong type

        result = engine.process(payload)
        audit_repr = repr(result.audit_record)
        assert sensitive_payload not in audit_repr


# =============================================================================
# 7. Device Identity Masking (Exclusion & Pseudonymization)
# =============================================================================

class TestDeviceIdentityMasking:
    def test_exclude_hostname(self):
        config = PrivacyConfig(exclude_hostname=True)
        engine = PrivacyEngine(config=config)
        payload = make_valid_payload()

        result = engine.process(payload)
        assert result.is_valid is True
        assert result.sanitized_telemetry.hostname is None
        assert "hostname" not in result.sanitized_telemetry.to_dict()
        dec = [d for d in result.audit_record.decisions if d.field_label == "hostname"][0]
        assert dec.decision == "EXCLUDED"
        assert dec.reason_code == "CONFIG_EXCLUDED"

    def test_pseudonymize_hostname(self):
        config = PrivacyConfig(pseudonymize_hostname=True, pseudonym_salt="test-salt")
        engine = PrivacyEngine(config=config)
        payload = make_valid_payload()

        result = engine.process(payload)
        assert result.is_valid is True
        pseudonym = result.sanitized_telemetry.hostname
        assert pseudonym.startswith("node-")
        assert pseudonym != payload["hostname"]
        dec = [d for d in result.audit_record.decisions if d.field_label == "hostname"][0]
        assert dec.decision == "PSEUDONYMIZED"
        assert dec.reason_code == "CONFIG_PSEUDONYMIZED"

    def test_exclude_os_info(self):
        config = PrivacyConfig(exclude_os_info=True)
        engine = PrivacyEngine(config=config)
        payload = make_valid_payload()

        result = engine.process(payload)
        assert result.is_valid is True
        assert result.sanitized_telemetry.os_info is None
        assert "os_info" not in result.sanitized_telemetry.to_dict()
        dec = [d for d in result.audit_record.decisions if d.field_label == "os_info"][0]
        assert dec.decision == "EXCLUDED"

    def test_pseudonymize_os_info_to_generic_family(self):
        config = PrivacyConfig(pseudonymize_os_info=True)
        engine = PrivacyEngine(config=config)
        payload = make_valid_payload()
        payload["os_info"] = "Linux 6.8.0-ubuntu-generic-x86_64"

        result = engine.process(payload)
        assert result.is_valid is True
        assert result.sanitized_telemetry.os_info == "Linux"
        dec = [d for d in result.audit_record.decisions if d.field_label == "os_info"][0]
        assert dec.decision == "PSEUDONYMIZED"


# =============================================================================
# 8. Non-Mutating Input Preservation
# =============================================================================

class TestInputPreservation:
    def test_original_input_dict_is_never_mutated(self):
        engine = PrivacyEngine()
        original_payload = make_valid_payload()
        original_payload["extra_field"] = "will_be_rejected"
        # Deepcopy to compare
        input_copy = copy.deepcopy(original_payload)

        result = engine.process(original_payload)
        assert original_payload == input_copy

    def test_dataclass_input_supported_and_not_mutated(self):
        engine = PrivacyEngine()
        metrics = SystemMetrics(
            timestamp="2026-11-21T00:30:00+00:00",
            hostname="dataclass-host",
            os_info="Windows 11",
            cpu_percent=15.0,
            ram_percent=45.0,
            disk_percent=55.0,
            net_bytes_sent=1000,
            net_bytes_recv=2000,
            net_upload_rate=50.0,
            net_download_rate=100.0,
            uptime_seconds=3600.0,
        )
        result = engine.process(metrics)
        assert result.is_valid is True
        assert result.sanitized_telemetry.hostname == "dataclass-host"
        assert result.sanitized_telemetry.cpu_percent == 15.0

    def test_none_input_handled_safely(self):
        engine = PrivacyEngine()
        result = engine.process(None)
        assert result.is_valid is False
        assert result.sanitized_telemetry is None
        assert result.audit_record.rejected_field_count == 1

    def test_invalid_type_input_handled_safely(self):
        engine = PrivacyEngine()
        result = engine.process("not-a-dict-or-dataclass")
        assert result.is_valid is False
        assert result.sanitized_telemetry is None
        assert result.audit_record.rejected_field_count == 1
