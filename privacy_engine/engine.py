"""
AlgoSafe — privacy_engine/engine.py
Core implementation of the Privacy Engine.

Implements the strict, deterministic sanitization pipeline:
  1. Inspect input (defensive copy, non-mutating).
  2. Reject unknown fields and unexpected nested structures.
  3. Validate types, numeric ranges, and timestamps (reject NaN/Inf/bool).
  4. Scan permitted string values for secrets and redact.
  5. Apply device identity masking (hostname & os_info exclusion/pseudonymization).
  6. Produce strictly sanitized, immutable output.
  7. Generate metadata-only audit records with zero secret leaks.
"""

import copy
import hashlib
import hmac
from datetime import datetime, timezone
from dataclasses import dataclass, asdict, is_dataclass
from typing import Any, Dict, Optional, List, Tuple, Union

from privacy_engine.config import PrivacyConfig
from privacy_engine.allowlist import APPROVED_FIELD_SPECS, APPROVED_TELEMETRY_FIELDS
from privacy_engine.validator import validate_field
from privacy_engine.secret_scanner import scan_and_redact_text
from privacy_engine.audit import FieldDecision, PrivacyAuditRecord


@dataclass(frozen=True)
class SanitizedTelemetry:
    """
    Immutable container holding strictly approved, validated, and sanitized telemetry.

    Zero unknown fields, zero secrets, zero arbitrary dictionary payloads can exist here.
    """
    timestamp: str
    cpu_percent: float
    ram_percent: float
    disk_percent: float
    net_bytes_sent: int
    net_bytes_recv: int
    net_upload_rate: float
    net_download_rate: float
    uptime_seconds: float
    hostname: Optional[str] = None
    os_info: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert sanitized telemetry to a dictionary, omitting excluded None fields."""
        data = asdict(self)
        return {k: v for k, v in data.items() if v is not None}


@dataclass(frozen=True)
class PrivacyResult:
    """The complete result returned by PrivacyEngine.process()."""
    sanitized_telemetry: Optional[SanitizedTelemetry]
    audit_record: PrivacyAuditRecord
    is_valid: bool


class PrivacyEngine:
    """
    Local-first privacy engine enforcing allowlists, type safety, secret redaction,
    and metadata-only audit logging.
    """

    def __init__(self, config: Optional[PrivacyConfig] = None):
        self.config = config or PrivacyConfig()

    def process(self, raw_input: Union[Dict[str, Any], Any]) -> PrivacyResult:
        """
        Execute the complete privacy pipeline on the provided raw telemetry input.

        Guarantees:
          - Does NOT modify the raw_input object.
          - Rejects unknown fields and nested structures.
          - Redacts recognized secrets in permitted strings.
          - Never records raw values or secrets in the audit record.
        """
        audit_time = datetime.now(timezone.utc).isoformat()
        decisions: List[FieldDecision] = []

        # 1. Inspect input & make a defensive shallow/deep copy
        if raw_input is None:
            audit = PrivacyAuditRecord(
                timestamp=audit_time,
                input_field_count=0,
                allowed_field_count=0,
                rejected_field_count=1,
                redacted_field_count=0,
                excluded_field_count=0,
                pseudonymized_field_count=0,
                decisions=(FieldDecision("input", "REJECTED", "INPUT_IS_NONE"),),
            )
            return PrivacyResult(sanitized_telemetry=None, audit_record=audit, is_valid=False)

        if is_dataclass(raw_input):
            input_dict = asdict(raw_input)
        elif isinstance(raw_input, dict):
            # Defensive copy: ensure we never mutate the user's original dictionary
            input_dict = copy.deepcopy(raw_input)
        else:
            audit = PrivacyAuditRecord(
                timestamp=audit_time,
                input_field_count=0,
                allowed_field_count=0,
                rejected_field_count=1,
                redacted_field_count=0,
                excluded_field_count=0,
                pseudonymized_field_count=0,
                decisions=(FieldDecision("input", "REJECTED", "INPUT_NOT_DICT_OR_DATACLASS"),),
            )
            return PrivacyResult(sanitized_telemetry=None, audit_record=audit, is_valid=False)

        total_input_fields = len(input_dict)
        sanitized_fields: Dict[str, Any] = {}
        has_validation_failure = False
        unrecognized_idx = 1

        allowed_count = 0
        rejected_count = 0
        redacted_count = 0
        excluded_count = 0
        pseudonymized_count = 0

        # 2. Iterate through input fields
        for key, val in input_dict.items():
            # Check allowlist
            if key not in APPROVED_TELEMETRY_FIELDS:
                # Security Rule: Do NOT log the raw unknown key name if it might be a secret.
                # Use a safe generic label 'unrecognized_field_<n>'
                safe_label = f"unrecognized_field_{unrecognized_idx}"
                unrecognized_idx += 1
                decisions.append(
                    FieldDecision(
                        field_label=safe_label,
                        decision="REJECTED",
                        reason_code="UNRECOGNIZED_FIELD",
                    )
                )
                rejected_count += 1
                continue

            spec = APPROVED_FIELD_SPECS[key]

            # 3. Validation: type, nested structures, NaN/Inf, range, timestamp
            val_result = validate_field(key, val, spec)
            if not val_result.is_valid:
                has_validation_failure = True
                decisions.append(
                    FieldDecision(
                        field_label=key,
                        decision="REJECTED",
                        reason_code=val_result.reason_code,
                    )
                )
                rejected_count += 1
                continue

            clean_val = val_result.validated_value

            # 4. Scan permitted string values for secrets
            if spec.is_string and isinstance(clean_val, str):
                scan_res = scan_and_redact_text(clean_val)
                if scan_res.contains_secret:
                    clean_val = scan_res.sanitized_text
                    decisions.append(
                        FieldDecision(
                            field_label=key,
                            decision="REDACTED",
                            reason_code="SECRET_DETECTED",
                            category=",".join(scan_res.detected_categories),
                        )
                    )
                    redacted_count += 1
                else:
                    # Clean string
                    pass

            # 5. Device identity masking (hostname & os_info)
            if key == "hostname":
                if self.config.exclude_hostname:
                    decisions.append(
                        FieldDecision(
                            field_label=key,
                            decision="EXCLUDED",
                            reason_code="CONFIG_EXCLUDED",
                        )
                    )
                    excluded_count += 1
                    continue
                elif self.config.pseudonymize_hostname:
                    # Generate deterministic pseudonym using HMAC-SHA256 with 16 hex characters
                    raw_hmac = hmac.new(
                        self.config.pseudonym_salt.encode(),
                        clean_val.encode(),
                        hashlib.sha256,
                    ).hexdigest()[:16]
                    clean_val = f"node-{raw_hmac}"
                    decisions.append(
                        FieldDecision(
                            field_label=key,
                            decision="PSEUDONYMIZED",
                            reason_code="CONFIG_PSEUDONYMIZED",
                        )
                    )
                    pseudonymized_count += 1
                else:
                    if not any(d.field_label == key for d in decisions):
                        decisions.append(
                            FieldDecision(
                                field_label=key,
                                decision="ALLOWED",
                                reason_code="APPROVED_ALLOWLIST",
                            )
                        )
                        allowed_count += 1

            elif key == "os_info":
                if self.config.exclude_os_info:
                    decisions.append(
                        FieldDecision(
                            field_label=key,
                            decision="EXCLUDED",
                            reason_code="CONFIG_EXCLUDED",
                        )
                    )
                    excluded_count += 1
                    continue
                elif self.config.pseudonymize_os_info:
                    # Normalize to generic family
                    lower_val = clean_val.lower()
                    if "windows" in lower_val:
                        clean_val = "Windows"
                    elif "darwin" in lower_val or "mac" in lower_val:
                        clean_val = "macOS"
                    elif "linux" in lower_val:
                        clean_val = "Linux"
                    else:
                        clean_val = "GenericOS"
                    decisions.append(
                        FieldDecision(
                            field_label=key,
                            decision="PSEUDONYMIZED",
                            reason_code="CONFIG_PSEUDONYMIZED",
                        )
                    )
                    pseudonymized_count += 1
                else:
                    if not any(d.field_label == key for d in decisions):
                        decisions.append(
                            FieldDecision(
                                field_label=key,
                                decision="ALLOWED",
                                reason_code="APPROVED_ALLOWLIST",
                            )
                        )
                        allowed_count += 1

            else:
                # Standard metric field
                decisions.append(
                    FieldDecision(
                        field_label=key,
                        decision="ALLOWED",
                        reason_code="APPROVED_ALLOWLIST",
                    )
                )
                allowed_count += 1

            sanitized_fields[key] = clean_val

        # Check required fields presence for SanitizedTelemetry construction
        required_telemetry_keys = {
            "timestamp", "cpu_percent", "ram_percent", "disk_percent",
            "net_bytes_sent", "net_bytes_recv", "net_upload_rate",
            "net_download_rate", "uptime_seconds"
        }

        sanitized_telemetry = None
        is_valid = True

        if not required_telemetry_keys.issubset(sanitized_fields.keys()):
            is_valid = False
        else:
            try:
                sanitized_telemetry = SanitizedTelemetry(
                    timestamp=sanitized_fields["timestamp"],
                    cpu_percent=float(sanitized_fields["cpu_percent"]),
                    ram_percent=float(sanitized_fields["ram_percent"]),
                    disk_percent=float(sanitized_fields["disk_percent"]),
                    net_bytes_sent=int(sanitized_fields["net_bytes_sent"]),
                    net_bytes_recv=int(sanitized_fields["net_bytes_recv"]),
                    net_upload_rate=float(sanitized_fields["net_upload_rate"]),
                    net_download_rate=float(sanitized_fields["net_download_rate"]),
                    uptime_seconds=float(sanitized_fields["uptime_seconds"]),
                    hostname=sanitized_fields.get("hostname"),
                    os_info=sanitized_fields.get("os_info"),
                )
            except Exception:
                is_valid = False

        audit_record = PrivacyAuditRecord(
            timestamp=audit_time,
            input_field_count=total_input_fields,
            allowed_field_count=allowed_count,
            rejected_field_count=rejected_count,
            redacted_field_count=redacted_count,
            excluded_field_count=excluded_count,
            pseudonymized_field_count=pseudonymized_count,
            decisions=tuple(decisions),
        )

        return PrivacyResult(
            sanitized_telemetry=sanitized_telemetry,
            audit_record=audit_record,
            is_valid=is_valid and not has_validation_failure,
        )
