"""
AlgoSafe — privacy_engine/audit.py
Metadata-only audit logging for privacy decisions.

SECURITY INVARIANT:
Audit records MUST NEVER contain:
  1. Raw input dictionaries.
  2. Secret or credential values.
  3. Rejected field values (which might contain passwords or PII).
  4. Potentially sensitive unknown field names (which might themselves be leaked secrets).

All decisions are recorded using safe generic category labels and reason codes.
"""

from dataclasses import dataclass
from typing import Tuple, Optional


@dataclass(frozen=True)
class FieldDecision:
    """
    Metadata-only representation of a decision made on a single input field.

    Attributes:
        field_label: Safe label for the field. For allowlisted fields, the canonical
                     field name (e.g. 'cpu_percent'). For unknown fields, a safe generic
                     label (e.g. 'unrecognized_field_1') to avoid leaking keys that might
                     themselves be secrets.
        decision: One of 'ALLOWED', 'REJECTED', 'REDACTED', 'EXCLUDED', 'PSEUDONYMIZED'.
        reason_code: Machine-readable reason code (e.g. 'APPROVED_ALLOWLIST',
                     'UNRECOGNIZED_FIELD', 'VALUE_BELOW_MINIMUM', 'SECRET_DETECTED').
        category: Optional safe categorization (e.g. 'API_KEY', 'CREDENTIAL').
    """
    field_label: str
    decision: str
    reason_code: str
    category: Optional[str] = None


@dataclass(frozen=True)
class PrivacyAuditRecord:
    """
    Structured metadata audit log summarizing the privacy engine's decisions.

    Guaranteed clean: zero raw values, zero secrets, zero dictionary payloads.
    """
    timestamp: str
    input_field_count: int
    allowed_field_count: int
    rejected_field_count: int
    redacted_field_count: int
    excluded_field_count: int
    pseudonymized_field_count: int
    decisions: Tuple[FieldDecision, ...]
