"""
AlgoSafe — privacy_engine/validator.py
Strict data type, numeric range, and timestamp validation.

Validates:
  - Prevention of boolean masquerading as integers (Python bool is subclass of int)
  - Rejection of NaN and Infinity in floating point fields
  - Rejection of out-of-range or negative counters
  - Rejection of timezone-naive timestamps (must be timezone-aware)
  - Normalization of valid timestamps to UTC ISO 8601
  - Rejection of unexpected nested structures (dicts, lists, objects)
"""

import math
from datetime import datetime, timezone
from typing import Any, Tuple, Optional
from privacy_engine.allowlist import FieldSpec


class ValidationResult:
    """Represents the outcome of validating a single telemetry field."""

    def __init__(
        self,
        is_valid: bool,
        validated_value: Any = None,
        reason_code: str = "VALID",
    ):
        self.is_valid = is_valid
        self.validated_value = validated_value
        self.reason_code = reason_code


def validate_field(field_name: str, value: Any, spec: FieldSpec) -> ValidationResult:
    """
    Validate a single field value against its FieldSpec.

    Returns a ValidationResult with the normalized value if valid,
    or a specific reason code if invalid.
    """
    # 1. Reject unexpected nested structures
    if isinstance(value, (dict, list, set, tuple)):
        return ValidationResult(is_valid=False, reason_code="UNEXPECTED_NESTED_STRUCTURE")

    # 2. Prevent boolean masquerading as int or float (e.g. True as 1 or 100%)
    if isinstance(value, bool):
        return ValidationResult(is_valid=False, reason_code="BOOLEAN_NOT_PERMITTED")

    # 3. Type check
    if not isinstance(value, spec.expected_types):
        return ValidationResult(is_valid=False, reason_code="TYPE_MISMATCH")

    # 4. Numeric validation (NaN, Infinity, Range)
    if spec.is_numeric:
        # Check for NaN or Infinity
        if isinstance(value, float):
            if math.isnan(value):
                return ValidationResult(is_valid=False, reason_code="VALUE_IS_NAN")
            if math.isinf(value):
                return ValidationResult(is_valid=False, reason_code="VALUE_IS_INFINITY")

        # Range checks
        if spec.min_value is not None and value < spec.min_value:
            return ValidationResult(is_valid=False, reason_code="VALUE_BELOW_MINIMUM")
        if spec.max_value is not None and value > spec.max_value:
            return ValidationResult(is_valid=False, reason_code="VALUE_ABOVE_MAXIMUM")

        return ValidationResult(is_valid=True, validated_value=value)

    # 5. Timestamp validation & UTC normalization
    if spec.is_timestamp:
        if not isinstance(value, str):
            return ValidationResult(is_valid=False, reason_code="TIMESTAMP_NOT_STRING")

        try:
            dt = datetime.fromisoformat(value)
        except (ValueError, TypeError):
            return ValidationResult(is_valid=False, reason_code="INVALID_TIMESTAMP_FORMAT")

        # Must be timezone-aware; reject naive timestamps
        if dt.tzinfo is None:
            return ValidationResult(is_valid=False, reason_code="TIMEZONE_NAIVE_TIMESTAMP")

        # Normalize to UTC ISO 8601
        utc_dt = dt.astimezone(timezone.utc)
        normalized_timestamp = utc_dt.isoformat()
        return ValidationResult(is_valid=True, validated_value=normalized_timestamp)

    # 6. String validation
    if spec.is_string:
        if not isinstance(value, str):
            return ValidationResult(is_valid=False, reason_code="STRING_EXPECTED")
        return ValidationResult(is_valid=True, validated_value=value)

    # Default fallback
    return ValidationResult(is_valid=False, reason_code="UNKNOWN_SPEC_TYPE")
