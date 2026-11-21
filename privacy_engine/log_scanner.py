"""
AlgoSafe — privacy_engine/log_scanner.py
Safe log ingestion, secret redaction, and audit logging for Scenario A.
Guarantees:
  - Detects common secret patterns (API keys, passwords, JWTs, tokens, private keys).
  - Redacts sensitive values in-place with category labels.
  - Enforces strict fail-closed export permission (rejects unknown fields and raw secrets).
  - Generates immutable safe audit records without persisting raw secrets.
"""

import re
import hashlib
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from privacy_engine.secret_scanner import scan_and_redact_text


# Category detection patterns for categorization and audit logging
CATEGORY_PATTERNS: Dict[str, re.Pattern] = {
    "PRIVATE_KEY": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", re.IGNORECASE),
    "JWT": re.compile(r"eyJ[A-Za-z0-9-_]{10,}\.eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}", re.IGNORECASE),
    "API_KEY": re.compile(r"(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?([A-Za-z0-9-_]{16,})['\"]?|sk[_-]live[_-][A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}", re.IGNORECASE),
    "PASSWORD": re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s,;'\"]+)['\"]?", re.IGNORECASE),
    "BEARER_TOKEN": re.compile(r"Bearer\s+([A-Za-z0-9-_\.]{16,})", re.IGNORECASE),
}


class SafeLogScanner:
    """
    Scans raw log strings for sensitive secrets, redacts them safely,
    evaluates export allowlist policy, and writes safe audit records.
    """

    def __init__(self, storage: Optional[Any] = None):
        self.storage = storage

    def scan_log_entry(self, raw_text: str) -> Dict[str, Any]:
        """
        Scan a raw log entry.
        Returns:
            Dict containing redaction results, detected categories,
            export permission state, and safe metadata.
        """
        if not raw_text:
            return {
                "original_length": 0,
                "redacted_text": "",
                "secrets_detected": False,
                "detected_categories": [],
                "export_permitted": True,
                "audit_recorded": False,
                "safe_metadata": {"char_count": 0, "status": "EMPTY"},
            }

        now_iso = datetime.now(timezone.utc).isoformat()
        detected_categories: List[str] = []

        # 1. Redact using category patterns
        for category, pattern in CATEGORY_PATTERNS.items():
            if pattern.search(raw_text):
                detected_categories.append(category)

        # 2. Redact using the comprehensive secret scanner
        scan_res = scan_and_redact_text(raw_text)
        clean_text = scan_res.sanitized_text
        scanner_redactions = len(scan_res.detected_categories)
        if scan_res.contains_secret:
            for cat in scan_res.detected_categories:
                if cat not in detected_categories:
                    detected_categories.append(cat)

        # Also redact any remaining category pattern matches
        for category, pattern in CATEGORY_PATTERNS.items():
            if pattern.search(clean_text):
                clean_text = pattern.sub(f"[REDACTED:{category}]", clean_text)
                if category not in detected_categories:
                    detected_categories.append(category)

        secrets_detected = len(detected_categories) > 0 or scanner_redactions > 0

        # 3. Policy evaluation: raw secret-containing input cannot be exported in raw form
        # Only clean or thoroughly redacted metadata may pass
        export_permitted = not secrets_detected

        action = "EXPORT_BLOCKED" if secrets_detected else "EXPORT_PERMITTED"
        if secrets_detected:
            category_label = ", ".join(detected_categories)
            details = f"Detected and redacted {scanner_redactions} secret(s) in category: {category_label}."
        else:
            category_label = "CLEAN"
            details = "Log verified clean of credential patterns under allowlist policy."

        # 4. Safe audit record persistence (never stores raw secrets)
        audit_id = None
        if self.storage is not None and hasattr(self.storage, "save_privacy_audit"):
            try:
                audit_id = self.storage.save_privacy_audit(
                    timestamp=now_iso,
                    category=category_label,
                    action=action,
                    details=details,
                )
            except Exception:
                pass

        return {
            "original_length": len(raw_text),
            "redacted_text": clean_text,
            "secrets_detected": secrets_detected,
            "detected_categories": detected_categories,
            "export_permitted": export_permitted,
            "audit_recorded": audit_id is not None,
            "audit_id": audit_id,
            "safe_metadata": {
                "timestamp": now_iso,
                "length": len(clean_text),
                "redactions_count": scanner_redactions,
                "category": category_label,
                "action": action,
            },
        }

    def test_export_allowlist(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate if a telemetry payload conforms to APPROVED_TELEMETRY_FIELDS
        and contains no rejected keys or arbitrary dictionaries.
        """
        from privacy_engine.allowlist import APPROVED_TELEMETRY_FIELDS
        if not isinstance(data, dict):
            return {"allowed": False, "rejected_keys": ["__non_dict_payload__"]}

        rejected_keys = [k for k in data.keys() if k not in APPROVED_TELEMETRY_FIELDS]
        return {
            "allowed": len(rejected_keys) == 0,
            "rejected_keys": rejected_keys,
            "approved_keys": [k for k in data.keys() if k in APPROVED_TELEMETRY_FIELDS],
        }
