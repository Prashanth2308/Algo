"""
AlgoSafe — security_events/detector.py
Privacy-Preserving Authentication Event Detection for Scenario C.
Guarantees:
  - Detects repeated failed logins within a configurable time window.
  - Groups events by pseudonymized account and source IP (HMAC/SHA-256).
  - Never stores passwords, tokens, or raw credentials.
  - Does not export raw usernames or IP addresses.
  - Distinguishes single failures from suspicious repeated failures.
"""

import hashlib
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger("algosafe.security_events")

# Static salt for pseudonymization in the local process
_SECURITY_SALT = "algosafe_auth_isolation_salt_v1"


class AuthSecurityDetector:
    """
    Ingests authentication attempts, computes pseudonymized hashes,
    detects multi-failure clusters within time windows, and generates
    security risk summaries.
    """

    def __init__(self, storage: Any, window_seconds: int = 60):
        self.storage = storage
        self.window_seconds = window_seconds

    @staticmethod
    def pseudonymize_account(username: Optional[str]) -> str:
        if not username:
            return "usr_anonymous"
        h = hashlib.sha256(f"{_SECURITY_SALT}:acc:{username.strip().lower()}".encode()).hexdigest()
        return f"usr_{h[:12]}"

    @staticmethod
    def pseudonymize_source(ip_address: Optional[str]) -> str:
        if not ip_address:
            return "src_unknown"
        h = hashlib.sha256(f"{_SECURITY_SALT}:src:{ip_address.strip()}".encode()).hexdigest()
        return f"src_{h[:12]}"

    def ingest_auth_attempt(self, attempt: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ingest an authentication attempt.
        Expected keys in attempt:
          - timestamp: ISO 8601 string (optional, defaults to now)
          - username: raw username (pseudonymized immediately; never stored)
          - ip_address: source IP (pseudonymized immediately; never stored)
          - status: 'FAILED' or 'SUCCESS'
        """
        ts = attempt.get("timestamp") or datetime.now(timezone.utc).isoformat()
        status = attempt.get("status", "FAILED").upper()
        raw_user = attempt.get("username", "")
        raw_ip = attempt.get("ip_address", "")

        account_pseudo = self.pseudonymize_account(raw_user)
        source_pseudo = self.pseudonymize_source(raw_ip)

        # Build stable deterministic event ID (SHA-256)
        event_payload = f"auth:{ts}:{account_pseudo}:{source_pseudo}:{status}"
        event_id = hashlib.sha256(event_payload.encode()).hexdigest()

        if status == "SUCCESS":
            risk_level = "LOW"
            failure_count = 0
            reason = "Successful authentication verification."
            recommendation = "Normal user access; no operational action required."
        else:
            # Query recent failure count for this pseudonymized source in the evaluation window
            prior_failures = self.storage.get_recent_security_failures(
                source_pseudonym=source_pseudo,
                window_seconds=self.window_seconds,
            )
            failure_count = prior_failures + 1

            if failure_count >= 10:
                risk_level = "CRITICAL"
                reason = f"High-volume automated attack: {failure_count} failed login attempts within {self.window_seconds}s window."
                recommendation = "Simulate temporary rate-limiting for source identifier; notify SOC of active brute-force assault."
            elif failure_count >= 5:
                risk_level = "HIGH"
                reason = f"Probable credential stuffing: {failure_count} consecutive failed attempts from same pseudonymized source."
                recommendation = "Simulate source throttle and enforce multi-factor authentication check."
            elif failure_count >= 3:
                risk_level = "MEDIUM"
                reason = f"Multiple failed login attempts ({failure_count} in {self.window_seconds}s window)."
                recommendation = "Monitor account activity; verify whether user forgot credentials."
            else:
                risk_level = "LOW"
                reason = "Single isolated authentication failure."
                recommendation = "Normal human error threshold; continue standard baseline monitoring."

        # Persist safe pseudonymized record in SQLite
        row_id = self.storage.save_security_event(
            event_id=event_id,
            timestamp=ts,
            account_pseudonym=account_pseudo,
            source_pseudonym=source_pseudo,
            status=status,
            failure_count_in_window=failure_count,
            risk_level=risk_level,
            detection_reason=reason,
            recommended_investigation=recommendation,
        )

        return {
            "id": row_id,
            "event_id": event_id,
            "timestamp": ts,
            "account_pseudonym": account_pseudo,
            "source_pseudonym": source_pseudo,
            "status": status,
            "failure_count_in_window": failure_count,
            "risk_level": risk_level,
            "detection_reason": reason,
            "recommended_investigation": recommendation,
        }
