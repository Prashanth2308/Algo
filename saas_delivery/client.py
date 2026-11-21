"""
AlgoSafe — saas_delivery/client.py
Local Mock SaaS Receiver & Persistent Outbox Manager for Scenario B.
Guarantees:
  - Strict local-first operation: local mock receiver, zero external cloud transmission.
  - Persistent SQLite outbox containing ONLY sanitized, permitted metadata.
  - Status tracking: PENDING, RETRYING, DELIVERED, FAILED.
  - Exponential backoff with bounded retries.
  - Duplicate-safe delivery using deterministic event IDs.
"""

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger("algosafe.saas_delivery")


class MockSaaSReceiver:
    """
    In-process mock SaaS receiver. Can be dynamically switched online or offline
    for demonstration without making real external network connections.
    """

    def __init__(self, is_online: bool = True):
        self.is_online = is_online
        self.delivered_records: List[Dict[str, Any]] = []

    def set_online(self, state: bool) -> None:
        self.is_online = state
        logger.info("Mock SaaS Receiver state changed: online=%s", state)

    def receive(self, payload: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        if not self.is_online:
            return False, "SaaS connectivity unavailable: receiver endpoint is unreachable."

        # Idempotent receipt
        event_id = payload.get("event_id") or payload.get("id")
        if event_id and any(r.get("event_id") == event_id for r in self.delivered_records):
            # Already received duplicate safely
            return True, None

        self.delivered_records.append({
            "received_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
            "event_id": event_id,
        })
        return True, None


class SaaSOutboxManager:
    """
    Manages local persistent SQLite buffering, exponential backoff retries,
    and delivery to the SaaS receiver.
    """

    def __init__(self, storage: Any, receiver: Optional[MockSaaSReceiver] = None):
        self.storage = storage
        self.receiver = receiver or MockSaaSReceiver(is_online=True)

    def enqueue_permitted_metadata(self, event_id: str, payload: Dict[str, Any]) -> bool:
        """
        Enqueues sanitized permitted metadata to the SQLite outbox.
        Rejects raw secrets or unknown unredacted payloads.
        """
        if not event_id or not payload:
            return False

        # Verify no raw secrets in serialized string
        payload_str = json.dumps(payload)
        from privacy_engine.secret_scanner import scan_and_redact_text
        scan_res = scan_and_redact_text(payload_str)
        if scan_res.contains_secret:
            logger.error("Outbox enqueue rejected: raw credentials detected in payload.")
            return False

        self.storage.enqueue_saas_outbox(
            event_id=event_id,
            payload_json=payload_str,
            max_retries=5,
            backoff_seconds=1.0,
        )
        return True

    def flush_outbox(self, now_iso: Optional[str] = None) -> Dict[str, Any]:
        """
        Attempt delivery for all PENDING or RETRYING items due for retry.
        """
        if now_iso is None:
            now_iso = datetime.now(timezone.utc).isoformat()

        pending_items = self.storage.get_pending_saas_outbox(now_iso=now_iso, limit=50)
        delivered_count = 0
        retrying_count = 0
        failed_count = 0

        for item in pending_items:
            event_id = item["event_id"]
            try:
                payload = json.loads(item["payload_json"])
            except Exception:
                payload = {}
            if "event_id" not in payload:
                payload["event_id"] = event_id

            success, err_msg = self.receiver.receive(payload)
            if success:
                self.storage.update_saas_outbox_status(
                    event_id=event_id,
                    status="DELIVERED",
                    delivered_at=now_iso,
                    last_error=None,
                )
                delivered_count += 1
            else:
                retry_count = item["retry_count"] + 1
                max_retries = item["max_retries"]
                if retry_count >= max_retries:
                    self.storage.update_saas_outbox_status(
                        event_id=event_id,
                        status="FAILED",
                        retry_count=retry_count,
                        last_error=err_msg,
                    )
                    failed_count += 1
                else:
                    backoff = min(60.0, item["backoff_seconds"] * (2 ** (retry_count - 1)))
                    next_dt = datetime.now(timezone.utc) + timedelta(seconds=backoff)
                    self.storage.update_saas_outbox_status(
                        event_id=event_id,
                        status="RETRYING",
                        retry_count=retry_count,
                        next_retry_at=next_dt.isoformat(),
                        last_error=err_msg,
                    )
                    retrying_count += 1

        return {
            "attempted": len(pending_items),
            "delivered": delivered_count,
            "retrying": retrying_count,
            "failed": failed_count,
            "receiver_online": self.receiver.is_online,
        }

    def get_status(self) -> Dict[str, Any]:
        stats = self.storage.get_saas_outbox_stats()
        stats["receiver_online"] = self.receiver.is_online
        stats["recent_deliveries"] = self.storage.get_saas_deliveries(limit=10)
        return stats
