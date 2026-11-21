"""
AlgoSafe — privacy_engine/gateway.py
Dual-Path Privacy Gateway.

Safely transforms raw collected metrics into an immutable, export-ready payload
using PrivacyEngine. Operates as an impenetrable boundary between raw local
monitoring and any future outbound transmission.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Union

from local_collector.metrics import SystemMetrics
from privacy_engine.config import PrivacyConfig
from privacy_engine.engine import PrivacyEngine, SanitizedTelemetry, PrivacyResult

logger = logging.getLogger("algosafe.privacy_gateway")


@dataclass(frozen=True)
class ExportReadyPayload:
    """
    Immutable export-ready telemetry container.
    Strictly held in-memory in Phase 3B. Never contains raw metrics or secrets.
    """
    telemetry: SanitizedTelemetry
    audit_summary: Dict[str, Any]
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert export payload to dictionary representation."""
        return {
            "telemetry": self.telemetry.to_dict(),
            "audit_summary": self.audit_summary,
            "created_at": self.created_at,
        }


class PrivacyGateway:
    """
    Dual-Path Privacy Gateway.

    Converts collector metrics into PrivacyEngine input, sanitizes them,
    and returns an ExportReadyPayload ONLY when validation succeeds.
    Fails closed on any validation issue or internal exception (returns None).
    Never uses raw metrics as a fallback.
    """

    def __init__(self, engine: Optional[PrivacyEngine] = None):
        if engine is not None:
            self.engine = engine
        else:
            # Default to pseudonymized identity protection for export-ready telemetry
            default_config = PrivacyConfig(
                pseudonymize_hostname=True,
                pseudonymize_os_info=True,
            )
            self.engine = PrivacyEngine(config=default_config)

    def sanitize_for_export(
        self,
        metric: Union[SystemMetrics, Dict[str, Any]],
    ) -> Optional[ExportReadyPayload]:
        """
        Safely sanitize a metric snapshot for export.

        Guarantees:
          - Converts input strictly into approved dictionary format.
          - Never falls back to the raw metric on error.
          - Returns ExportReadyPayload ONLY if result.is_valid is True and
            sanitized_telemetry is non-null.
          - Returns None if validation fails or an exception occurs.
          - Never logs raw metrics, rejected values, secrets, or stack traces.
        """
        if metric is None:
            return None

        try:
            # Explicit, controlled conversion of collector metric
            if isinstance(metric, SystemMetrics):
                raw_dict = {
                    "timestamp": metric.timestamp,
                    "hostname": metric.hostname,
                    "os_info": metric.os_info,
                    "cpu_percent": metric.cpu_percent,
                    "ram_percent": metric.ram_percent,
                    "disk_percent": metric.disk_percent,
                    "net_bytes_sent": metric.net_bytes_sent,
                    "net_bytes_recv": metric.net_bytes_recv,
                    "net_upload_rate": metric.net_upload_rate,
                    "net_download_rate": metric.net_download_rate,
                    "uptime_seconds": metric.uptime_seconds,
                }
            elif isinstance(metric, dict):
                # Copy dictionary safely
                raw_dict = dict(metric)
            else:
                return None

            result: PrivacyResult = self.engine.process(raw_dict)

            # Fail closed: must be explicitly valid with non-null sanitized telemetry
            if not result.is_valid or result.sanitized_telemetry is None:
                # Log safe fixed reason code only — NEVER log raw values or secrets
                logger.info("Privacy gateway: metric rejected by privacy policy (FAIL_CLOSED)")
                return None

            audit_rec = result.audit_record
            audit_summary = {
                "timestamp": audit_rec.timestamp,
                "input_fields": audit_rec.input_field_count,
                "allowed_fields": audit_rec.allowed_field_count,
                "rejected_fields": audit_rec.rejected_field_count,
                "redacted_fields": audit_rec.redacted_field_count,
                "excluded_fields": audit_rec.excluded_field_count,
                "pseudonymized_fields": audit_rec.pseudonymized_field_count,
            }

            now_utc = datetime.now(timezone.utc).isoformat()
            return ExportReadyPayload(
                telemetry=result.sanitized_telemetry,
                audit_summary=audit_summary,
                created_at=now_utc,
            )

        except Exception:
            # Defensive fail-closed: Catch any unexpected error.
            # Security Rule: Never log exception messages or stack traces that might leak raw data.
            logger.warning("Privacy gateway encountered an error; failing closed (REJECTED_INTERNAL_ERROR)")
            return None
