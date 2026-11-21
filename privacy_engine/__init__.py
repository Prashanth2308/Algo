"""
AlgoSafe — privacy_engine
Local-First Privacy Engine package.

Exposes:
  - PrivacyEngine: Main processing pipeline
  - PrivacyConfig: Configuration for identity masking and exclusion
  - SanitizedTelemetry: Immutable sanitized output container
  - PrivacyResult: Complete output containing telemetry, audit record, and validity
  - PrivacyAuditRecord: Structured metadata-only audit log
  - FieldDecision: Single field decision metadata
  - PrivacyGateway: Dual-Path privacy gateway for export readiness
  - ExportReadyPayload: Immutable export-ready container (in-memory only)
"""

from privacy_engine.config import PrivacyConfig
from privacy_engine.allowlist import APPROVED_TELEMETRY_FIELDS, APPROVED_FIELD_SPECS
from privacy_engine.audit import PrivacyAuditRecord, FieldDecision
from privacy_engine.engine import PrivacyEngine, SanitizedTelemetry, PrivacyResult
from privacy_engine.gateway import PrivacyGateway, ExportReadyPayload

__all__ = [
    "PrivacyEngine",
    "PrivacyConfig",
    "SanitizedTelemetry",
    "PrivacyResult",
    "PrivacyAuditRecord",
    "FieldDecision",
    "PrivacyGateway",
    "ExportReadyPayload",
    "APPROVED_TELEMETRY_FIELDS",
    "APPROVED_FIELD_SPECS",
]
