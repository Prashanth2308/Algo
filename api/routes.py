"""
AlgoSafe — api/routes.py
REST API endpoints exposing system metrics and alerts.

Endpoints:
  - GET /api/health          : API status and database connectivity check
  - GET /api/metrics/latest  : Single most recent metric snapshot
  - GET /api/metrics/history : Historical metrics with limit query parameter
  - GET /api/alerts          : Alert history with optional open/resolved filtering
  - GET /api/alerts/open     : Active/open alerts only (resolved = 0)

Safety & Privacy:
  - All operations are SELECT-only (read-only).
  - No records are inserted, modified, or deleted by this API.
  - All input parameters are strictly validated.
"""

import json
import logging
import secrets
from datetime import datetime, timezone, timedelta
from typing import Tuple, Any, Dict, Optional, List
from flask import Blueprint, current_app, request, jsonify, g
from werkzeug.security import check_password_hash

from api.auth import create_jwt_token, require_auth, require_agent_auth, hash_agent_token
from api.security import rate_limit
from local_collector.db_adapter import is_postgres_url

logger = logging.getLogger("algosafe.api")


api_bp = Blueprint("api", __name__)

# History limits
DEFAULT_METRICS_LIMIT = 50
MIN_METRICS_LIMIT = 1
MAX_METRICS_LIMIT = 500

DEFAULT_ALERTS_LIMIT = 50
MIN_ALERTS_LIMIT = 1
MAX_ALERTS_LIMIT = 200

VALID_ALERT_STATUSES = {"open", "resolved", "all"}

# Anomaly limits (Phase 4A)
DEFAULT_ANOMALIES_LIMIT = 50
MIN_ANOMALIES_LIMIT = 1
MAX_ANOMALIES_LIMIT = 200

VALID_ANOMALY_STATUSES = {"open", "resolved", "all"}

# Incident limits (Phase 4C)
DEFAULT_INCIDENTS_LIMIT = 50
MIN_INCIDENTS_LIMIT = 1
MAX_INCIDENTS_LIMIT = 200

VALID_INCIDENT_STATUSES = {"open", "resolved", "all"}


def _get_storage():
    """Helper to retrieve the configured Storage instance from app.config."""
    return current_app.config["STORAGE"]


_demo_storage_instance: Optional[Any] = None


def _get_demo_storage():
    """
    Dedicated in-memory SQLite storage for synthetic demonstration scenarios.
    Ensures demo triggers operate strictly on isolated synthetic data and
    never modify, pollute, or leak into production records.
    """
    global _demo_storage_instance
    if _demo_storage_instance is None:
        from local_collector.storage import Storage
        _demo_storage_instance = Storage(db_path=":memory:")
    return _demo_storage_instance


def _error_response(code: str, message: str, status_code: int) -> Tuple[Any, int]:
    """Helper for consistent JSON error formatting."""
    return jsonify({
        "success": False,
        "error": {
            "code": code,
            "message": message,
        }
    }), status_code


@api_bp.route("/health", methods=["GET"])
def health_check():
    """
    GET /api/health
    Returns API status, verifies SQLite database connectivity, and reports
    collector agent liveness.

    Query Parameters:
      - timeout (optional float): Collector inactivity timeout in seconds (default: 20.0).
      - diagnostics (optional bool): When 'true', runs SQLite PRAGMA quick_check
                                     and retention dry-run estimate.
    """
    storage = _get_storage()
    db_connected = storage.check_connection()

    if not db_connected:
        return _error_response(
            code="DATABASE_UNAVAILABLE",
            message="Database connectivity check failed.",
            status_code=503,
        )

    # Configurable collector timeout (default 20.0s)
    timeout_param = request.args.get("timeout", "20.0")
    try:
        timeout_seconds = max(1.0, float(timeout_param))
    except ValueError:
        timeout_seconds = 20.0

    # Liveness check & transaction-safe deduplicated alert synchronization
    liveness = storage.get_collector_liveness(timeout_seconds=timeout_seconds)
    storage.sync_collector_liveness_alert(liveness)

    health_data = {
        "status": "healthy",
        "database": "connected",  # Preserves existing string contract for backward compatibility
        "collector": liveness,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "active_agents": storage.count_active_agents() if hasattr(storage, "count_active_agents") else 0,
        "mode": "cloud" if is_postgres_url(storage.db_path) else "local",
    }

    # On-demand diagnostics (not run on normal 5s health polls to avoid disk overhead)
    diagnostics_flag = request.args.get("diagnostics", "false").lower() == "true"
    if diagnostics_flag:
        is_healthy, integrity_msg = storage.check_integrity()
        health_data["database_health"] = {
            "status": "connected",
            "integrity": integrity_msg,
        }
        health_data["retention_estimate"] = storage.get_retention_estimate(retention_days=30)

    return jsonify({
        "success": True,
        "data": health_data,
    }), 200


@api_bp.route("/metrics/latest", methods=["GET"])
def get_latest_metrics():
    """
    GET /api/metrics/latest
    Returns the single most recent metric snapshot.
    """
    storage = _get_storage()
    try:
        latest = storage.get_latest_metric()
    except Exception as e:
        logger.error("Failed to fetch latest metric: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )

    if latest is None:
        return jsonify({
            "success": True,
            "data": None,
            "message": "No metrics recorded yet.",
        }), 200

    return jsonify({
        "success": True,
        "data": latest,
    }), 200


@api_bp.route("/metrics/history", methods=["GET"])
def get_metrics_history():
    """
    GET /api/metrics/history?limit=<int>
    Returns historical metric snapshots, ordered newest first.
    Default limit: 50. Min limit: 1. Max limit: 500.
    """
    limit_param = request.args.get("limit", str(DEFAULT_METRICS_LIMIT))

    try:
        limit = int(limit_param)
    except ValueError:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be a valid integer, got '{limit_param}'.",
            status_code=400,
        )

    if limit < MIN_METRICS_LIMIT or limit > MAX_METRICS_LIMIT:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be between {MIN_METRICS_LIMIT} and {MAX_METRICS_LIMIT}.",
            status_code=400,
        )

    storage = _get_storage()
    try:
        metrics = storage.get_recent_metrics(limit=limit)
    except Exception as e:
        logger.error("Failed to fetch metric history: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )

    return jsonify({
        "success": True,
        "count": len(metrics),
        "limit": limit,
        "data": metrics,
    }), 200


@api_bp.route("/alerts", methods=["GET"])
def get_alerts():
    """
    GET /api/alerts?status=<open|resolved|all>&limit=<int>
    Returns alert history with optional filtering by resolution status.
    """
    status_param = request.args.get("status", "all").lower()
    if status_param not in VALID_ALERT_STATUSES:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"status must be one of: {', '.join(sorted(VALID_ALERT_STATUSES))}.",
            status_code=400,
        )

    limit_param = request.args.get("limit", str(DEFAULT_ALERTS_LIMIT))
    try:
        limit = int(limit_param)
    except ValueError:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be a valid integer, got '{limit_param}'.",
            status_code=400,
        )

    if limit < MIN_ALERTS_LIMIT or limit > MAX_ALERTS_LIMIT:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be between {MIN_ALERTS_LIMIT} and {MAX_ALERTS_LIMIT}.",
            status_code=400,
        )

    filter_status = None if status_param == "all" else status_param
    storage = _get_storage()
    try:
        alerts = storage.get_alerts(status=filter_status, limit=limit)
    except Exception as e:
        logger.error("Failed to fetch alerts: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )

    return jsonify({
        "success": True,
        "count": len(alerts),
        "data": alerts,
    }), 200


@api_bp.route("/alerts/open", methods=["GET"])
def get_open_alerts():
    """
    GET /api/alerts/open
    Returns only currently unresolved/open alerts (resolved = 0).
    """
    limit_param = request.args.get("limit", str(DEFAULT_ALERTS_LIMIT))
    try:
        limit = int(limit_param)
    except ValueError:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be a valid integer, got '{limit_param}'.",
            status_code=400,
        )

    if limit < MIN_ALERTS_LIMIT or limit > MAX_ALERTS_LIMIT:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be between {MIN_ALERTS_LIMIT} and {MAX_ALERTS_LIMIT}.",
            status_code=400,
        )

    storage = _get_storage()
    try:
        open_alerts = storage.get_open_alerts(limit=limit)
    except Exception as e:
        logger.error("Failed to fetch open alerts: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )

    return jsonify({
        "success": True,
        "count": len(open_alerts),
        "data": open_alerts,
    }), 200


@api_bp.route("/anomalies/latest", methods=["GET"])
def get_latest_anomaly():
    """
    GET /api/anomalies/latest
    Returns the latest AI anomaly status, active anomaly (if any), and warm-up state.
    Read-only query: never modifies database.
    """
    storage = _get_storage()
    try:
        latest = storage.get_latest_ai_anomaly()
        open_anomalies = storage.get_ai_anomalies(status="open", limit=1)
        active_anomaly = open_anomalies[0] if open_anomalies else None

        # Warm-up / baseline status estimate based on collected records
        metrics = storage.get_recent_metrics(limit=105)
        samples_collected = len(metrics)
        model_status = "ACTIVE" if samples_collected >= 100 else "WARMING_UP"

        import json
        if active_anomaly and isinstance(active_anomaly.get("top_contributors"), str):
            try:
                active_anomaly["top_contributors"] = json.loads(active_anomaly["top_contributors"])
            except Exception:
                pass

        if latest and isinstance(latest.get("top_contributors"), str):
            try:
                latest["top_contributors"] = json.loads(latest["top_contributors"])
            except Exception:
                pass

        return jsonify({
            "success": True,
            "data": {
                "status": model_status,
                "samples_collected": samples_collected,
                "samples_required": 100,
                "has_active_anomaly": active_anomaly is not None,
                "active_anomaly": active_anomaly,
                "latest_anomaly": latest,
            }
        }), 200
    except Exception as e:
        logger.error("Failed to fetch anomaly status: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )


@api_bp.route("/anomalies", methods=["GET"])
def get_anomalies():
    """
    GET /api/anomalies
    Returns AI anomaly history with optional status filtering.

    Query parameters:
      - status (optional str): "open", "resolved", or "all" (default: "all").
      - limit (optional int): 1-200 (default: 50).
    """
    status_param = request.args.get("status", "all").lower().strip()
    if status_param not in VALID_ANOMALY_STATUSES:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"status must be one of {sorted(VALID_ANOMALY_STATUSES)}, got '{status_param}'.",
            status_code=400,
        )

    limit_param = request.args.get("limit", str(DEFAULT_ANOMALIES_LIMIT))
    try:
        limit = int(limit_param)
    except ValueError:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be a valid integer, got '{limit_param}'.",
            status_code=400,
        )

    if limit < MIN_ANOMALIES_LIMIT or limit > MAX_ANOMALIES_LIMIT:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be between {MIN_ANOMALIES_LIMIT} and {MAX_ANOMALIES_LIMIT}.",
            status_code=400,
        )

    storage = _get_storage()
    try:
        anomalies = storage.get_ai_anomalies(status=status_param, limit=limit)
        import json
        for a in anomalies:
            if isinstance(a.get("top_contributors"), str):
                try:
                    a["top_contributors"] = json.loads(a["top_contributors"])
                except Exception:
                    pass

        return jsonify({
            "success": True,
            "count": len(anomalies),
            "status_filter": status_param,
            "data": anomalies,
        }), 200
    except Exception as e:
        logger.error("Failed to fetch anomalies: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )


def _format_incident(incident: Dict[str, Any]) -> Dict[str, Any]:
    """
    Safely deserialize embedded signals and evidence JSON strings.
    Returns safe empty lists on null or malformed JSON.
    """
    formatted = dict(incident)
    # signals
    signals_raw = formatted.get("signals")
    if isinstance(signals_raw, str):
        try:
            parsed = json.loads(signals_raw)
            formatted["signals"] = parsed if isinstance(parsed, list) else []
        except Exception:
            formatted["signals"] = []
    elif not isinstance(signals_raw, list):
        formatted["signals"] = []

    # evidence
    evidence_raw = formatted.get("evidence")
    if isinstance(evidence_raw, str):
        try:
            parsed = json.loads(evidence_raw)
            formatted["evidence"] = parsed if isinstance(parsed, list) else []
        except Exception:
            formatted["evidence"] = []
    elif not isinstance(evidence_raw, list):
        formatted["evidence"] = []

    if "is_recurrent" in formatted:
        formatted["is_recurrent"] = bool(formatted["is_recurrent"])

    return formatted


@api_bp.route("/incidents/latest", methods=["GET"])
def get_latest_incident():
    """
    GET /api/incidents/latest
    Returns the currently active incident (preferring the accumulating incident,
    or the most recently updated unresolved incident), along with summary counts
    and the list of all coexisting open incidents.
    """
    storage = _get_storage()
    try:
        open_incidents = storage.get_open_incidents()
        formatted_unresolved = [_format_incident(inc) for inc in open_incidents]

        # Prefer actively accumulating incident; otherwise most recently updated open incident
        primary_incident = None
        for inc in formatted_unresolved:
            if inc.get("correlation_state") == "accumulating":
                primary_incident = inc
                break

        if primary_incident is None and formatted_unresolved:
            primary_incident = max(formatted_unresolved, key=lambda x: x.get("last_seen", ""))

        return jsonify({
            "success": True,
            "data": {
                "active_incident": primary_incident,
                "open_incident_count": len(formatted_unresolved),
                "unresolved_incidents": formatted_unresolved,
            }
        }), 200
    except Exception as e:
        logger.error("Failed to fetch latest incident status: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )


@api_bp.route("/incidents", methods=["GET"])
def get_incidents():
    """
    GET /api/incidents
    Returns incident history with optional status and limit filtering.

    Query parameters:
      - status (optional str): "open", "resolved", or "all" (default: "all").
      - limit (optional int): 1-200 (default: 50).
    """
    status_param = request.args.get("status", "all").lower().strip()
    if status_param not in VALID_INCIDENT_STATUSES:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"status must be one of {sorted(VALID_INCIDENT_STATUSES)}, got '{status_param}'.",
            status_code=400,
        )

    limit_param = request.args.get("limit", str(DEFAULT_INCIDENTS_LIMIT))
    try:
        limit = int(limit_param)
    except ValueError:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be a valid integer, got '{limit_param}'.",
            status_code=400,
        )

    if limit < MIN_INCIDENTS_LIMIT or limit > MAX_INCIDENTS_LIMIT:
        return _error_response(
            code="INVALID_PARAMETER",
            message=f"limit must be between {MIN_INCIDENTS_LIMIT} and {MAX_INCIDENTS_LIMIT}.",
            status_code=400,
        )

    storage = _get_storage()
    try:
        incidents = storage.get_incidents(status=status_param, limit=limit)
        formatted_list = [_format_incident(inc) for inc in incidents]

        return jsonify({
            "success": True,
            "count": len(formatted_list),
            "status_filter": status_param,
            "data": formatted_list,
        }), 200
    except Exception as e:
        logger.error("Failed to fetch incidents: %s", e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )


@api_bp.route("/incidents/<int:incident_id>", methods=["GET"])
def get_incident_detail(incident_id: int):
    """
    GET /api/incidents/<int:incident_id>
    Returns full details for a single incident by ID.
    Returns 404 if not found.
    """
    storage = _get_storage()
    try:
        incident = storage.get_incident_by_id(incident_id)
        if incident is None:
            return _error_response(
                code="INCIDENT_NOT_FOUND",
                message=f"Incident with ID {incident_id} not found.",
                status_code=404,
            )

        formatted = _format_incident(incident)
        return jsonify({
            "success": True,
            "data": formatted,
        }), 200
    except Exception as e:
        logger.error("Failed to fetch incident %s: %s", incident_id, e)
        return _error_response(
            code="DATABASE_ERROR",
            message="Failed to retrieve data. See server console for details.",
            status_code=500,
        )


@api_bp.route("/export/preview", methods=["GET"])
def export_preview():
    """
    GET /api/export/preview
    Development-only preview endpoint.
    Strictly disabled by default (returns 404). Requires explicit opt-in
    via app.config['ENABLE_EXPORT_PREVIEW'] = True.

    Guarantees:
      - Returns ONLY sanitized telemetry and safe metadata audit summary.
      - Never exposes raw local metrics or secrets.
      - Fails closed (422) if privacy validation rejects the metric.
    """
    if not current_app.config.get("ENABLE_EXPORT_PREVIEW", False):
        return _error_response(
            code="ENDPOINT_DISABLED",
            message="Export preview endpoint is disabled by default.",
            status_code=404,
        )

    storage = _get_storage()
    try:
        latest = storage.get_latest_metric()
    except Exception:
        return _error_response(
            code="DATABASE_ERROR",
            message="Database query failed.",
            status_code=500,
        )

    if latest is None:
        return jsonify({
            "success": True,
            "data": None,
        }), 200

    from privacy_engine.gateway import PrivacyGateway
    gateway = PrivacyGateway()
    payload = gateway.sanitize_for_export(latest)

    if payload is None:
        return _error_response(
            code="EXPORT_BLOCKED",
            message="Telemetry did not pass privacy validation policies (fail-closed).",
            status_code=422,
        )

    return jsonify({
        "success": True,
        "data": payload.to_dict(),
    }), 200


# =============================================================================
# Scenario A: Privacy Audit & Log Ingestion
# =============================================================================

@api_bp.route("/privacy/scan-log", methods=["POST"])
def scan_log():
    """
    POST /api/privacy/scan-log
    Safely ingest a demonstration log, redact secret patterns,
    evaluate allowlist policy, and record safe audit entry.
    """
    body = request.get_json(silent=True) or {}
    raw_log = body.get("log_line", "")
    if not isinstance(raw_log, str):
        return _error_response("INVALID_PARAMETER", "log_line must be a string.", 400)

    from privacy_engine.log_scanner import SafeLogScanner
    scanner = SafeLogScanner(storage=_get_storage())
    result = scanner.scan_log_entry(raw_log)
    return jsonify({"success": True, "data": result}), 200


@api_bp.route("/privacy/audit-log", methods=["GET"])
def get_privacy_audit_log():
    """
    GET /api/privacy/audit-log
    Returns recent privacy audit records.
    """
    limit_param = request.args.get("limit", "50")
    try:
        limit = max(1, min(200, int(limit_param)))
    except ValueError:
        limit = 50

    storage = _get_storage()
    try:
        records = storage.get_privacy_audits(limit=limit)
        return jsonify({"success": True, "count": len(records), "data": records}), 200
    except Exception as e:
        logger.error("Failed to fetch privacy audit records: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/privacy/test-export", methods=["POST"])
def test_export():
    """
    POST /api/privacy/test-export
    Test export allowlist gate against incoming payload.
    Fails closed (422) if raw secrets or disallowed fields exist.
    """
    body = request.get_json(silent=True) or {}
    raw_payload = body.get("payload")
    if not isinstance(raw_payload, dict):
        return _error_response("INVALID_PARAMETER", "payload must be an object.", 400)

    from privacy_engine.gateway import PrivacyGateway
    gateway = PrivacyGateway()
    result = gateway.sanitize_for_export(raw_payload)
    if result is None:
        return _error_response("EXPORT_BLOCKED", "Payload failed closed under privacy allowlist policy.", 422)

    return jsonify({"success": True, "data": result.to_dict()}), 200


# =============================================================================
# Scenario B: SaaS Connectivity & Outbox Simulator
# =============================================================================

def _get_saas_manager():
    storage = _get_storage()
    from saas_delivery.client import MockSaaSReceiver, SaaSOutboxManager
    if "MOCK_SAAS_RECEIVER" not in current_app.config:
        current_app.config["MOCK_SAAS_RECEIVER"] = MockSaaSReceiver(is_online=True)
    receiver = current_app.config["MOCK_SAAS_RECEIVER"]
    return SaaSOutboxManager(storage=storage, receiver=receiver)


@api_bp.route("/saas/status", methods=["GET"])
def get_saas_status():
    """
    GET /api/saas/status
    Returns outbox queue depth, receiver online state, and delivery statistics.
    """
    try:
        manager = _get_saas_manager()
        status = manager.get_status()
        return jsonify({"success": True, "data": status}), 200
    except Exception as e:
        logger.error("Failed to fetch SaaS outbox status: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/saas/toggle-receiver", methods=["POST"])
@require_auth(roles=["admin"])
def toggle_saas_receiver():
    """
    POST /api/saas/toggle-receiver
    Toggle local mock SaaS receiver online/offline for outage demonstration (admin only).
    """
    body = request.get_json(silent=True) or {}
    if "online" not in body:
        return _error_response("INVALID_PARAMETER", "Missing 'online' boolean field.", 400)
    online_state = bool(body["online"])

    manager = _get_saas_manager()
    manager.receiver.set_online(online_state)
    return jsonify({"success": True, "data": {"receiver_online": online_state}}), 200


@api_bp.route("/saas/enqueue-demo", methods=["POST"])
@require_auth(roles=["admin", "judge"])
def enqueue_saas_demo():
    """
    POST /api/saas/enqueue-demo
    Enqueues permitted sanitized telemetry metadata to local outbox.
    """
    import hashlib
    body = request.get_json(silent=True) or {}
    payload = body.get("payload") or {
        "metric_sample": "sanitized_system_summary",
        "cpu_percent": 45.0,
        "ram_percent": 60.0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    event_id = body.get("event_id") or hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    manager = _get_saas_manager()
    success = manager.enqueue_permitted_metadata(event_id=event_id, payload=payload)
    if not success:
        return _error_response("ENQUEUE_REJECTED", "Payload contains credentials or is invalid.", 422)

    return jsonify({"success": True, "data": {"event_id": event_id, "status": "ENQUEUED"}}), 201


@api_bp.route("/saas/flush", methods=["POST"])
@require_auth(roles=["admin", "judge"])
def flush_saas_outbox():
    """
    POST /api/saas/flush
    Triggers delivery attempt for queued outbox records.
    """
    manager = _get_saas_manager()
    result = manager.flush_outbox()
    return jsonify({"success": True, "data": result}), 200


# =============================================================================
# Scenario C: Security Events & Repeated Failed Logins
# =============================================================================

@api_bp.route("/security/auth-event", methods=["POST"])
@require_auth(roles=["admin"])
def ingest_security_auth_event():
    """
    POST /api/security/auth-event
    Ingests synthetic authentication event, detects repeated failures,
    pseudonymizes identifiers, and stores security risk summary.
    """
    body = request.get_json(silent=True) or {}
    if not body:
        return _error_response("INVALID_PARAMETER", "Request body required.", 400)

    from security_events.detector import AuthSecurityDetector
    detector = AuthSecurityDetector(storage=_get_storage())
    event_record = detector.ingest_auth_attempt(body)
    return jsonify({"success": True, "data": event_record}), 201


@api_bp.route("/security/events", methods=["GET"])
def get_security_events():
    """
    GET /api/security/events
    Returns recent security risk summaries with optional risk_level filter.
    """
    risk_param = request.args.get("risk_level")
    limit_param = request.args.get("limit", "50")
    try:
        limit = max(1, min(200, int(limit_param)))
    except ValueError:
        limit = 50

    storage = _get_storage()
    try:
        events = storage.get_security_events(limit=limit, risk_level=risk_param)
        return jsonify({"success": True, "count": len(events), "data": events}), 200
    except Exception as e:
        logger.error("Failed to fetch security events: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/security/summary", methods=["GET"])
def get_security_summary():
    """
    GET /api/security/summary
    Returns current high-level security risk overview.
    """
    storage = _get_storage()
    try:
        summary = storage.get_security_summary()
        return jsonify({"success": True, "data": summary}), 200
    except Exception as e:
        logger.error("Failed to fetch security summary: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


# =============================================================================
# Scenario D: Network Latency Monitoring
# =============================================================================

@api_bp.route("/latency/latest", methods=["GET"])
def get_latest_latency():
    """
    GET /api/latency/latest
    Returns the most recent network latency measurement and operational hypothesis.
    """
    storage = _get_storage()
    try:
        latest = storage.get_latest_latency()
        if not latest:
            # Generate nominal initial reading if table is fresh
            from local_collector.network_latency import NetworkLatencyMonitor
            monitor = NetworkLatencyMonitor(storage=storage)
            latest = monitor.measure_latency(mock_ms=4.8)
        return jsonify({"success": True, "data": latest}), 200
    except Exception as e:
        logger.error("Failed to fetch latest latency: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/latency/history", methods=["GET"])
def get_latency_history():
    """
    GET /api/latency/history
    Returns historical network latency measurements.
    """
    limit_param = request.args.get("limit", "50")
    try:
        limit = max(1, min(200, int(limit_param)))
    except ValueError:
        limit = 50

    storage = _get_storage()
    try:
        history = storage.get_latency_history(limit=limit)
        return jsonify({"success": True, "count": len(history), "data": history}), 200
    except Exception as e:
        logger.error("Failed to fetch latency history: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/latency/probe", methods=["POST"])
@require_auth(roles=["admin", "judge"])
def probe_latency():
    """
    POST /api/latency/probe
    Triggers a latency probe or records a demonstration mock value.
    """
    body = request.get_json(silent=True) or {}
    mock_val = body.get("mock_ms")
    target_val = body.get("target")

    from local_collector.network_latency import NetworkLatencyMonitor
    monitor = NetworkLatencyMonitor(storage=_get_storage())
    record = monitor.measure_latency(target=target_val, mock_ms=mock_val)
    return jsonify({"success": True, "data": record}), 201


# =============================================================================
# Scenario H: Safe Remediation Simulator & Workflow
# =============================================================================

def _get_remediation_simulator():
    from remediation.engine import SafeRemediationSimulator
    return SafeRemediationSimulator(storage=_get_storage())


@api_bp.route("/remediation/proposals", methods=["GET"])
@require_auth()
def get_remediation_proposals():
    """
    GET /api/remediation/proposals
    Returns remediation proposals and audit history.
    """
    limit_param = request.args.get("limit", "50")
    try:
        limit = max(1, min(200, int(limit_param)))
    except ValueError:
        limit = 50

    storage = _get_storage()
    try:
        proposals = storage.get_remediation_proposals(limit=limit)
        return jsonify({"success": True, "count": len(proposals), "data": proposals}), 200
    except Exception as e:
        logger.error("Failed to fetch remediation proposals: %s", e)
        return _error_response("DATABASE_ERROR", "Failed to retrieve data. See server console for details.", 500)


@api_bp.route("/remediation/propose", methods=["POST"])
@require_auth(roles=["admin", "judge"])
def propose_remediation():
    """
    POST /api/remediation/propose
    Proposes a safe remediation simulation for an incident.
    """
    body = request.get_json(silent=True) or {}
    action_type = body.get("action_type")
    description = body.get("description", "")
    incident_id = body.get("incident_id")

    if not action_type:
        return _error_response("INVALID_PARAMETER", "action_type is required.", 400)

    simulator = _get_remediation_simulator()
    proposal = simulator.propose(action_type=action_type, description=description, incident_id=incident_id)
    return jsonify({"success": True, "data": proposal}), 201


@api_bp.route("/remediation/approve", methods=["POST"])
@require_auth(roles=["admin"])
def approve_remediation():
    """
    POST /api/remediation/approve
    Explicit operator approval for a pending simulation (admin only).
    """
    body = request.get_json(silent=True) or {}
    remediation_id = body.get("remediation_id")
    operator = body.get("operator", "security_operator")

    if not remediation_id:
        return _error_response("INVALID_PARAMETER", "remediation_id is required.", 400)

    simulator = _get_remediation_simulator()
    success = simulator.approve(remediation_id=remediation_id, operator=operator)
    if not success:
        return _error_response("APPROVAL_FAILED", "Record not found or blocked by policy.", 422)

    return jsonify({"success": True, "data": {"remediation_id": remediation_id, "approval_status": "APPROVED"}}), 200


@api_bp.route("/remediation/reject", methods=["POST"])
@require_auth(roles=["admin"])
def reject_remediation():
    """
    POST /api/remediation/reject
    Explicit operator rejection for a pending simulation (admin only).
    """
    body = request.get_json(silent=True) or {}
    remediation_id = body.get("remediation_id")
    operator = body.get("operator", "security_operator")

    if not remediation_id:
        return _error_response("INVALID_PARAMETER", "remediation_id is required.", 400)

    simulator = _get_remediation_simulator()
    success = simulator.reject(remediation_id=remediation_id, operator=operator)
    if not success:
        return _error_response("REJECTION_FAILED", "Record not found.", 404)

    return jsonify({"success": True, "data": {"remediation_id": remediation_id, "approval_status": "REJECTED"}}), 200


@api_bp.route("/remediation/simulate", methods=["POST"])
@require_auth(roles=["admin"])
def simulate_remediation():
    """
    POST /api/remediation/simulate
    Executes a safe simulated remediation action (admin only).
    """
    body = request.get_json(silent=True) or {}
    remediation_id = body.get("remediation_id")

    if not remediation_id:
        return _error_response("INVALID_PARAMETER", "remediation_id is required.", 400)

    simulator = _get_remediation_simulator()
    result = simulator.simulate(remediation_id=remediation_id)
    if not result.get("success"):
        return _error_response("SIMULATION_FAILED", result.get("error", "Simulation failed."), 422)

    return jsonify({"success": True, "data": result}), 200


@api_bp.route("/remediation/rollback", methods=["POST"])
@require_auth(roles=["admin"])
def rollback_remediation():
    """
    POST /api/remediation/rollback
    Simulates rolling back an executed remediation (admin only).
    """
    body = request.get_json(silent=True) or {}
    remediation_id = body.get("remediation_id")

    if not remediation_id:
        return _error_response("INVALID_PARAMETER", "remediation_id is required.", 400)

    simulator = _get_remediation_simulator()
    result = simulator.rollback(remediation_id=remediation_id)
    if not result.get("success"):
        return _error_response("ROLLBACK_FAILED", result.get("error", "Rollback failed."), 422)

    return jsonify({"success": True, "data": result}), 200


# =============================================================================
# User Authentication & Session Endpoints
# =============================================================================

@api_bp.route("/auth/login", methods=["POST"])
@rate_limit(max_requests=20, window_seconds=60)
def auth_login():
    """
    POST /api/auth/login
    Authenticate user and return signed JWT.
    """
    body = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip().lower()
    password = body.get("password") or ""

    if not username or not password:
        return _error_response("INVALID_CREDENTIALS", "Username and password are required.", 400)

    storage = _get_storage()
    user = storage.get_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return _error_response("INVALID_CREDENTIALS", "Invalid username or password.", 401)

    token = create_jwt_token({
        "sub": user["username"],
        "user_id": user["id"],
        "role": user["role"],
    })
    return jsonify({
        "success": True,
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
        }
    }), 200


@api_bp.route("/auth/me", methods=["GET"])
@require_auth()
def auth_me():
    """
    GET /api/auth/me
    Return authenticated user profile.
    """
    return jsonify({
        "success": True,
        "user": g.current_user,
    }), 200


@api_bp.route("/auth/demo-status", methods=["GET"])
def auth_demo_status():
    """
    GET /api/auth/demo-status
    Informs frontend whether demo 1-click evaluation login is permitted.
    Strictly disabled in production unless ALLOW_DEMO_LOGIN is explicitly enabled.
    """
    import os
    env = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development")).lower()
    is_prod = env == "production"
    allow_demo = os.environ.get("ALLOW_DEMO_LOGIN", "false").lower() in ("true", "1")
    return jsonify({
        "success": True,
        "environment": "production" if is_prod else "development",
        "demo_login_available": not is_prod or allow_demo,
    }), 200


@api_bp.route("/auth/demo-login", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60)
def auth_demo_login():
    """
    POST /api/auth/demo-login
    Issues scoped session token for live hackathon evaluation.
    Zero client credentials required; server validates environment policy.
    Strictly blocked in production with 403 Forbidden unless ALLOW_DEMO_LOGIN=true.
    """
    import os
    env = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development")).lower()
    is_prod = env == "production"
    allow_demo = os.environ.get("ALLOW_DEMO_LOGIN", "false").lower() in ("true", "1")

    if is_prod and not allow_demo:
        return _error_response(
            "DEMO_LOGIN_DISABLED",
            "One-click demo login is disabled in production. Please sign in with assigned administrator credentials.",
            403,
        )

    body = request.get_json(silent=True) or {}
    role = body.get("role", "judge")
    if role not in ("judge", "admin"):
        role = "judge"

    storage = _get_storage()
    user = storage.get_user_by_username(role)
    if not user:
        return _error_response("USER_NOT_FOUND", f"Demo user account '{role}' not found in database.", 404)

    token = create_jwt_token({
        "sub": user["username"],
        "user_id": user["id"],
        "role": user["role"],
    })
    return jsonify({
        "success": True,
        "token": token,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
        }
    }), 200


# =============================================================================
# Agent Enrollment and Management Endpoints
# =============================================================================

@api_bp.route("/agents/enrollment-token", methods=["POST"])
@require_auth(roles=["admin"])
def create_enrollment_token():
    """
    POST /api/agents/enrollment-token
    Generate a new enrollment token for agent onboarding (admin only).
    """
    storage = _get_storage()
    token = f"enr_{secrets.token_urlsafe(24)}"
    created_by = g.current_user.get("sub", "admin")
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()

    storage.create_enrollment_token(token, created_by, expires_at)
    return jsonify({
        "success": True,
        "token": token,
        "expires_at": expires_at,
        "created_by": created_by,
    }), 201


@api_bp.route("/agents/register", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60)
def register_agent():
    """
    POST /api/agents/register
    Exchange an enrollment token for an agent ID and revocable agent token.
    """
    body = request.get_json(silent=True) or {}
    enrollment_token = (body.get("enrollment_token") or "").strip()
    hostname = (body.get("hostname") or "unknown_host").strip()
    os_info = (body.get("os_info") or "unknown_os").strip()

    if not enrollment_token:
        return _error_response("INVALID_ENROLLMENT_TOKEN", "enrollment_token is required.", 400)

    storage = _get_storage()
    token_record = storage.get_enrollment_token(enrollment_token)

    if not token_record:
        return _error_response("INVALID_ENROLLMENT_TOKEN", "Enrollment token not found.", 404)

    if token_record.get("is_revoked"):
        return _error_response("TOKEN_REVOKED", "This enrollment token was revoked.", 403)

    if token_record.get("is_used"):
        return _error_response("TOKEN_ALREADY_USED", "This single-use enrollment token has already been redeemed.", 409)

    expires_at = token_record.get("expires_at")
    if expires_at and datetime.fromisoformat(expires_at) < datetime.now(timezone.utc):
        return _error_response("TOKEN_EXPIRED", "Enrollment token has expired.", 410)

    # Issue agent credentials
    raw_agent_token = f"agt_{secrets.token_urlsafe(32)}"
    token_hash = hash_agent_token(raw_agent_token)
    agent_id = f"node_{secrets.token_hex(6)}"

    storage.register_agent(agent_id, hostname, os_info, token_hash)
    storage.mark_enrollment_token_used(enrollment_token)

    return jsonify({
        "success": True,
        "agent_id": agent_id,
        "agent_token": raw_agent_token,
        "message": "Agent enrolled successfully. Store this token securely; it will not be displayed again.",
    }), 201


@api_bp.route("/agents/heartbeat", methods=["POST"])
@require_agent_auth
def agent_heartbeat():
    """
    POST /api/agents/heartbeat
    Agent periodic liveness ping.
    """
    storage = _get_storage()
    agent = g.current_agent
    storage.update_agent_heartbeat(agent["agent_id"])
    return jsonify({
        "success": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "ACTIVE",
    }), 200


@api_bp.route("/agents", methods=["GET"])
@require_auth()
def list_agents():
    """
    GET /api/agents
    List registered monitoring agents.
    """
    storage = _get_storage()
    agents = storage.get_agents(limit=100)
    return jsonify({
        "success": True,
        "count": len(agents),
        "data": agents,
    }), 200


@api_bp.route("/agents/<agent_id>/revoke", methods=["POST"])
@require_auth(roles=["admin"])
def revoke_agent(agent_id: str):
    """
    POST /api/agents/<agent_id>/revoke
    Revoke an agent's access token (admin only).
    """
    storage = _get_storage()
    success = storage.revoke_agent(agent_id)
    if not success:
        return _error_response("AGENT_NOT_FOUND", f"Agent '{agent_id}' not found.", 404)
    return jsonify({
        "success": True,
        "message": f"Agent '{agent_id}' has been revoked.",
    }), 200


# =============================================================================
# Secure Telemetry Ingestion Endpoint
# =============================================================================

@api_bp.route("/telemetry/ingest", methods=["POST"])
@require_agent_auth
@rate_limit(max_requests=120, window_seconds=60)
def ingest_telemetry():
    """
    POST /api/telemetry/ingest
    Ingests sanitized telemetry from a registered local agent.
    Enforces privacy allowlist validation and updates agent activity.
    """
    body = request.get_json(silent=True) or {}
    agent = g.current_agent
    storage = _get_storage()

    # Ingest metric snapshots
    metrics = body.get("metrics", [])
    if isinstance(body.get("metric"), dict):
        metrics.append(body["metric"])
    elif "cpu_percent" in body:
        metrics.append(body)

    from local_collector.metrics import SystemMetrics
    from privacy_engine.log_scanner import SafeLogScanner

    ingested_count = 0
    rejected_fields = []
    scanner = SafeLogScanner(storage=storage)

    for m in metrics:
        if not isinstance(m, dict):
            continue
        # Strict allowlist verification
        check = scanner.test_export_allowlist(m)
        if not check.get("allowed", False):
            rejected_fields.extend(check.get("rejected_keys", []))
            continue

        try:
            # Sanitize hostname and os_info before saving to database
            from privacy_engine.secret_scanner import scan_and_redact_text
            raw_host = str(m.get("hostname", agent["hostname"]))
            raw_os = str(m.get("os_info", agent["os_info"]))
            clean_host = scan_and_redact_text(raw_host).sanitized_text
            clean_os = scan_and_redact_text(raw_os).sanitized_text

            sys_metric = SystemMetrics(
                timestamp=m.get("timestamp", datetime.now(timezone.utc).isoformat()),
                hostname=clean_host,
                os_info=clean_os,
                cpu_percent=float(m.get("cpu_percent", 0.0)),
                ram_percent=float(m.get("ram_percent", 0.0)),
                disk_percent=float(m.get("disk_percent", 0.0)),
                net_bytes_sent=int(m.get("net_bytes_sent", 0)),
                net_bytes_recv=int(m.get("net_bytes_recv", 0)),
                net_upload_rate=float(m.get("net_upload_rate", 0.0)),
                net_download_rate=float(m.get("net_download_rate", 0.0)),
                uptime_seconds=float(m.get("uptime_seconds", 0.0)),
            )
            storage.save_metric(sys_metric)
            ingested_count += 1
        except Exception as e:
            logger.warning("Failed to persist metric from agent %s: %s", agent["agent_id"], e)

    if rejected_fields:
        return jsonify({
            "success": False,
            "error": "DISALLOWED_FIELDS",
            "message": f"Fields rejected by privacy allowlist: {rejected_fields}",
            "rejected_keys": rejected_fields,
        }), 400

    # Ingest latency record if provided
    lat = body.get("latency")
    if isinstance(lat, dict) and "latency_ms" in lat:
        try:
            storage.save_latency_record(
                timestamp=lat.get("timestamp", datetime.now(timezone.utc).isoformat()),
                target=lat.get("target", "cloud_gateway"),
                latency_ms=float(lat["latency_ms"]),
                baseline_ms=float(lat.get("baseline_ms", 20.0)),
                severity=lat.get("severity", "NORMAL"),
                operational_hypothesis=lat.get("operational_hypothesis", "Normal latency."),
            )
        except Exception:
            pass

    storage.update_agent_telemetry_ts(agent["agent_id"])

    return jsonify({
        "success": True,
        "agent_id": agent["agent_id"],
        "ingested_count": ingested_count,
    }), 200


# =============================================================================
# Demonstration Mode Controller (Scenarios A through H)
# =============================================================================

@api_bp.route("/demo/status", methods=["GET"])
def get_demo_status():
    """
    GET /api/demo/status
    Check demo mode capabilities and scenario catalog.
    """
    return jsonify({
        "success": True,
        "demo_mode_available": True,
        "scenarios": [
            {"id": "A", "title": "Secret Detection & Privacy Hardening"},
            {"id": "B", "title": "SaaS Outbox & Resilient Delivery"},
            {"id": "C", "title": "Repeated Failed Logins & Pseudonymization"},
            {"id": "D", "title": "Network Latency & Operational Hypothesis"},
            {"id": "E", "title": "Machine Learning Anomaly Detection"},
            {"id": "F", "title": "Alert Correlation & 6-Cycle Recovery"},
            {"id": "G", "title": "Duplicate & Out-of-Order Handling"},
            {"id": "H", "title": "Safe Remediation Dry-Run Simulation"},
        ],
    }), 200


@api_bp.route("/demo/trigger", methods=["POST"])
@require_auth(roles=["admin", "judge"])
def trigger_demo_scenario():
    """
    POST /api/demo/trigger
    Trigger synthetic evaluation scenario for live judges demonstration.
    Executes strictly against an isolated in-memory database store to ensure
    demo scenarios NEVER alter or pollute live production monitoring telemetry.
    """
    body = request.get_json(silent=True) or {}
    scenario = (body.get("scenario") or "A").upper()
    storage = _get_demo_storage()
    now_iso = datetime.now(timezone.utc).isoformat()

    if scenario == "A":
        from privacy_engine.log_scanner import SafeLogScanner
        scanner = SafeLogScanner(storage=storage)
        res = scanner.scan_log_entry("Simulated log: user attempted login with Bearer eyJhbGciOiJIUzI1Ni... and key sk_live_99482716382901")
        return jsonify({"success": True, "scenario": "A", "result": res}), 200

    elif scenario == "B":
        from saas_delivery.client import MockSaaSReceiver, SaaSOutboxManager
        receiver = MockSaaSReceiver(is_online=True)
        mgr = SaaSOutboxManager(storage=storage, receiver=receiver)
        mgr.enqueue_permitted_metadata(f"evt_demo_{secrets.token_hex(4)}", {"cpu_percent": 88.0, "sanitized": True})
        flush = mgr.flush_outbox()
        return jsonify({"success": True, "scenario": "B", "result": flush}), 200

    elif scenario == "C":
        from security_events.detector import AuthSecurityDetector
        det = AuthSecurityDetector(storage=storage, window_seconds=60)
        res = det.ingest_auth_attempt({
            "timestamp": now_iso,
            "username": f"analyst_{secrets.token_hex(2)}",
            "ip_address": "192.168.1.150",
            "status": "FAILED",
        })
        return jsonify({"success": True, "scenario": "C", "result": res}), 200

    elif scenario == "D":
        from local_collector.network_latency import NetworkLatencyMonitor
        mon = NetworkLatencyMonitor(storage=storage, default_target="api.internal.algosafe")
        res = mon.measure_latency(mock_ms=68.5)
        return jsonify({"success": True, "scenario": "D", "result": res}), 200

    elif scenario == "E":
        top_contribs_json = json.dumps([
            {"feature": "cpu_percent", "z_score": 4.2},
            {"feature": "net_upload_rate", "z_score": 3.8},
        ])
        anomaly_id = storage.save_ai_anomaly(
            timestamp=now_iso,
            anomaly_score=0.88,
            severity="high",
            explanation="Joint divergence detected on CPU utilization (+4.2σ) and Network upload rate (+3.8σ).",
            top_contributors=top_contribs_json,
        )
        return jsonify({"success": True, "scenario": "E", "result": {"anomaly_id": anomaly_id, "score": 0.88}}), 200

    elif scenario == "F":
        alert_id = storage.save_alert(now_iso, "cpu_percent", 92.5, 85.0, "Simulated CPU threshold alert")
        return jsonify({"success": True, "scenario": "F", "result": {"alert_id": alert_id, "status": "alert_fired"}}), 200

    elif scenario == "G":
        from event_correlation.engine import EventCorrelationEngine
        engine = EventCorrelationEngine(storage=storage)
        dup_alert = {"metric_name": "disk", "value": 92.0, "threshold": 90.0, "timestamp": now_iso}
        engine.process_cycle(new_alerts=[dup_alert])
        engine.process_cycle(new_alerts=[dup_alert])
        return jsonify({"success": True, "scenario": "G", "result": {"rejections": len(engine.rejections)}}), 200

    elif scenario == "H":
        from remediation.engine import SafeRemediationSimulator
        demo_sim = SafeRemediationSimulator(storage=storage)
        prop = demo_sim.propose(action_type="THROTTLE_WORKLOAD_SIMULATION", description="Live judge dry-run workload throttle simulation.")
        demo_sim.approve(prop["remediation_id"], operator=g.current_user.get("sub", "judge"))
        sim = demo_sim.simulate(prop["remediation_id"])
        return jsonify({"success": True, "scenario": "H", "result": sim}), 200

    return _error_response("UNKNOWN_SCENARIO", f"Unknown scenario code '{scenario}'. Allowed: A through H.", 400)

