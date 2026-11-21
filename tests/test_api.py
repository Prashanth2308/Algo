"""
AlgoSafe — tests/test_api.py
Comprehensive test suite for the Phase 2A local REST API.

Covers:
  - GET /api/health (database connectivity check, service unavailable handling)
  - GET /api/metrics/latest (with populated data, and with empty database)
  - GET /api/metrics/history (default limit, custom limit, invalid limit validation)
  - GET /api/alerts (all alerts, filter open, filter resolved, invalid status)
  - GET /api/alerts/open (only unresolved alerts)
  - Limit bounds checking (min 1, max 500 for metrics, max 200 for alerts)
  - Database error handling (returns 500/503 gracefully with structured JSON)
  - CORS header validation for allowed React origins and credentials restriction
"""

import json
import pytest
from unittest.mock import patch

from api.app import create_app
from local_collector.metrics import SystemMetrics


def make_test_metric(cpu_percent: float = 45.0, ram_percent: float = 55.0, disk_percent: float = 65.0) -> SystemMetrics:
    """Helper to create a valid SystemMetrics instance."""
    return SystemMetrics(
        timestamp="2026-11-20T17:00:00+00:00",
        hostname="test-host",
        os_info="TestOS-1.0",
        cpu_percent=cpu_percent,
        ram_percent=ram_percent,
        disk_percent=disk_percent,
        net_bytes_sent=1024,
        net_bytes_recv=2048,
        net_upload_rate=100.0,
        net_download_rate=200.0,
        uptime_seconds=3600.0,
    )


@pytest.fixture
def app():
    """Create a Flask test application backed by an isolated in-memory SQLite database."""
    flask_app = create_app(db_path=":memory:")
    flask_app.config["TESTING"] = True
    return flask_app


@pytest.fixture
def storage(app):
    """Storage instance backed by the test Flask application."""
    return app.config["STORAGE"]


@pytest.fixture
def client(app):
    """Test client for issuing HTTP requests against the test Flask application."""
    return app.test_client()


@pytest.fixture
def populated_client(app):
    """Test client with sample metrics and alerts pre-seeded in the database."""
    storage = app.config["STORAGE"]

    # Seed 3 metrics
    storage.save_metric(make_test_metric(cpu_percent=10.0))
    storage.save_metric(make_test_metric(cpu_percent=20.0))
    storage.save_metric(make_test_metric(cpu_percent=30.0))

    # Seed 2 alerts (1 open, 1 resolved)
    storage.save_alert(
        timestamp="2026-11-20T17:05:00+00:00",
        metric_name="cpu",
        value=92.0,
        threshold=85.0,
        message="AlgoSafe Alert: CPU usage is 92.0%",
    )
    # The first one above is resolved = 0 (open)

    storage.save_alert(
        timestamp="2026-11-20T17:06:00+00:00",
        metric_name="ram",
        value=89.0,
        threshold=85.0,
        message="AlgoSafe Alert: RAM usage is 89.0%",
    )
    storage.resolve_alert("ram")  # Mark the RAM alert as resolved = 1

    return app.test_client()


# -----------------------------------------------------------------------------
# 1. Health Endpoint Tests
# -----------------------------------------------------------------------------

class TestHealthEndpoint:
    """Tests for GET /api/health."""

    def test_health_healthy(self, client):
        """GET /api/health returns 200 with status=healthy when database is connected."""
        response = client.get("/api/health")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["data"]["status"] == "healthy"
        assert json_data["data"]["database"] == "connected"
        assert "timestamp" in json_data["data"]

    def test_health_database_failure(self, app, client):
        """GET /api/health returns 503 when database connectivity fails."""
        with patch.object(app.config["STORAGE"], "check_connection", return_value=False):
            response = client.get("/api/health")
            assert response.status_code == 503
            json_data = response.get_json()
            assert json_data["success"] is False
            assert json_data["error"]["code"] == "DATABASE_UNAVAILABLE"


# -----------------------------------------------------------------------------
# 2. Latest Metrics Endpoint Tests
# -----------------------------------------------------------------------------

class TestLatestMetricsEndpoint:
    """Tests for GET /api/metrics/latest."""

    def test_latest_metric_empty_db(self, client):
        """GET /api/metrics/latest returns 200 with data=null when database is empty."""
        response = client.get("/api/metrics/latest")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["data"] is None
        assert "No metrics recorded yet" in json_data["message"]

    def test_latest_metric_populated(self, populated_client):
        """GET /api/metrics/latest returns the most recent record with all fields."""
        response = populated_client.get("/api/metrics/latest")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["data"] is not None
        assert json_data["data"]["cpu_percent"] == 30.0
        assert json_data["data"]["hostname"] == "test-host"

        # Verify all four network fields are present and correct
        assert "net_bytes_sent" in json_data["data"]
        assert "net_bytes_recv" in json_data["data"]
        assert "net_upload_rate" in json_data["data"]
        assert "net_download_rate" in json_data["data"]
        assert json_data["data"]["net_bytes_sent"] == 1024
        assert json_data["data"]["net_bytes_recv"] == 2048
        assert json_data["data"]["net_upload_rate"] == 100.0
        assert json_data["data"]["net_download_rate"] == 200.0

    def test_latest_metric_all_fields_match_history_structure(self, populated_client):
        """GET /api/metrics/latest returns the exact same field keys as /api/metrics/history."""
        latest_res = populated_client.get("/api/metrics/latest")
        history_res = populated_client.get("/api/metrics/history?limit=1")

        latest_data = latest_res.get_json()["data"]
        history_data = history_res.get_json()["data"][0]

        expected_fields = {
            "id",
            "timestamp",
            "hostname",
            "os_info",
            "cpu_percent",
            "ram_percent",
            "disk_percent",
            "net_bytes_sent",
            "net_bytes_recv",
            "net_upload_rate",
            "net_download_rate",
            "uptime_seconds",
        }

        assert set(latest_data.keys()) == expected_fields
        assert set(latest_data.keys()) == set(history_data.keys())
        # Both endpoints should return identical records for the latest entry
        assert latest_data == history_data

    def test_latest_metric_db_error(self, app, client):
        """GET /api/metrics/latest returns 500 when database throws an exception."""
        with patch.object(app.config["STORAGE"], "get_latest_metric", side_effect=Exception("Disk error")):
            response = client.get("/api/metrics/latest")
            assert response.status_code == 500
            json_data = response.get_json()
            assert json_data["success"] is False
            assert json_data["error"]["code"] == "DATABASE_ERROR"


# -----------------------------------------------------------------------------
# 3. Metrics History Endpoint Tests
# -----------------------------------------------------------------------------

class TestMetricsHistoryEndpoint:
    """Tests for GET /api/metrics/history."""

    def test_metrics_history_default_limit(self, populated_client):
        """GET /api/metrics/history returns seeded metrics with default limit."""
        response = populated_client.get("/api/metrics/history")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 3
        assert json_data["limit"] == 50
        assert len(json_data["data"]) == 3
        # Check newest first
        assert json_data["data"][0]["cpu_percent"] == 30.0
        assert json_data["data"][1]["cpu_percent"] == 20.0
        assert json_data["data"][2]["cpu_percent"] == 10.0

    def test_metrics_history_custom_limit(self, populated_client):
        """GET /api/metrics/history?limit=2 respects the limit parameter."""
        response = populated_client.get("/api/metrics/history?limit=2")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["count"] == 2
        assert json_data["limit"] == 2
        assert len(json_data["data"]) == 2

    def test_metrics_history_invalid_limit_string(self, client):
        """GET /api/metrics/history?limit=abc returns 400 Bad Request."""
        response = client.get("/api/metrics/history?limit=abc")
        assert response.status_code == 400
        json_data = response.get_json()
        assert json_data["success"] is False
        assert json_data["error"]["code"] == "INVALID_PARAMETER"

    def test_metrics_history_limit_below_min(self, client):
        """GET /api/metrics/history?limit=0 returns 400 Bad Request."""
        response = client.get("/api/metrics/history?limit=0")
        assert response.status_code == 400
        json_data = response.get_json()
        assert json_data["success"] is False
        assert json_data["error"]["code"] == "INVALID_PARAMETER"

    def test_metrics_history_limit_above_max(self, client):
        """GET /api/metrics/history?limit=501 returns 400 Bad Request."""
        response = client.get("/api/metrics/history?limit=501")
        assert response.status_code == 400
        json_data = response.get_json()
        assert json_data["success"] is False
        assert json_data["error"]["code"] == "INVALID_PARAMETER"

    def test_metrics_history_db_error(self, app, client):
        """GET /api/metrics/history returns 500 when database throws an exception."""
        with patch.object(app.config["STORAGE"], "get_recent_metrics", side_effect=Exception("DB locked")):
            response = client.get("/api/metrics/history")
            assert response.status_code == 500
            json_data = response.get_json()
            assert json_data["success"] is False
            assert json_data["error"]["code"] == "DATABASE_ERROR"


# -----------------------------------------------------------------------------
# 4. Alerts Endpoints Tests
# -----------------------------------------------------------------------------

class TestAlertsEndpoints:
    """Tests for GET /api/alerts and GET /api/alerts/open."""

    def test_alerts_all(self, populated_client):
        """GET /api/alerts returns all alerts (open and resolved)."""
        response = populated_client.get("/api/alerts")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 2
        metric_names = {a["metric_name"] for a in json_data["data"]}
        assert metric_names == {"cpu", "ram"}

    def test_alerts_filter_open(self, populated_client):
        """GET /api/alerts?status=open returns only open alerts (resolved = 0)."""
        response = populated_client.get("/api/alerts?status=open")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 1
        assert json_data["data"][0]["metric_name"] == "cpu"
        assert json_data["data"][0]["resolved"] == 0

    def test_alerts_filter_resolved(self, populated_client):
        """GET /api/alerts?status=resolved returns only resolved alerts (resolved = 1)."""
        response = populated_client.get("/api/alerts?status=resolved")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 1
        assert json_data["data"][0]["metric_name"] == "ram"
        assert json_data["data"][0]["resolved"] == 1

    def test_alerts_invalid_status(self, client):
        """GET /api/alerts?status=unknown returns 400 Bad Request."""
        response = client.get("/api/alerts?status=unknown")
        assert response.status_code == 400
        json_data = response.get_json()
        assert json_data["success"] is False
        assert json_data["error"]["code"] == "INVALID_PARAMETER"

    def test_alerts_invalid_limit(self, client):
        """GET /api/alerts?limit=-5 returns 400 Bad Request."""
        response = client.get("/api/alerts?limit=-5")
        assert response.status_code == 400
        json_data = response.get_json()
        assert json_data["success"] is False
        assert json_data["error"]["code"] == "INVALID_PARAMETER"

    def test_alerts_open_dedicated_endpoint(self, populated_client):
        """GET /api/alerts/open returns only currently open alerts."""
        response = populated_client.get("/api/alerts/open")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 1
        assert json_data["data"][0]["metric_name"] == "cpu"
        assert json_data["data"][0]["resolved"] == 0

    def test_alerts_open_empty_when_no_open_alerts(self, app, client):
        """GET /api/alerts/open returns empty list when no open alerts exist."""
        response = client.get("/api/alerts/open")
        assert response.status_code == 200
        json_data = response.get_json()
        assert json_data["success"] is True
        assert json_data["count"] == 0
        assert json_data["data"] == []

    def test_alerts_db_error(self, app, client):
        """GET /api/alerts returns 500 when database throws an exception."""
        with patch.object(app.config["STORAGE"], "get_alerts", side_effect=Exception("Corrupt DB")):
            response = client.get("/api/alerts")
            assert response.status_code == 500
            json_data = response.get_json()
            assert json_data["success"] is False
            assert json_data["error"]["code"] == "DATABASE_ERROR"


# -----------------------------------------------------------------------------
# 5. CORS and Security Tests
# -----------------------------------------------------------------------------

class TestCorsAndSecurity:
    """Verify CORS configuration adheres strictly to React development ports."""

    def test_cors_allowed_react_origin_3000(self, client):
        """Origin http://localhost:3000 receives CORS allow header."""
        response = client.get("/api/health", headers={"Origin": "http://localhost:3000"})
        assert response.status_code == 200
        assert response.headers.get("Access-Control-Allow-Origin") == "http://localhost:3000"
        # Credentials must NOT be allowed
        assert response.headers.get("Access-Control-Allow-Credentials") is None

    def test_cors_allowed_react_origin_5173(self, client):
        """Origin http://localhost:5173 (Vite) receives CORS allow header."""
        response = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
        assert response.status_code == 200
        assert response.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"

    def test_cors_disallowed_external_origin(self, client):
        """Disallowed or public web origins do not receive CORS allow header."""
        response = client.get("/api/health", headers={"Origin": "https://malicious-site.com"})
        assert response.status_code == 200
        assert response.headers.get("Access-Control-Allow-Origin") is None


# -----------------------------------------------------------------------------
# 6. AI Anomaly Endpoints Tests (Phase 4A)
# -----------------------------------------------------------------------------

class TestAnomalyEndpoints:
    """Tests for GET /api/anomalies/latest and GET /api/anomalies."""

    def test_get_latest_anomaly_empty(self, client):
        """When database has no anomalies, returns clean status structure."""
        res = client.get("/api/anomalies/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["has_active_anomaly"] is False
        assert data["active_anomaly"] is None
        assert data["status"] == "WARMING_UP"

    def test_get_latest_anomaly_populated(self, app, client):
        """When an anomaly is open, returns active anomaly with parsed JSON contributors."""
        storage = app.config["STORAGE"]
        aid = storage.save_ai_anomaly(
            timestamp="2026-11-20T17:00:00+00:00",
            anomaly_score=0.88,
            severity="high",
            explanation="Unusual upload bandwidth surge",
            top_contributors='[{"feature": "net_upload_rate", "z_score": 4.5}]',
        )
        res = client.get("/api/anomalies/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["has_active_anomaly"] is True
        assert data["active_anomaly"]["id"] == aid
        assert data["active_anomaly"]["severity"] == "high"
        assert isinstance(data["active_anomaly"]["top_contributors"], list)
        assert data["active_anomaly"]["top_contributors"][0]["feature"] == "net_upload_rate"

    def test_get_anomalies_filtering_and_limits(self, app, client):
        """GET /api/anomalies filters by status and validates parameters."""
        storage = app.config["STORAGE"]
        a1 = storage.save_ai_anomaly("2026-11-20T17:00:00+00:00", 0.75, "medium", "exp1", "[]")
        a2 = storage.save_ai_anomaly("2026-11-20T17:01:00+00:00", 0.95, "critical", "exp2", "[]")
        storage.resolve_ai_anomaly(a1)

        # Open only
        res_open = client.get("/api/anomalies?status=open")
        assert res_open.status_code == 200
        data_open = res_open.get_json()
        assert data_open["count"] == 1
        assert data_open["data"][0]["id"] == a2

        # Resolved only
        res_res = client.get("/api/anomalies?status=resolved")
        assert res_res.status_code == 200
        assert res_res.get_json()["count"] == 1

        # All
        res_all = client.get("/api/anomalies?status=all")
        assert res_all.status_code == 200
        assert res_all.get_json()["count"] == 2

        # Invalid status
        res_bad = client.get("/api/anomalies?status=unknown")
        assert res_bad.status_code == 400
        assert res_bad.get_json()["error"]["code"] == "INVALID_PARAMETER"

        # Invalid limit
        res_limit = client.get("/api/anomalies?limit=999")
        assert res_limit.status_code == 400
        assert res_limit.get_json()["error"]["code"] == "INVALID_PARAMETER"


# =============================================================================
# 7. Incident Endpoints (Phase 4C)
# =============================================================================

class TestIncidentEndpoints:
    """Tests for GET /api/incidents/latest, /api/incidents, /api/incidents/<id>."""

    def test_latest_incident_empty_database(self, client):
        """When no incidents exist, /api/incidents/latest returns null active incident and 0 count."""
        res = client.get("/api/incidents/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["active_incident"] is None
        assert data["open_incident_count"] == 0
        assert data["unresolved_incidents"] == []

    def test_latest_incident_multiple_unresolved_prefers_accumulating(self, client, storage):
        """When multiple unresolved incidents exist, prefers accumulating over closed-unresolved."""
        # Incident 1: closed correlation, but still open (unresolved)
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "correlation_state": "closed",
            "severity": "medium",
            "title": "Old Closed Incident",
            "summary": "Observation 1",
            "likely_cause": "CPU_SATURATION_COMPUTE",
            "confidence": 0.45,
            "root_cause_explanation": "Explanation 1",
            "signals": "[]",
            "evidence": "[]",
        })

        # Incident 2: actively accumulating
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:10:00Z",
            "last_seen": "2026-11-21T01:12:00Z",
            "status": "open",
            "correlation_state": "accumulating",
            "severity": "high",
            "title": "Actively Accumulating Incident",
            "summary": "Observation 2",
            "likely_cause": "OUTBOUND_TRAFFIC_SPIKE",
            "confidence": 0.75,
            "root_cause_explanation": "Explanation 2",
            "signals": json.dumps([{"event_id": "ev1", "metric_name": "net_upload", "value": 50000000.0}]),
            "evidence": json.dumps([{"factor": "Upload Outlier", "detail": "50 MB/s"}]),
        })

        res = client.get("/api/incidents/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["open_incident_count"] == 2
        assert len(data["unresolved_incidents"]) == 2
        # Primary is the accumulating incident!
        assert data["active_incident"]["title"] == "Actively Accumulating Incident"
        assert data["active_incident"]["correlation_state"] == "accumulating"
        # Deserialized arrays
        assert isinstance(data["active_incident"]["signals"], list)
        assert len(data["active_incident"]["signals"]) == 1
        assert isinstance(data["active_incident"]["evidence"], list)

    def test_latest_incident_falls_back_to_most_recent_when_all_closed(self, client, storage):
        """When all unresolved incidents have correlation closed, selects most recently updated."""
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "correlation_state": "closed",
            "severity": "medium",
            "title": "Earlier Closed",
            "summary": "Obs 1",
            "likely_cause": "CPU_SATURATION_COMPUTE",
            "confidence": 0.40,
            "root_cause_explanation": "Expl 1",
            "signals": "[]",
            "evidence": "[]",
        })
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:10:00Z",
            "last_seen": "2026-11-21T01:25:00Z",
            "status": "open",
            "correlation_state": "closed",
            "severity": "high",
            "title": "Later Closed",
            "summary": "Obs 2",
            "likely_cause": "HIGH_DISK_CONSUMPTION",
            "confidence": 0.60,
            "root_cause_explanation": "Expl 2",
            "signals": "[]",
            "evidence": "[]",
        })

        res = client.get("/api/incidents/latest")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["open_incident_count"] == 2
        assert data["active_incident"]["title"] == "Later Closed"

    def test_incidents_history_filtering_and_pagination(self, client, storage):
        """GET /api/incidents supports status filtering and limit bounds."""
        # Seed 1 open and 1 resolved
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "severity": "medium",
            "title": "Open Inc",
            "summary": "Obs",
            "likely_cause": "CPU_SATURATION_COMPUTE",
            "confidence": 0.5,
            "root_cause_explanation": "Expl",
            "signals": "[]",
            "evidence": "[]",
        })
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "resolved_at": "2026-11-21T01:10:00Z",
            "status": "resolved",
            "severity": "low",
            "title": "Resolved Inc",
            "summary": "Obs",
            "likely_cause": "TRANSIENT_METRIC_SPIKE",
            "confidence": 0.3,
            "root_cause_explanation": "Expl",
            "signals": "[]",
            "evidence": "[]",
        })

        # All
        res_all = client.get("/api/incidents?status=all")
        assert res_all.status_code == 200
        assert res_all.get_json()["count"] == 2

        # Open
        res_open = client.get("/api/incidents?status=open")
        assert res_open.status_code == 200
        assert res_open.get_json()["count"] == 1
        assert res_open.get_json()["data"][0]["title"] == "Open Inc"

        # Resolved
        res_res = client.get("/api/incidents?status=resolved")
        assert res_res.status_code == 200
        assert res_res.get_json()["count"] == 1
        assert res_res.get_json()["data"][0]["title"] == "Resolved Inc"

        # Limit
        res_lim = client.get("/api/incidents?limit=1")
        assert res_lim.status_code == 200
        assert res_lim.get_json()["count"] == 1

        # Parameter validation
        assert client.get("/api/incidents?status=invalid").status_code == 400
        assert client.get("/api/incidents?limit=0").status_code == 400
        assert client.get("/api/incidents?limit=201").status_code == 400
        assert client.get("/api/incidents?limit=abc").status_code == 400

    def test_incident_detail_by_id_and_404(self, client, storage):
        """GET /api/incidents/<id> returns single incident or 404."""
        inc_id = storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "severity": "critical",
            "title": "Detail Incident",
            "summary": "Obs",
            "likely_cause": "MULTI_METRIC_SATURATION",
            "confidence": 0.85,
            "root_cause_explanation": "Expl",
            "signals": json.dumps([{"event_id": "e1", "metric_name": "cpu", "value": 90.0}]),
            "evidence": json.dumps([{"factor": "CPU Peak", "detail": "90% reached"}]),
        })

        res = client.get(f"/api/incidents/{inc_id}")
        assert res.status_code == 200
        inc_data = res.get_json()["data"]
        assert inc_data["id"] == inc_id
        assert inc_data["title"] == "Detail Incident"
        assert len(inc_data["signals"]) == 1
        assert inc_data["signals"][0]["value"] == 90.0

        # 404 for nonexistent ID
        res_404 = client.get("/api/incidents/99999")
        assert res_404.status_code == 404
        assert res_404.get_json()["error"]["code"] == "INCIDENT_NOT_FOUND"

    def test_incident_endpoints_handle_malformed_json_gracefully(self, client, storage):
        """Corrupt or malformed JSON in signals/evidence columns does not crash API."""
        inc_id = storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "severity": "low",
            "title": "Corrupt JSON Incident",
            "summary": "Obs",
            "likely_cause": "TRANSIENT_METRIC_SPIKE",
            "confidence": 0.3,
            "root_cause_explanation": "Expl",
            "signals": "{this is not valid json}",
            "evidence": "null-string",
        })

        res = client.get(f"/api/incidents/{inc_id}")
        assert res.status_code == 200
        data = res.get_json()["data"]
        assert data["signals"] == []
        assert data["evidence"] == []

    def test_get_requests_do_not_mutate_database(self, client, storage):
        """Calling GET on incident endpoints is strictly read-only and causes zero mutations."""
        storage.save_incident_atomic({
            "timestamp": "2026-11-21T01:00:00Z",
            "last_seen": "2026-11-21T01:05:00Z",
            "status": "open",
            "severity": "medium",
            "title": "Immutability Test",
            "summary": "Obs",
            "likely_cause": "CPU_SATURATION_COMPUTE",
            "confidence": 0.5,
            "root_cause_explanation": "Expl",
            "signals": "[]",
            "evidence": "[]",
            "recovery_clean_cycles": 2,
        })

        # Query endpoints repeatedly
        client.get("/api/incidents/latest")
        client.get("/api/incidents?status=all")
        client.get("/api/incidents/1")

        # Verify incident row is 100% unchanged
        inc = storage.get_incident_by_id(1)
        assert inc["recovery_clean_cycles"] == 2
        assert inc["status"] == "open"
        assert len(storage.get_incidents(status="all")) == 1

