"""
AlgoSafe — tests/test_cloud_transformation.py
Tests for the Cloud Transformation Layer:
  - Pure-Python JWT auth and PBKDF2 password verification
  - Role-based route access controls (@require_auth)
  - Edge agent enrollment, registration, revocable token, heartbeat, and revocation
  - Telemetry ingestion with strict privacy allowlist enforcement
  - In-memory sliding-window rate limiting and OWASP security headers
  - Judge Demonstration Controller (Scenarios A through H)
  - Database adapter and configuration modules

Safety Guarantee:
  Uses strictly isolated in-memory databases (db_path=":memory:").
  Zero interaction with production database data/algosafe.db.
"""

import os
import json
import time
import pytest
from datetime import datetime, timezone

from local_collector.storage import Storage
from local_collector.db_adapter import DatabaseAdapter
from api.app import create_app
from api.auth import (
    create_jwt_token,
    verify_jwt_token,
    hash_agent_token,
    seed_default_users,
    generate_password_hash,
    check_password_hash,
)
from api.security import RateLimiter
from config import Config, DevelopmentConfig, ProductionConfig, TestingConfig


@pytest.fixture
def mem_storage():
    """Provides an isolated in-memory storage instance with default users seeded."""
    storage = Storage(db_path=":memory:")
    seed_default_users(storage)
    return storage


@pytest.fixture
def api_client(mem_storage):
    """Provides a test Flask client configured with the isolated storage instance."""
    app = create_app(db_path=":memory:")
    app.config["STORAGE"] = mem_storage
    app.config["TESTING"] = True
    app.config["JWT_SECRET"] = "test-jwt-secret-cloud-transformation-2026"
    with app.test_client() as client:
        yield client


# =============================================================================
# 1. Authentication & Security Tests
# =============================================================================

class TestAuthenticationAndSecurity:
    def test_jwt_generation_and_verification(self):
        secret = "test-secret-key-123"
        payload = {"sub": "judge_alice", "role": "judge"}

        token = create_jwt_token(payload, secret=secret, expires_in=3600)
        assert isinstance(token, str)
        assert len(token.split(".")) == 3

        decoded = verify_jwt_token(token, secret=secret)
        assert decoded is not None
        assert decoded["sub"] == "judge_alice"
        assert decoded["role"] == "judge"

    def test_jwt_tampered_signature_rejected(self):
        secret = "test-secret-key-123"
        payload = {"sub": "user_bob", "role": "viewer"}
        token = create_jwt_token(payload, secret=secret)

        # Tamper payload part
        parts = token.split(".")
        tampered_token = f"{parts[0]}.eyJhZG1pbiI6dHJ1ZX0.{parts[2]}"
        assert verify_jwt_token(tampered_token, secret=secret) is None

        # Verify with wrong secret
        assert verify_jwt_token(token, secret="different-secret") is None

    def test_jwt_expired_token_rejected(self):
        secret = "test-secret-key-123"
        payload = {"sub": "expired_user", "role": "viewer"}
        token = create_jwt_token(payload, secret=secret, expires_in=-10)
        assert verify_jwt_token(token, secret=secret) is None

    def test_password_hashing(self):
        pwd = "SecureJudgePassword2026!"
        hsh = generate_password_hash(pwd)
        assert check_password_hash(hsh, pwd) is True
        assert check_password_hash(hsh, "WrongPassword") is False

    def test_login_successful_judge(self, api_client):
        resp = api_client.post("/api/auth/login", json={
            "username": "judge",
            "password": "algosafe_judge_2026"
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        assert data["user"]["username"] == "judge"
        assert data["user"]["role"] == "judge"
        assert "token" in data

    def test_login_invalid_credentials(self, api_client):
        resp = api_client.post("/api/auth/login", json={
            "username": "judge",
            "password": "IncorrectPassword"
        })
        assert resp.status_code == 401
        assert resp.get_json()["success"] is False

    def test_get_current_user_me(self, api_client):
        # 1. Login
        login_resp = api_client.post("/api/auth/login", json={
            "username": "judge",
            "password": "algosafe_judge_2026"
        })
        token = login_resp.get_json()["token"]

        # 2. Access /api/auth/me with Bearer token
        me_resp = api_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_resp.status_code == 200
        me_data = me_resp.get_json()
        assert me_data["user"]["sub"] == "judge"
        assert me_data["user"]["role"] == "judge"

    def test_unauthenticated_request_rejected(self, api_client):
        resp = api_client.get("/api/auth/me")
        assert resp.status_code == 401

    def test_role_based_access_control(self, api_client, mem_storage):
        # Create a viewer account
        viewer_pwd_hash = generate_password_hash("ViewerPass123!")
        mem_storage.create_user("viewer_user", viewer_pwd_hash, role="viewer")

        # Login as viewer
        v_login = api_client.post("/api/auth/login", json={
            "username": "viewer_user",
            "password": "ViewerPass123!"
        })
        v_token = v_login.get_json()["token"]

        # Viewer attempts admin-only endpoint: POST /api/agents/enrollment-token
        resp = api_client.post(
            "/api/agents/enrollment-token",
            headers={"Authorization": f"Bearer {v_token}"}
        )
        assert resp.status_code == 403

    def test_security_headers_present(self, api_client):
        resp = api_client.get("/api/health")
        assert resp.status_code == 200
        headers = resp.headers
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert headers.get("X-Frame-Options") == "DENY"
        assert "default-src 'self'" in headers.get("Content-Security-Policy", "")
        assert "no-store" in headers.get("Cache-Control", "")

    def test_rate_limiter_sliding_window(self):
        limiter = RateLimiter()
        client_key = "192.168.1.100"

        # 3 allowed
        for _ in range(3):
            allowed, remaining, _ = limiter.is_allowed(client_key, max_requests=3, window_seconds=60)
            assert allowed is True

        # 4th blocked
        allowed, remaining, retry_after = limiter.is_allowed(client_key, max_requests=3, window_seconds=60)
        assert allowed is False
        assert retry_after > 0


# =============================================================================
# 2. Agent Enrollment, Heartbeat & Telemetry Ingestion Tests
# =============================================================================

class TestAgentEnrollmentAndTelemetry:
    def test_agent_enrollment_lifecycle(self, api_client, mem_storage):
        # 1. Login as admin
        admin_login = api_client.post("/api/auth/login", json={
            "username": "admin",
            "password": "AdminSecureAIOps2026!"
        })
        admin_token = admin_login.get_json()["token"]

        # 2. Generate enrollment token
        token_resp = api_client.post(
            "/api/agents/enrollment-token",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert token_resp.status_code in (200, 201)
        enrollment_token = token_resp.get_json()["token"]
        assert enrollment_token.startswith("enr_")

        # 3. Register agent using the single-use token
        reg_resp = api_client.post("/api/agents/register", json={
            "enrollment_token": enrollment_token,
            "hostname": "edge-host-node-01",
            "os_info": "Linux Ubuntu 24.04"
        })
        assert reg_resp.status_code in (200, 201)
        reg_data = reg_resp.get_json()
        assert reg_data["success"] is True
        agent_id = reg_data["agent_id"]
        agent_secret_token = reg_data["agent_token"]
        assert agent_id.startswith(("node_", "agent_"))
        assert agent_secret_token.startswith(("agt_", "agtok_"))

        # 4. Attempt to reuse enrollment token — must fail (single-use invariant)
        reuse_resp = api_client.post("/api/agents/register", json={
            "enrollment_token": enrollment_token,
            "hostname": "imposter-node",
            "os_info": "Linux"
        })
        assert reuse_resp.status_code in (400, 409)

        # 5. Agent sends heartbeat
        hb_resp = api_client.post(
            "/api/agents/heartbeat",
            headers={"X-Agent-Token": agent_secret_token}
        )
        assert hb_resp.status_code == 200
        assert hb_resp.get_json()["success"] is True

        # 6. Agent ingests telemetry with valid allowlisted fields
        now_iso = datetime.now(timezone.utc).isoformat()
        telemetry_payload = {
            "timestamp": now_iso,
            "hostname": "edge-host-node-01",
            "os_info": "Linux Ubuntu 24.04",
            "cpu_percent": 35.4,
            "ram_percent": 55.2,
            "disk_percent": 42.1,
            "net_bytes_sent": 100000,
            "net_bytes_recv": 200000,
            "net_upload_rate": 2048.0,
            "net_download_rate": 4096.0,
            "uptime_seconds": 3600.0,
        }
        ingest_resp = api_client.post(
            "/api/telemetry/ingest",
            headers={"X-Agent-Token": agent_secret_token},
            json=telemetry_payload
        )
        assert ingest_resp.status_code == 200
        assert ingest_resp.get_json()["success"] is True

        # Verify metric was persisted to storage
        recent = mem_storage.get_recent_metrics(limit=1)
        assert len(recent) == 1
        assert recent[0]["cpu_percent"] == 35.4

        # 7. Ingestion of disallowed / secret fields is strictly rejected
        leaked_payload = dict(telemetry_payload)
        leaked_payload["raw_password"] = "hunter2"
        bad_ingest = api_client.post(
            "/api/telemetry/ingest",
            headers={"X-Agent-Token": agent_secret_token},
            json=leaked_payload
        )
        assert bad_ingest.status_code == 400
        assert "rejected_keys" in bad_ingest.get_json()

        # 8. Check agent listing
        list_resp = api_client.get(
            "/api/agents",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert list_resp.status_code == 200
        agents = list_resp.get_json()["data"]
        assert len(agents) == 1
        assert agents[0]["agent_id"] == agent_id
        assert agents[0]["is_revoked"] == 0

        # 9. Admin revokes the agent
        revoke_resp = api_client.post(
            f"/api/agents/{agent_id}/revoke",
            headers={"Authorization": f"Bearer {admin_token}"}
        )
        assert revoke_resp.status_code == 200

        # 10. Revoked agent is barred from heartbeats and telemetry
        revoked_hb = api_client.post(
            "/api/agents/heartbeat",
            headers={"X-Agent-Token": agent_secret_token}
        )
        assert revoked_hb.status_code == 403

        revoked_telemetry = api_client.post(
            "/api/telemetry/ingest",
            headers={"X-Agent-Token": agent_secret_token},
            json=telemetry_payload
        )
        assert revoked_telemetry.status_code == 403


# =============================================================================
# 3. Judge Demonstration Controller Tests (Scenarios A through H)
# =============================================================================

class TestDemonstrationController:
    def test_demo_status_endpoint(self, api_client):
        resp = api_client.get("/api/demo/status")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        scenario_ids = [s["id"] for s in data["scenarios"]]
        assert set(scenario_ids) == {"A", "B", "C", "D", "E", "F", "G", "H"}

    @pytest.mark.parametrize("scenario_id", ["A", "B", "C", "D", "E", "F", "G", "H"])
    def test_demo_trigger_all_scenarios(self, api_client, scenario_id):
        # 1. Authenticate as judge
        judge_login = api_client.post("/api/auth/login", json={
            "username": "judge",
            "password": "algosafe_judge_2026"
        })
        judge_token = judge_login.get_json()["token"]

        # 2. Trigger scenario
        resp = api_client.post(
            "/api/demo/trigger",
            headers={"Authorization": f"Bearer {judge_token}"},
            json={"scenario": scenario_id}
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["success"] is True
        assert data["scenario"] == scenario_id
        assert "result" in data

    def test_demo_trigger_invalid_scenario(self, api_client):
        judge_login = api_client.post("/api/auth/login", json={
            "username": "judge",
            "password": "algosafe_judge_2026"
        })
        judge_token = judge_login.get_json()["token"]

        resp = api_client.post(
            "/api/demo/trigger",
            headers={"Authorization": f"Bearer {judge_token}"},
            json={"scenario": "Z"}
        )
        assert resp.status_code == 400


# =============================================================================
# 4. Database Adapter & Configuration Tests
# =============================================================================

class TestDatabaseAdapterAndConfig:
    def test_placeholder_translation(self):
        adapter = DatabaseAdapter(":memory:")
        sql = "SELECT * FROM metrics WHERE id = ? AND hostname = ?"
        # In SQLite mode, placeholders stay '?'
        assert adapter.translate_sql(sql) == sql

        # Test translation on simulated postgresql adapter
        pg_adapter = DatabaseAdapter("postgresql://user:pass@localhost:5432/testdb")
        pg_sql = pg_adapter.translate_sql(sql)
        assert pg_sql == "SELECT * FROM metrics WHERE id = %s AND hostname = %s"

    def test_config_environments(self):
        assert issubclass(ProductionConfig, Config)
        assert issubclass(DevelopmentConfig, Config)
        assert issubclass(TestingConfig, Config)
        assert TestingConfig.SQLITE_PATH == ":memory:"
