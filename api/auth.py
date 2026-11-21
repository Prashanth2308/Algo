"""
AlgoSafe — api/auth.py
Authentication, Token Management, and Role-Based Authorization.

Guarantees:
  - Standard HMAC-SHA256 signed JWTs with zero external dependencies.
  - PBKDF2 password hashing via Werkzeug security.
  - Role-based authorization: 'admin', 'judge', 'viewer'.
  - Protected Agent authentication via hashed X-Agent-Token tokens.
  - Automatic seed of default admin and hackathon judge accounts on initialization.
"""

import os
import hmac
import json
import base64
import hashlib
import logging
from functools import wraps
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from flask import request, jsonify, g, current_app
from werkzeug.security import generate_password_hash, check_password_hash

logger = logging.getLogger("algosafe.auth")

DEFAULT_JWT_SECRET = os.environ.get("JWT_SECRET", "algosafe_dev_secret_key_change_in_production_2026")
DEFAULT_TOKEN_EXPIRY_SECONDS = int(os.environ.get("TOKEN_EXPIRY_SECONDS", "86400")) # 24 hours


# -----------------------------------------------------------------------------
# Base64URL Helpers (JWT standard compliance)
# -----------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _b64url_decode(data_str: str) -> bytes:
    padding = "=" * (4 - (len(data_str) % 4)) if (len(data_str) % 4) != 0 else ""
    return base64.urlsafe_b64decode((data_str + padding).encode("utf-8"))


import secrets

# Standard claims
JWT_ISSUER = "algosafe-platform"
JWT_AUDIENCE = "algosafe-client"

# -----------------------------------------------------------------------------
# Pure-Python JWT Signing & Verification (Hardened RFC 7519 Implementation)
# -----------------------------------------------------------------------------

def create_jwt_token(
    payload: Dict[str, Any],
    secret: Optional[str] = None,
    expires_in: int = DEFAULT_TOKEN_EXPIRY_SECONDS,
    issuer: str = JWT_ISSUER,
    audience: str = JWT_AUDIENCE,
) -> str:
    """
    Generate an HMAC-SHA256 signed JWT token with standard claims.
    """
    secret_str = secret or (current_app.config.get("JWT_SECRET") if current_app else None) or DEFAULT_JWT_SECRET
    secret_key = secret_str.encode("utf-8")
    now_ts = int(datetime.now(timezone.utc).timestamp())
    exp_ts = now_ts + expires_in

    token_payload = dict(payload)
    token_payload["iat"] = now_ts
    token_payload["exp"] = exp_ts
    if issuer and "iss" not in token_payload:
        token_payload["iss"] = issuer
    if audience and "aud" not in token_payload:
        token_payload["aud"] = audience

    header = {"alg": "HS256", "typ": "JWT"}
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    payload_bytes = json.dumps(token_payload, separators=(",", ":")).encode("utf-8")

    unsigned_token = f"{_b64url_encode(header_bytes)}.{_b64url_encode(payload_bytes)}"
    signature = hmac.new(secret_key, unsigned_token.encode("utf-8"), hashlib.sha256).digest()
    signed_token = f"{unsigned_token}.{_b64url_encode(signature)}"
    return signed_token


def verify_jwt_token(
    token: str,
    secret: Optional[str] = None,
    expected_issuer: Optional[str] = JWT_ISSUER,
    expected_audience: Optional[str] = JWT_AUDIENCE,
    leeway_seconds: int = 5,
) -> Optional[Dict[str, Any]]:
    """
    Verify signature, algorithm, and claims of an HMAC-SHA256 JWT token.
    Defends strictly against:
      - Algorithm confusion (rejects 'none', 'RS256', casing anomalies)
      - Missing or expired tokens
      - Token tampering or forged signatures
      - Issuer and audience mismatch
    Returns decoded payload dict if valid, or None if invalid or expired.
    """
    if not token or not isinstance(token, str):
        return None

    parts = token.strip().split(".")
    if len(parts) != 3:
        return None

    header_b64, payload_b64, sig_b64 = parts
    secret_str = secret or (current_app.config.get("JWT_SECRET") if current_app else None) or DEFAULT_JWT_SECRET
    secret_key = secret_str.encode("utf-8")

    # 1. Header inspection & Algorithm pinning
    try:
        header_bytes = _b64url_decode(header_b64)
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception:
        return None

    if not isinstance(header, dict):
        return None

    # Strictly reject any algorithm other than HS256
    if header.get("alg") != "HS256":
        logger.warning("Rejected JWT with disallowed or confused algorithm: %s", header.get("alg"))
        return None

    if header.get("typ") != "JWT":
        logger.warning("Rejected JWT with disallowed typ: %s", header.get("typ"))
        return None

    # 2. Cryptographic signature verification (constant-time)
    unsigned_part = f"{header_b64}.{payload_b64}"
    expected_sig = hmac.new(secret_key, unsigned_part.encode("utf-8"), hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)

    if not hmac.compare_digest(expected_sig, actual_sig):
        return None

    # 3. Payload deserialization and claims verification
    try:
        payload_bytes = _b64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return None

    if not isinstance(payload, dict):
        return None

    now_ts = int(datetime.now(timezone.utc).timestamp())

    # Check expiration (with small clock skew leeway)
    if "exp" in payload:
        try:
            exp_ts = int(payload["exp"])
            if now_ts > exp_ts + leeway_seconds:
                return None
        except (ValueError, TypeError):
            return None

    # Check Not-Before if present
    if "nbf" in payload:
        try:
            nbf_ts = int(payload["nbf"])
            if now_ts < nbf_ts - leeway_seconds:
                return None
        except (ValueError, TypeError):
            return None

    # Check issuer if present
    if expected_issuer and "iss" in payload:
        if payload["iss"] != expected_issuer:
            logger.warning("JWT issuer mismatch: expected '%s', got '%s'", expected_issuer, payload["iss"])
            return None

    # Check audience if present
    if expected_audience and "aud" in payload:
        if payload["aud"] != expected_audience:
            logger.warning("JWT audience mismatch: expected '%s', got '%s'", expected_audience, payload["aud"])
            return None

    return payload


# -----------------------------------------------------------------------------
# Agent Token Hash Helper
# -----------------------------------------------------------------------------

def hash_agent_token(raw_token: str) -> str:
    """Hash raw agent token using SHA-256 for safe database storage."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


# -----------------------------------------------------------------------------
# User Account Seeding
# -----------------------------------------------------------------------------

def seed_default_users(storage: Any) -> Tuple[str, Optional[str]]:
    """
    Ensure required user accounts exist in database.

    Security Policies:
      - In PRODUCTION:
        * NEVER seeds known default passwords.
        * Requires ADMIN_PASSWORD from environment, OR securely generates a strong
          24-character credential and displays a prominent one-time setup notice.
        * Does NOT auto-seed judge account unless JUDGE_PASSWORD is provided.
      - In DEVELOPMENT / TESTING:
        * Seeds development evaluation credentials if unset for test automation.
    """
    env = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development")).lower()
    is_production = env == "production"

    admin_user = (os.environ.get("ADMIN_USERNAME") or "admin").strip().lower()
    admin_pass = os.environ.get("ADMIN_PASSWORD")

    existing_admin = storage.get_user_by_username(admin_user)

    if not existing_admin:
        if is_production:
            if not admin_pass or len(admin_pass) < 12:
                # Generate a secure one-time password
                admin_pass = secrets.token_urlsafe(18)
                logger.warning(
                    "\n"
                    "======================================================================\n"
                    " [SECURITY NOTICE] INITIAL PRODUCTION SETUP: ADMIN ACCOUNT GENERATED\n"
                    " Username: %s\n"
                    " One-Time Password: %s\n"
                    " Set ADMIN_PASSWORD in your production environment to override this.\n"
                    "======================================================================",
                    admin_user,
                    admin_pass,
                )
            storage.create_user(admin_user, generate_password_hash(admin_pass), role="admin")
            logger.info("Admin account '%s' created for production.", admin_user)
        else:
            dev_pass = admin_pass or "AdminSecureAIOps2026!"
            storage.create_user(admin_user, generate_password_hash(dev_pass), role="admin")
            logger.info("Development admin account initialized: '%s'", admin_user)

    judge_user = (os.environ.get("JUDGE_USERNAME") or "judge").strip().lower()
    judge_pass = os.environ.get("JUDGE_PASSWORD")
    existing_judge = storage.get_user_by_username(judge_user)

    if not existing_judge:
        if is_production:
            if judge_pass and len(judge_pass) >= 10:
                storage.create_user(judge_user, generate_password_hash(judge_pass), role="judge")
                logger.info("Production judge account '%s' initialized from environment.", judge_user)
        else:
            dev_judge_pass = judge_pass or "algosafe_judge_2026"
            storage.create_user(judge_user, generate_password_hash(dev_judge_pass), role="judge")
            logger.info("Development judge account initialized: '%s'", judge_user)

    return admin_user, judge_user


# -----------------------------------------------------------------------------
# Decorator: User Authentication & Role-Based Authorization
# -----------------------------------------------------------------------------

def require_auth(roles: Optional[List[str]] = None):
    """
    Decorator for dashboard user endpoints requiring valid JWT.
    Optionally enforces permitted roles: e.g. ['admin'], ['admin', 'judge'].
    """
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return jsonify({
                    "success": False,
                    "error": {
                        "code": "AUTHENTICATION_REQUIRED",
                        "message": "Authorization Bearer token required for access."
                    }
                }), 401

            token = auth_header[7:].strip()
            payload = verify_jwt_token(token)
            if not payload:
                return jsonify({
                    "success": False,
                    "error": {
                        "code": "INVALID_TOKEN",
                        "message": "Session token is invalid or expired. Please sign in again."
                    }
                }), 401

            # Role verification
            user_role = payload.get("role", "viewer")
            if roles and user_role not in roles:
                return jsonify({
                    "success": False,
                    "error": {
                        "code": "FORBIDDEN",
                        "message": f"Insufficient role privileges ({user_role}). Allowed: {', '.join(roles)}."
                    }
                }), 403

            g.current_user = payload
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# -----------------------------------------------------------------------------
# Decorator: Agent Authentication
# -----------------------------------------------------------------------------

def require_agent_auth(fn):
    """
    Decorator for telemetry ingestion endpoints requiring valid, active agent token.
    Token is delivered in the 'X-Agent-Token' header.
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        agent_token = request.headers.get("X-Agent-Token", "").strip()
        if not agent_token:
            return jsonify({
                "success": False,
                "error": {
                    "code": "AGENT_AUTHENTICATION_REQUIRED",
                    "message": "X-Agent-Token header required for telemetry transmission."
                }
            }), 401

        token_hash = hash_agent_token(agent_token)
        storage = current_app.config.get("STORAGE")
        agent = storage.get_agent_by_token_hash(token_hash) if storage else None

        if not agent:
            return jsonify({
                "success": False,
                "error": {
                    "code": "INVALID_AGENT_CREDENTIALS",
                    "message": "Agent token not recognized or unregistered."
                }
            }), 401

        if agent.get("is_revoked") or agent.get("status") == "REVOKED":
            return jsonify({
                "success": False,
                "error": {
                    "code": "AGENT_REVOKED",
                    "message": "Agent authorization has been revoked by the administrator."
                }
            }), 403

        g.current_agent = agent
        return fn(*args, **kwargs)
    return wrapper
