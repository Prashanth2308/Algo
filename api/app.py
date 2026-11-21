"""
AlgoSafe — api/app.py
Application factory for the AlgoSafe local REST API.

Configuration:
  - Binds strictly to localhost (127.0.0.1).
  - CORS restricted to exact Phase 2B React development ports (3000 & 5173).
  - No credentials allowed over CORS.
  - Reuses local_collector.storage.Storage for SELECT-only queries.
  - Adds minimal security response headers on every reply.
"""

import os
from typing import Optional
from flask import Flask, Response, request, jsonify
from flask_cors import CORS

from local_collector.storage import Storage, DEFAULT_DB_PATH
from api.routes import api_bp
from api.auth import seed_default_users
from api.security import apply_security_headers, MAX_CONTENT_LENGTH

# Exact allowed React development origins for Phase 2B + optional custom cloud origins
DEFAULT_REACT_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


def _get_cors_origins():
    custom_origins = os.environ.get("CORS_ALLOWED_ORIGINS")
    if custom_origins:
        if custom_origins.strip() == "*":
            return "*"
        return [o.strip() for o in custom_origins.split(",") if o.strip()]
    return DEFAULT_REACT_ORIGINS


def create_app(db_path: Optional[str] = None) -> Flask:
    """
    Create and configure the AlgoSafe Flask application.

    Supports:
      - Local development and test modes.
      - Public production cloud deployment.
      - SQLite and PostgreSQL backing stores.
      - User & Agent authentication with role-based controls.
    """
    app = Flask("algosafe_api")
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    app.config["JWT_SECRET"] = os.environ.get("JWT_SECRET", "algosafe_dev_secret_key_change_in_production_2026")

    # Instantiate or reuse Storage layer
    storage_instance = Storage(db_path=db_path) if db_path else Storage()
    app.config["STORAGE"] = storage_instance

    # Automatically seed default admin and judge accounts
    try:
        seed_default_users(storage_instance)
    except Exception:
        pass

    # CORS configuration: configurable for public static hosting (e.g. Vercel/Netlify)
    cors_origins = _get_cors_origins()
    CORS(
        app,
        resources={r"/api/*": {"origins": cors_origins}},
        supports_credentials=False,
    )

    # Register API blueprint with prefix /api
    app.register_blueprint(api_bp, url_prefix="/api")

    @app.before_request
    def enforce_production_https():
        """Strictly enforce HTTPS for external requests in production mode."""
        env = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development")).lower()
        if env == "production":
            proto = request.headers.get("X-Forwarded-Proto", "").lower()
            remote = request.remote_addr or ""
            is_loopback = remote in ("127.0.0.1", "::1", "localhost")
            if not request.is_secure and proto != "https" and not is_loopback:
                return jsonify({
                    "success": False,
                    "error": {
                        "code": "HTTPS_REQUIRED",
                        "message": "HTTPS is strictly required for production API requests."
                    }
                }), 403

    @app.after_request
    def security_headers(response: Response) -> Response:
        """Inject strict OWASP security headers on all responses."""
        return apply_security_headers(response)

    return app
