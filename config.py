"""
AlgoSafe — Configuration Module
Handles environment variables and defaults for local development and cloud production.
"""

import os

class Config:
    """Base application configuration."""
    # Environment
    ENV = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development"))
    DEBUG = ENV == "development"
    TESTING = False

    # Server binding
    HOST = os.environ.get("HOST", "0.0.0.0")
    PORT = int(os.environ.get("PORT", "5000"))

    # Security & JWT
    SECRET_KEY = os.environ.get("SECRET_KEY", "algosafe-default-secret-key-change-in-production")
    JWT_EXPIRATION_HOURS = int(os.environ.get("JWT_EXPIRATION_HOURS", "24"))

    # Database
    # If DATABASE_URL is set (e.g. postgresql://...), DatabaseAdapter uses PostgreSQL.
    # Otherwise, it falls back to local SQLite at data/algosafe.db.
    DATABASE_URL = os.environ.get("DATABASE_URL")
    SQLITE_PATH = os.environ.get("SQLITE_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "algosafe.db"))

    # CORS
    CORS_ALLOWED_ORIGINS = os.environ.get("CORS_ALLOWED_ORIGINS", "*")

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "120"))

    # Agent Health
    AGENT_TIMEOUT_SECONDS = int(os.environ.get("AGENT_TIMEOUT_SECONDS", "30"))


class ProductionConfig(Config):
    DEBUG = False
    ENV = "production"


class DevelopmentConfig(Config):
    DEBUG = True
    ENV = "development"


class TestingConfig(Config):
    TESTING = True
    DEBUG = True
    SQLITE_PATH = ":memory:"
    DATABASE_URL = None


def get_config():
    """Return appropriate configuration class based on environment."""
    env = os.environ.get("FLASK_ENV", os.environ.get("ENV", "development")).lower()
    if env == "production":
        return ProductionConfig
    elif env == "testing":
        return TestingConfig
    return DevelopmentConfig
