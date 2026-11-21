"""
AlgoSafe — api package
Local REST API for AlgoSafe Phase 2A.
Exposes SQLite metrics and alerts to local frontends (React dashboard).
"""

from api.app import create_app

__all__ = ["create_app"]
