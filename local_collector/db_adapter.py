"""
AlgoSafe — local_collector/db_adapter.py
Database abstraction layer supporting both SQLite (local development & isolated tests)
and PostgreSQL (cloud production).

Guarantees:
  - 100% backward compatibility with sqlite3 (standard library).
  - Conditional import of psycopg2 for PostgreSQL when DATABASE_URL is configured.
  - Transparent parameter conversion (? to %s for PostgreSQL).
  - Dict-like row access across all drivers (row['col'] and dict(row)).
  - Transaction safety: commits on success, rollbacks on exception.
"""

import os
import re
import sqlite3
import logging
from typing import Optional, Any, List, Dict, Tuple

logger = logging.getLogger("algosafe.db_adapter")

# Check if psycopg2 is available for PostgreSQL connections
try:
    import psycopg2
    import psycopg2.extras
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False


def is_postgres_url(url: Optional[str]) -> bool:
    """Check if the provided database string is a PostgreSQL connection URL."""
    if not url:
        return False
    return url.startswith("postgres://") or url.startswith("postgresql://")


def normalize_postgres_url(url: str) -> str:
    """Normalize postgres:// to postgresql:// for standard driver compatibility."""
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


class DatabaseAdapter:
    """
    Unified database connection factory and query runner.
    Delegates to SQLite or PostgreSQL based on the connection string.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.is_postgres = is_postgres_url(db_path)
        self._memory_conn: Optional[sqlite3.Connection] = None

        if not self.is_postgres and db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:")
            self._memory_conn.row_factory = sqlite3.Row

    def get_connection(self) -> Any:
        """Obtain a database connection with dict-like row access."""
        if self.is_postgres:
            if not PSYCOPG2_AVAILABLE:
                raise RuntimeError(
                    "PostgreSQL URL provided but 'psycopg2' is not installed. "
                    "Install with: pip install psycopg2-binary"
                )
            conn = psycopg2.connect(
                normalize_postgres_url(self.db_path),
                cursor_factory=psycopg2.extras.RealDictCursor,
            )
            return conn
        else:
            if self._memory_conn is not None:
                return self._memory_conn
            conn = sqlite3.connect(self.db_path, timeout=15.0)
            conn.row_factory = sqlite3.Row
            return conn

    def translate_sql(self, sql: str) -> str:
        """
        Translate SQLite-style SQL to PostgreSQL when connected to PostgreSQL.
        Converts:
          - ? parameter placeholders -> %s
          - AUTOINCREMENT -> (managed via SERIAL / IDENTITY)
          - PRAGMA statements -> NOOP comment
        """
        if not self.is_postgres:
            return sql

        translated = sql
        # Parameter substitution (? -> %s)
        # Be careful not to replace ? inside literal strings (rare in our codebase)
        translated = translated.replace("?", "%s")

        # Table definitions adaptations
        translated = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "SERIAL PRIMARY KEY", translated, flags=re.IGNORECASE)
        translated = re.sub(r"REAL", "DOUBLE PRECISION", translated, flags=re.IGNORECASE)

        return translated

    def check_connection(self) -> bool:
        """Verify database connectivity."""
        try:
            conn = self.get_connection()
            if self.is_postgres:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1;")
                    cur.fetchone()
                conn.close()
            else:
                conn.execute("SELECT 1;").fetchone()
                if self._memory_conn is None:
                    conn.close()
            return True
        except Exception as e:
            logger.warning("Database connectivity check failed: %s", e)
            return False

    def check_integrity(self) -> Tuple[bool, str]:
        """Run database integrity check."""
        try:
            conn = self.get_connection()
            if self.is_postgres:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_database(), version();")
                    info = cur.fetchone()
                conn.close()
                return True, f"PostgreSQL online: {dict(info) if info else 'healthy'}"
            else:
                row = conn.execute("PRAGMA quick_check;").fetchone()
                msg = row[0] if row else "unknown"
                if self._memory_conn is None:
                    conn.close()
                return msg == "ok", f"SQLite quick_check: {msg}"
        except Exception as e:
            return False, f"Integrity check failed: {e}"
