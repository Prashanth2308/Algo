"""
AlgoSafe — storage.py
Handles all SQLite database read and write operations.

What this file does:
  - Creates the database file and tables automatically on first run.
  - Saves metric snapshots to the 'metrics' table.
  - Saves alerts to the 'alerts' table.
  - Provides deduplication support via get_open_alert() and resolve_alert().

Privacy guarantee:
  - All data is stored in data/algosafe.db — a local file on this machine only.
  - No network calls are made here.
  - sqlite3 is a Python built-in; no third-party network library is used.
"""

import sqlite3
import os
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any, Tuple

from local_collector.db_adapter import is_postgres_url, DatabaseAdapter

# -----------------------------------------------------------------
# Default path to the local SQLite database file or cloud DATABASE_URL.
# -----------------------------------------------------------------
DEFAULT_DB_PATH = os.environ.get("DATABASE_URL") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "algosafe.db",
)

# Configurable collector heartbeat timeout (20s = 4 missed 5s cycles)
DEFAULT_COLLECTOR_TIMEOUT_SECONDS: float = 20.0


class Storage:
    """
    Manages the AlgoSafe SQLite database.

    Usage:
        storage = Storage()                    # uses data/algosafe.db
        storage = Storage(db_path=":memory:")  # in-memory, for tests only

    Tables created automatically:
        - metrics : one row per collection cycle (every 5 seconds)
        - alerts  : one row per new threshold breach

    Important — in-memory SQLite note:
        Every call to sqlite3.connect(":memory:") creates a BRAND NEW,
        completely empty database. If we opened a fresh connection per
        method call (as we do for file-based DBs), the tables created by
        _initialize_tables() would vanish immediately because the next
        method would open a different empty database.

        Fix: for ":memory:" we create ONE connection in __init__ and
        reuse it for the entire lifetime of the Storage object.
        The sqlite3 'with conn:' context manager commits/rolls back but
        does NOT close the connection, so reuse is safe.
    """

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        """
        Initialize storage. Creates the directory and tables if needed.

        Args:
            db_path: Path to the SQLite file, or ":memory:" for tests.
        """
        self.db_path = db_path
        self._ensure_directory()

        # For :memory: databases, one persistent connection is shared across
        # all method calls. For file-based databases this stays None and each
        # method opens (and garbage-collects) its own short-lived connection.
        self._memory_conn: Optional[sqlite3.Connection] = None
        if db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:")
            self._memory_conn.row_factory = sqlite3.Row

        self._initialize_tables()

    # ------------------------------------------------------------------
    # Setup helpers
    # ------------------------------------------------------------------

    def _ensure_directory(self):
        """
        Create the data/ directory if it does not exist yet.
        Skipped for in-memory databases (":memory:") and cloud PostgreSQL URLs.
        """
        if self.db_path == ":memory:" or is_postgres_url(self.db_path):
            return  # No file system directory needed for in-memory DBs or Postgres URLs
        directory = os.path.dirname(self.db_path)
        if directory:
            os.makedirs(directory, exist_ok=True)

    def _get_connection(self) -> Any:
        """
        Return a database connection.
        - For PostgreSQL URLs → returns a PostgreSQL connection via DatabaseAdapter.
        - For :memory: databases → returns the single shared connection created in __init__.
        - For file databases → opens a fresh SQLite connection.
        """
        if is_postgres_url(self.db_path):
            adapter = DatabaseAdapter(self.db_path)
            return adapter.get_connection()
        if self._memory_conn is not None:
            return self._memory_conn
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize_tables(self):
        """
        Create the 'metrics' and 'alerts' tables if they do not exist.
        Safe to call multiple times — uses CREATE TABLE IF NOT EXISTS.
        """
        create_metrics_table = """
        CREATE TABLE IF NOT EXISTS metrics (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp         TEXT    NOT NULL,  -- UTC ISO 8601
            hostname          TEXT    NOT NULL,
            os_info           TEXT    NOT NULL,
            cpu_percent       REAL    NOT NULL,
            ram_percent       REAL    NOT NULL,
            disk_percent      REAL    NOT NULL,
            net_bytes_sent    INTEGER NOT NULL,
            net_bytes_recv    INTEGER NOT NULL,
            net_upload_rate   REAL    NOT NULL,
            net_download_rate REAL    NOT NULL,
            uptime_seconds    REAL    NOT NULL
        );
        """

        create_alerts_table = """
        CREATE TABLE IF NOT EXISTS alerts (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    TEXT    NOT NULL,       -- UTC ISO 8601
            metric_name  TEXT    NOT NULL,       -- "cpu", "ram", or "disk"
            value        REAL    NOT NULL,       -- Actual value at alert time
            threshold    REAL    NOT NULL,       -- The threshold that was crossed
            message      TEXT    NOT NULL,       -- Human-readable description
            resolved     INTEGER NOT NULL DEFAULT 0  -- 0=open, 1=resolved
        );
        """

        create_ai_anomalies_table = """
        CREATE TABLE IF NOT EXISTS ai_anomalies (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp         TEXT    NOT NULL,       -- UTC ISO 8601 when detected
            last_seen         TEXT    NOT NULL,       -- UTC ISO 8601 latest occurrence
            anomaly_score     REAL    NOT NULL,       -- Relative divergence [0.0, 1.0]
            severity          TEXT    NOT NULL,       -- "low", "medium", "high", "critical"
            explanation       TEXT    NOT NULL,       -- Deterministic feature divergence explanation
            top_contributors  TEXT    NOT NULL,       -- JSON array of top contributing features
            status            TEXT    NOT NULL DEFAULT 'open', -- 'open' or 'resolved'
            resolved_at       TEXT                    -- UTC ISO 8601 when resolved
        );
        """

        create_incidents_table = """
        CREATE TABLE IF NOT EXISTS incidents (
            id                     INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp              TEXT    NOT NULL,       -- UTC ISO 8601 when first event occurred
            last_seen              TEXT    NOT NULL,       -- UTC ISO 8601 when latest event occurred
            resolved_at            TEXT,                   -- UTC ISO 8601 when resolved (NULL while open)
            status                 TEXT    NOT NULL DEFAULT 'open', -- 'open' or 'resolved'
            correlation_state      TEXT    NOT NULL DEFAULT 'accumulating', -- 'accumulating' or 'closed'
            severity               TEXT    NOT NULL,       -- 'low', 'medium', 'high', 'critical'
            title                  TEXT    NOT NULL,       -- Safe descriptive title
            summary                TEXT    NOT NULL,       -- Factual observation summary
            likely_cause           TEXT    NOT NULL,       -- Canonical rule name (e.g., 'OUTBOUND_TRAFFIC_SPIKE')
            confidence             REAL    NOT NULL,       -- Heuristic score in [0.10, 0.95]
            root_cause_explanation TEXT    NOT NULL,       -- Distinguishes observed facts from causes
            signals                TEXT    NOT NULL,       -- JSON array of normalized signal records
            evidence               TEXT    NOT NULL,       -- JSON array of structured supporting facts
            recovery_clean_cycles  INTEGER NOT NULL DEFAULT 0, -- Independent recovery counter
            is_recurrent           INTEGER NOT NULL DEFAULT 0, -- 1 if recurring within 5 min of resolution
            predecessor_id         INTEGER,                -- ID of prior resolved incident if recurrent
            split_from_id          INTEGER                 -- ID of prior unresolved incident if split by timeout
        );
        """

        create_processed_events_table = """
        CREATE TABLE IF NOT EXISTS processed_events (
            event_id    TEXT PRIMARY KEY,       -- Full 64-character SHA-256 hash
            incident_id INTEGER NOT NULL,       -- ID of incident that ingested this event
            source_type TEXT NOT NULL,          -- 'threshold_alert', 'ai_anomaly', 'metric_spike'
            metric_name TEXT NOT NULL,          -- 'cpu', 'ram', 'disk', 'net_upload', 'net_download'
            timestamp   TEXT NOT NULL,          -- UTC ISO 8601 of original event
            created_at  TEXT NOT NULL           -- UTC ISO 8601 when persisted locally
        );
        """

        create_privacy_audit_table = """
        CREATE TABLE IF NOT EXISTS privacy_audit_records (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp  TEXT NOT NULL,
            category   TEXT NOT NULL,
            action     TEXT NOT NULL,
            details    TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """

        create_saas_outbox_table = """
        CREATE TABLE IF NOT EXISTS saas_outbox (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id        TEXT UNIQUE NOT NULL,
            payload_json    TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'PENDING',
            retry_count     INTEGER NOT NULL DEFAULT 0,
            max_retries     INTEGER NOT NULL DEFAULT 5,
            backoff_seconds REAL NOT NULL DEFAULT 1.0,
            next_retry_at   TEXT,
            created_at      TEXT NOT NULL,
            delivered_at    TEXT,
            last_error      TEXT
        );
        """

        create_security_events_table = """
        CREATE TABLE IF NOT EXISTS security_events (
            id                        INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id                  TEXT UNIQUE NOT NULL,
            timestamp                 TEXT NOT NULL,
            account_pseudonym         TEXT NOT NULL,
            source_pseudonym          TEXT NOT NULL,
            status                    TEXT NOT NULL,
            failure_count_in_window   INTEGER NOT NULL DEFAULT 1,
            risk_level                TEXT NOT NULL,
            detection_reason          TEXT NOT NULL,
            recommended_investigation TEXT NOT NULL,
            created_at                TEXT NOT NULL
        );
        """

        create_network_latency_table = """
        CREATE TABLE IF NOT EXISTS network_latency_records (
            id                     INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp              TEXT NOT NULL,
            target                 TEXT NOT NULL,
            latency_ms             REAL NOT NULL,
            baseline_ms            REAL NOT NULL,
            severity               TEXT NOT NULL,
            jitter_ms              REAL NOT NULL DEFAULT 0.0,
            operational_hypothesis TEXT NOT NULL,
            created_at             TEXT NOT NULL
        );
        """

        create_remediation_records_table = """
        CREATE TABLE IF NOT EXISTS remediation_records (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            remediation_id    TEXT UNIQUE NOT NULL,
            incident_id       INTEGER,
            action_type       TEXT NOT NULL,
            description       TEXT NOT NULL,
            policy_result     TEXT NOT NULL,
            approval_status   TEXT NOT NULL DEFAULT 'PENDING',
            approved_by       TEXT,
            simulation_status TEXT NOT NULL DEFAULT 'PENDING',
            simulation_output TEXT,
            rollback_status   TEXT NOT NULL DEFAULT 'NOT_REQUESTED',
            created_at        TEXT NOT NULL,
            executed_at       TEXT,
            rolled_back_at    TEXT
        );
        """

        create_agents_table = """
        CREATE TABLE IF NOT EXISTS agents (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id          TEXT UNIQUE NOT NULL,
            hostname          TEXT NOT NULL,
            os_info           TEXT NOT NULL,
            status            TEXT NOT NULL DEFAULT 'ACTIVE',
            enrolled_at       TEXT NOT NULL,
            last_heartbeat    TEXT NOT NULL,
            last_telemetry_at TEXT,
            is_revoked        INTEGER NOT NULL DEFAULT 0,
            auth_token_hash   TEXT NOT NULL
        );
        """

        create_enrollment_tokens_table = """
        CREATE TABLE IF NOT EXISTS enrollment_tokens (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            token       TEXT UNIQUE NOT NULL,
            created_by  TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            expires_at  TEXT NOT NULL,
            is_used     INTEGER NOT NULL DEFAULT 0,
            is_revoked  INTEGER NOT NULL DEFAULT 0
        );
        """

        create_users_table = """
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role          TEXT NOT NULL DEFAULT 'viewer',
            created_at    TEXT NOT NULL,
            is_active     INTEGER NOT NULL DEFAULT 1
        );
        """

        conn = self._get_connection()
        try:
            conn.execute(create_metrics_table)
            conn.execute(create_alerts_table)
            conn.execute(create_ai_anomalies_table)
            conn.execute(create_incidents_table)
            conn.execute(create_processed_events_table)
            conn.execute(create_privacy_audit_table)
            conn.execute(create_saas_outbox_table)
            conn.execute(create_security_events_table)
            conn.execute(create_network_latency_table)
            conn.execute(create_remediation_records_table)
            conn.execute(create_agents_table)
            conn.execute(create_enrollment_tokens_table)
            conn.execute(create_users_table)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_anomalies_status ON ai_anomalies (status, last_seen);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status, correlation_state, last_seen);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_processed_events_ts ON processed_events (created_at);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_saas_outbox_status ON saas_outbox (status, next_retry_at);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events (timestamp, source_pseudonym);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_latency_ts ON network_latency_records (timestamp);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_remediation_inc ON remediation_records (incident_id, approval_status);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_agents_status ON agents (status, last_heartbeat);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_enrollment_tokens ON enrollment_tokens (token);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);")
            conn.commit()
        except sqlite3.DatabaseError:
            # File is corrupt or invalid SQLite header; allow Storage to instantiate
            # so check_integrity() / check_connection() can report the error cleanly
            pass
        finally:
            if self._memory_conn is None:
                conn.close()

    # ------------------------------------------------------------------
    # Metric operations
    # ------------------------------------------------------------------

    def save_metric(self, metric) -> int:
        """
        Save a SystemMetrics snapshot to the database.

        Args:
            metric: A SystemMetrics dataclass instance.

        Returns:
            int: The row ID (primary key) of the inserted record.
        """
        sql = """
        INSERT INTO metrics (
            timestamp, hostname, os_info,
            cpu_percent, ram_percent, disk_percent,
            net_bytes_sent, net_bytes_recv,
            net_upload_rate, net_download_rate,
            uptime_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        values = (
            metric.timestamp,
            metric.hostname,
            metric.os_info,
            metric.cpu_percent,
            metric.ram_percent,
            metric.disk_percent,
            metric.net_bytes_sent,
            metric.net_bytes_recv,
            metric.net_upload_rate,
            metric.net_download_rate,
            metric.uptime_seconds,
        )
        with self._get_connection() as conn:
            cursor = conn.execute(sql, values)
            conn.commit()
            return cursor.lastrowid

    def get_recent_metrics(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Return the most recent metric snapshots, newest first.

        Args:
            limit: How many rows to return (default 10).

        Returns:
            List of dicts, each representing one metric row.
        """
        sql = "SELECT * FROM metrics ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(row) for row in rows]

    def get_latest_metric(self) -> Optional[Dict[str, Any]]:
        """
        Return the single most recent metric snapshot, or None if the table is empty.
        Uses get_recent_metrics(limit=1) to guarantee identical field projection
        and complete consistency with /api/metrics/history.

        Returns:
            Dict representing the latest metric row with all fields, or None.
        """
        recent = self.get_recent_metrics(limit=1)
        return recent[0] if recent else None

    def check_connection(self) -> bool:
        """
        Verify SQLite database readability with a lightweight SELECT 1.

        Returns:
            bool: True if database is accessible and responsive, False otherwise.
        """
        try:
            with self._get_connection() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def check_integrity(self) -> Tuple[bool, str]:
        """
        Execute SQLite PRAGMA quick_check or PostgreSQL status query to verify
        database structure and index consistency.

        Diagnostic operation: intended for on-demand or periodic integrity audits,
        not executed on every 5-second polling cycle.

        Returns:
            Tuple[bool, str]: (is_healthy, result_message)
        """
        if is_postgres_url(self.db_path):
            adapter = DatabaseAdapter(self.db_path)
            return adapter.check_integrity()

        conn = None
        try:
            conn = self._get_connection()
            result = conn.execute("PRAGMA quick_check;").fetchone()
            if result and result[0] == "ok":
                return True, "ok"
            details = str(result[0]) if result else "quick_check returned empty"
            return False, details
        except Exception as e:
            return False, f"Integrity check failed: {e}"
        finally:
            if conn is not None and self._memory_conn is None:
                try:
                    conn.close()
                except Exception:
                    pass

    def get_collector_liveness(
        self,
        timeout_seconds: float = DEFAULT_COLLECTOR_TIMEOUT_SECONDS,
    ) -> Dict[str, Any]:
        """
        Evaluate collector agent heartbeat and liveness by inspecting the
        timestamp of the most recent metric entry in the database.

        Args:
            timeout_seconds: Allowed seconds of inactivity before marking the
                             collector as 'stale' (default: 20.0s).

        Returns:
            Dict containing:
              - status: 'online' | 'stale' | 'waiting'
              - last_seen: ISO 8601 UTC timestamp or None
              - seconds_since_last_seen: float or None
              - timeout_threshold_seconds: float
        """
        latest = self.get_latest_metric()
        if not latest or not latest.get("timestamp"):
            return {
                "status": "waiting",
                "last_seen": None,
                "seconds_since_last_seen": None,
                "timeout_threshold_seconds": timeout_seconds,
            }

        try:
            # Parse UTC timestamp (support with or without timezone info)
            last_dt = datetime.fromisoformat(latest["timestamp"])
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            now_dt = datetime.now(timezone.utc)

            elapsed = (now_dt - last_dt).total_seconds()
            elapsed_clean = max(0.0, round(elapsed, 1))

            status = "online" if elapsed_clean <= timeout_seconds else "stale"

            return {
                "status": status,
                "last_seen": latest["timestamp"],
                "seconds_since_last_seen": elapsed_clean,
                "timeout_threshold_seconds": timeout_seconds,
            }
        except Exception:
            # Fallback if timestamp cannot be parsed
            return {
                "status": "waiting",
                "last_seen": latest.get("timestamp"),
                "seconds_since_last_seen": None,
                "timeout_threshold_seconds": timeout_seconds,
            }

    def sync_collector_liveness_alert(
        self,
        liveness: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """
        Synchronize collector liveness status with the alerts table in a
        transaction-safe, deduplicated manner.

        Behavior:
          - If collector is 'stale':
              Checks for an open 'collector' alert.
              If NONE exists: creates exactly one alert (resolved = 0).
              If ONE exists: suppresses creation (no duplicates on repeated polls).
          - If collector is 'online':
              Checks for an open 'collector' alert.
              If an open alert exists: resolves ONLY the 'collector' alert (resolved = 1).
              CPU, RAM, and Disk alerts are never touched.

        Args:
            liveness: Output dict from get_collector_liveness().

        Returns:
            Dict representing newly created alert if one was fired, else None.
        """
        status = liveness.get("status")
        now_str = datetime.now(timezone.utc).isoformat()

        if status == "stale":
            open_alert = self.get_open_alert("collector")
            if open_alert is not None:
                # Deduplication: already open, do not duplicate
                return None

            elapsed = liveness.get("seconds_since_last_seen", 0.0)
            threshold = liveness.get("timeout_threshold_seconds", DEFAULT_COLLECTOR_TIMEOUT_SECONDS)
            msg = (
                f"AlgoSafe Alert: Local collector is offline / inactive "
                f"({elapsed:.1f}s since last metric, threshold: {threshold:.0f}s)"
            )
            alert_id = self.save_alert(
                timestamp=now_str,
                metric_name="collector",
                value=elapsed,
                threshold=threshold,
                message=msg,
            )
            return {
                "id": alert_id,
                "timestamp": now_str,
                "metric_name": "collector",
                "value": elapsed,
                "threshold": threshold,
                "message": msg,
                "resolved": 0,
            }

        elif status == "online":
            # Recover: resolve ONLY the 'collector' alert
            open_alert = self.get_open_alert("collector")
            if open_alert is not None:
                self.resolve_alert("collector")

        return None

    def get_retention_estimate(self, retention_days: int = 30) -> Dict[str, Any]:
        """
        Report data retention metrics in DRY-RUN MODE ONLY.

        Calculates the number of historical records older than retention_days.
        NEVER deletes or modifies any records in Phase 2D.

        Args:
            retention_days: Number of days to retain (default: 30).

        Returns:
            Dict containing dry-run statistics and zero deletions.
        """
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=retention_days)
        cutoff_str = cutoff_dt.isoformat()

        with self._get_connection() as conn:
            total_count = conn.execute("SELECT COUNT(*) FROM metrics;").fetchone()[0]
            eligible_count = conn.execute(
                "SELECT COUNT(*) FROM metrics WHERE timestamp < ?;",
                (cutoff_str,),
            ).fetchone()[0]

            min_max = conn.execute(
                "SELECT MIN(timestamp), MAX(timestamp) FROM metrics;"
            ).fetchone()

        return {
            "dry_run": True,
            "retention_days": retention_days,
            "cutoff_timestamp": cutoff_str,
            "total_records": total_count,
            "eligible_for_deletion": eligible_count,
            "oldest_timestamp": min_max[0] if min_max else None,
            "newest_timestamp": min_max[1] if min_max else None,
            "message": "Dry-run only: zero records deleted.",
        }

    # ------------------------------------------------------------------
    # Alert operations
    # ------------------------------------------------------------------

    def save_alert(
        self,
        timestamp: str,
        metric_name: str,
        value: float,
        threshold: float,
        message: str,
    ) -> int:
        """
        Save a new alert to the database (resolved=0, meaning open).

        Args:
            timestamp:   UTC ISO 8601 string.
            metric_name: "cpu", "ram", or "disk".
            value:       The metric value that triggered the alert.
            threshold:   The threshold that was crossed.
            message:     Human-readable description.

        Returns:
            int: The row ID of the inserted alert.
        """
        sql = """
        INSERT INTO alerts (timestamp, metric_name, value, threshold, message, resolved)
        VALUES (?, ?, ?, ?, ?, 0)
        """
        with self._get_connection() as conn:
            cursor = conn.execute(sql, (timestamp, metric_name, value, threshold, message))
            conn.commit()
            return cursor.lastrowid

    def get_open_alert(self, metric_name: str) -> Optional[Dict[str, Any]]:
        """
        Return the most recent UNRESOLVED alert for a given metric, or None.

        This is used by the deduplication logic:
          - If an open alert exists → the condition is ongoing → suppress new alert.
          - If no open alert exists → this is a new or re-triggered condition.

        Args:
            metric_name: "cpu", "ram", or "disk".

        Returns:
            Dict representing the alert row, or None if no open alert exists.
        """
        sql = """
        SELECT * FROM alerts
        WHERE metric_name = ? AND resolved = 0
        ORDER BY id DESC
        LIMIT 1
        """
        with self._get_connection() as conn:
            row = conn.execute(sql, (metric_name,)).fetchone()
            return dict(row) if row else None

    def resolve_alert(self, metric_name: str):
        """
        Mark all open alerts for the given metric as resolved (resolved=1).

        Called when a metric value drops back below its threshold.
        After resolving, the next spike will generate a fresh alert.

        Args:
            metric_name: "cpu", "ram", or "disk".
        """
        sql = """
        UPDATE alerts
        SET resolved = 1
        WHERE metric_name = ? AND resolved = 0
        """
        with self._get_connection() as conn:
            conn.execute(sql, (metric_name,))
            conn.commit()

    def get_recent_alerts(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Return the most recent alerts, newest first.

        Args:
            limit: How many rows to return (default 10).

        Returns:
            List of dicts, each representing one alert row.
        """
        sql = "SELECT * FROM alerts ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(row) for row in rows]

    def get_alerts(
        self,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        Return alerts with optional filtering by status (SELECT-only query).

        Args:
            status: Optional filter:
                    - "open"     : only unresolved alerts (resolved = 0)
                    - "resolved" : only resolved alerts (resolved = 1)
                    - None/"all" : all alerts regardless of resolution
            limit:  Maximum number of alerts to return (default 50).

        Returns:
            List of dicts representing alert rows, newest first.
        """
        if status == "open":
            sql = "SELECT * FROM alerts WHERE resolved = 0 ORDER BY id DESC LIMIT ?"
            params = (limit,)
        elif status == "resolved":
            sql = "SELECT * FROM alerts WHERE resolved = 1 ORDER BY id DESC LIMIT ?"
            params = (limit,)
        else:
            sql = "SELECT * FROM alerts ORDER BY id DESC LIMIT ?"
            params = (limit,)

        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_open_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Convenience method to return only currently open alerts (resolved = 0).

        Args:
            limit: Maximum number of open alerts to return (default 50).

        Returns:
            List of dicts representing open alert rows, newest first.
        """
        return self.get_alerts(status="open", limit=limit)

    # ------------------------------------------------------------------
    # AI Anomaly operations (Phase 4A)
    # ------------------------------------------------------------------

    def save_ai_anomaly(
        self,
        timestamp: str,
        anomaly_score: float,
        severity: str,
        explanation: str,
        top_contributors: str,
    ) -> int:
        """
        Save a newly opened AI anomaly record.

        Args:
            timestamp: UTC ISO 8601 string when anomaly first opened.
            anomaly_score: Relative divergence index [0.0, 1.0].
            severity: "low", "medium", "high", or "critical".
            explanation: Safe deterministic human-readable explanation.
            top_contributors: Safe JSON array string of contributing features.

        Returns:
            int: The primary key ID of the created anomaly row.
        """
        sql = """
        INSERT INTO ai_anomalies (
            timestamp, last_seen, anomaly_score, severity,
            explanation, top_contributors, status, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'open', NULL)
        """
        with self._get_connection() as conn:
            cursor = conn.execute(
                sql,
                (timestamp, timestamp, anomaly_score, severity, explanation, top_contributors),
            )
            conn.commit()
            return cursor.lastrowid

    def update_ai_anomaly(
        self,
        anomaly_id: int,
        last_seen: str,
        anomaly_score: float,
        severity: str,
        explanation: str,
        top_contributors: str,
    ) -> None:
        """
        In-place update for an ongoing active AI anomaly (debounced upgrades / updates).
        """
        sql = """
        UPDATE ai_anomalies
        SET last_seen = ?, anomaly_score = ?, severity = ?,
            explanation = ?, top_contributors = ?
        WHERE id = ? AND status = 'open'
        """
        with self._get_connection() as conn:
            conn.execute(
                sql,
                (last_seen, anomaly_score, severity, explanation, top_contributors, anomaly_id),
            )
            conn.commit()

    def resolve_ai_anomaly(
        self,
        anomaly_id: int,
        resolved_at: Optional[str] = None,
    ) -> None:
        """
        Mark an open AI anomaly as resolved.
        """
        if resolved_at is None:
            resolved_at = datetime.now(timezone.utc).isoformat()
        sql = """
        UPDATE ai_anomalies
        SET status = 'resolved', resolved_at = ?
        WHERE id = ? AND status = 'open'
        """
        with self._get_connection() as conn:
            conn.execute(sql, (resolved_at, anomaly_id))
            conn.commit()

    def get_ai_anomalies(
        self,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        Query AI anomaly history with optional status filter.

        Args:
            status: Optional filter: "open", "resolved", or "all"/None.
            limit: Maximum records to return (default 50).

        Returns:
            List of anomaly dicts sorted newest first.
        """
        if status in ("open", "resolved"):
            sql = "SELECT * FROM ai_anomalies WHERE status = ? ORDER BY id DESC LIMIT ?"
            params = (status, limit)
        else:
            sql = "SELECT * FROM ai_anomalies ORDER BY id DESC LIMIT ?"
            params = (limit,)

        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_latest_ai_anomaly(self) -> Optional[Dict[str, Any]]:
        """
        Return the most recently created AI anomaly record (open or resolved), or None.
        """
        sql = "SELECT * FROM ai_anomalies ORDER BY id DESC LIMIT 1"
        with self._get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return dict(row) if row else None

    # ------------------------------------------------------------------
    # Incident & Event Correlation operations (Phase 4C)
    # ------------------------------------------------------------------

    def save_incident_atomic(
        self,
        incident_data: Dict[str, Any],
        events: Optional[List[Dict[str, Any]]] = None,
    ) -> int:
        """
        Atomically persist a new incident and its initial constituent processed events.
        Rolls back both if any insertion fails.
        """
        events = events or []
        now_iso = datetime.now(timezone.utc).isoformat()
        sql_incident = """
        INSERT INTO incidents (
            timestamp, last_seen, resolved_at, status, correlation_state,
            severity, title, summary, likely_cause, confidence,
            root_cause_explanation, signals, evidence, recovery_clean_cycles,
            is_recurrent, predecessor_id, split_from_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        sql_event = """
        INSERT INTO processed_events (event_id, incident_id, source_type, metric_name, timestamp, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """
        with self._get_connection() as conn:
            cursor = conn.execute(
                sql_incident,
                (
                    incident_data["timestamp"],
                    incident_data["last_seen"],
                    incident_data.get("resolved_at"),
                    incident_data.get("status", "open"),
                    incident_data.get("correlation_state", "accumulating"),
                    incident_data["severity"],
                    incident_data["title"],
                    incident_data["summary"],
                    incident_data["likely_cause"],
                    float(incident_data["confidence"]),
                    incident_data["root_cause_explanation"],
                    incident_data["signals"],
                    incident_data["evidence"],
                    int(incident_data.get("recovery_clean_cycles", 0)),
                    int(incident_data.get("is_recurrent", 0)),
                    incident_data.get("predecessor_id"),
                    incident_data.get("split_from_id"),
                ),
            )
            incident_id = cursor.lastrowid
            for ev in events:
                conn.execute(
                    sql_event,
                    (
                        ev["event_id"],
                        incident_id,
                        ev["source_type"],
                        ev["metric_name"],
                        ev["timestamp"],
                        now_iso,
                    ),
                )
            conn.commit()
            return incident_id

    def update_incident_atomic(
        self,
        incident_id: int,
        update_data: Dict[str, Any],
        new_events: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """
        Atomically update an open incident and persist newly correlated events.
        Rolls back both if any insertion fails.
        """
        new_events = new_events or []
        now_iso = datetime.now(timezone.utc).isoformat()
        sql_update = """
        UPDATE incidents
        SET last_seen = ?, severity = ?, title = ?, summary = ?,
            likely_cause = ?, confidence = ?, root_cause_explanation = ?,
            signals = ?, evidence = ?, recovery_clean_cycles = ?
        WHERE id = ? AND status = 'open'
        """
        sql_event = """
        INSERT INTO processed_events (event_id, incident_id, source_type, metric_name, timestamp, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """
        with self._get_connection() as conn:
            conn.execute(
                sql_update,
                (
                    update_data["last_seen"],
                    update_data["severity"],
                    update_data["title"],
                    update_data["summary"],
                    update_data["likely_cause"],
                    float(update_data["confidence"]),
                    update_data["root_cause_explanation"],
                    update_data["signals"],
                    update_data["evidence"],
                    int(update_data.get("recovery_clean_cycles", 0)),
                    incident_id,
                ),
            )
            for ev in new_events:
                conn.execute(
                    sql_event,
                    (
                        ev["event_id"],
                        incident_id,
                        ev["source_type"],
                        ev["metric_name"],
                        ev["timestamp"],
                        now_iso,
                    ),
                )
            conn.commit()

    def close_incident_correlation(self, incident_id: int) -> None:
        """
        Close an incident's correlation window without resolving the incident.
        Preserves status = 'open' and keeps existing recovery_clean_cycles intact.
        """
        sql = """
        UPDATE incidents
        SET correlation_state = 'closed'
        WHERE id = ? AND status = 'open'
        """
        with self._get_connection() as conn:
            conn.execute(sql, (incident_id,))
            conn.commit()

    def resolve_incident(self, incident_id: int, resolved_at: Optional[str] = None) -> None:
        """
        Mark an incident as resolved strictly after verified clean telemetry cycles.
        """
        if resolved_at is None:
            resolved_at = datetime.now(timezone.utc).isoformat()
        sql = """
        UPDATE incidents
        SET status = 'resolved', correlation_state = 'closed', resolved_at = ?
        WHERE id = ? AND status = 'open'
        """
        with self._get_connection() as conn:
            conn.execute(sql, (resolved_at, incident_id))
            conn.commit()

    def update_incident_recovery_counter(self, incident_id: int, clean_cycles: int) -> None:
        """
        Update the independent clean cycle recovery counter for an open incident.
        """
        sql = """
        UPDATE incidents
        SET recovery_clean_cycles = ?
        WHERE id = ? AND status = 'open'
        """
        with self._get_connection() as conn:
            conn.execute(sql, (clean_cycles, incident_id))
            conn.commit()

    def get_open_incidents(self) -> List[Dict[str, Any]]:
        """
        Return all incidents currently open (both accumulating and closed correlation state).
        Supports multiple coexisting unresolved incidents.
        """
        sql = "SELECT * FROM incidents WHERE status = 'open' ORDER BY id ASC"
        with self._get_connection() as conn:
            rows = conn.execute(sql).fetchall()
            return [dict(row) for row in rows]

    def get_accumulating_incident(self) -> Optional[Dict[str, Any]]:
        """
        Return the single incident currently open and actively accumulating signals, or None.
        """
        sql = """
        SELECT * FROM incidents
        WHERE status = 'open' AND correlation_state = 'accumulating'
        ORDER BY id DESC LIMIT 1
        """
        with self._get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return dict(row) if row else None

    def get_incidents(
        self,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """
        Query incidents with optional status filter ('open', 'resolved', 'all').
        """
        if status in ("open", "resolved"):
            sql = "SELECT * FROM incidents WHERE status = ? ORDER BY id DESC LIMIT ?"
            params = (status, limit)
        else:
            sql = "SELECT * FROM incidents ORDER BY id DESC LIMIT ?"
            params = (limit,)

        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_incident_by_id(self, incident_id: int) -> Optional[Dict[str, Any]]:
        """
        Fetch a single incident by its ID.
        """
        sql = "SELECT * FROM incidents WHERE id = ?"
        with self._get_connection() as conn:
            row = conn.execute(sql, (incident_id,)).fetchone()
            return dict(row) if row else None

    def is_event_processed(self, event_id: str) -> bool:
        """
        Check whether an event_id was already persisted in processed_events.
        """
        sql = "SELECT 1 FROM processed_events WHERE event_id = ? LIMIT 1"
        with self._get_connection() as conn:
            row = conn.execute(sql, (event_id,)).fetchone()
            return row is not None

    def record_processed_event(
        self,
        event_id: str,
        incident_id: int,
        source_type: str,
        metric_name: str,
        timestamp: str,
    ) -> None:
        """
        Persist a single event into processed_events table.
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO processed_events (event_id, incident_id, source_type, metric_name, timestamp, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """
        with self._get_connection() as conn:
            conn.execute(sql, (event_id, incident_id, source_type, metric_name, timestamp, now_iso))
            conn.commit()

    def prune_processed_events(self, retention_hours: int = 24) -> int:
        """
        Safely prune processed_events older than retention_hours based on created_at.
        Never affects incidents, metrics, alerts, or ai_anomalies tables.
        """
        cutoff_dt = datetime.now(timezone.utc) - timedelta(hours=retention_hours)
        cutoff_str = cutoff_dt.isoformat()
        sql = "DELETE FROM processed_events WHERE created_at < ?"
        with self._get_connection() as conn:
            cursor = conn.execute(sql, (cutoff_str,))
            deleted = cursor.rowcount
            conn.commit()
            return deleted

    # ------------------------------------------------------------------
    # Scenario A: Privacy Audit Records
    # ------------------------------------------------------------------

    def save_privacy_audit(self, timestamp: str, category: str, action: str, details: str) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO privacy_audit_records (timestamp, category, action, details, created_at)
        VALUES (?, ?, ?, ?, ?)
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (timestamp, category, action, details, now_iso))
            conn.commit()
            return cur.lastrowid

    def get_privacy_audits(self, limit: int = 50) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM privacy_audit_records ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Scenario B: SaaS Outbox
    # ------------------------------------------------------------------

    def enqueue_saas_outbox(
        self,
        event_id: str,
        payload_json: str,
        max_retries: int = 5,
        backoff_seconds: float = 1.0,
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO saas_outbox (event_id, payload_json, status, retry_count, max_retries, backoff_seconds, next_retry_at, created_at)
        VALUES (?, ?, 'PENDING', 0, ?, ?, ?, ?)
        ON CONFLICT(event_id) DO NOTHING
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (event_id, payload_json, max_retries, backoff_seconds, now_iso, now_iso))
            conn.commit()
            return cur.lastrowid or 0

    def get_pending_saas_outbox(self, now_iso: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        if now_iso is None:
            now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        SELECT * FROM saas_outbox
        WHERE status IN ('PENDING', 'RETRYING') AND (next_retry_at IS NULL OR next_retry_at <= ?)
        ORDER BY id ASC LIMIT ?
        """
        with self._get_connection() as conn:
            rows = conn.execute(sql, (now_iso, limit)).fetchall()
            return [dict(r) for r in rows]

    def update_saas_outbox_status(
        self,
        event_id: str,
        status: str,
        retry_count: Optional[int] = None,
        next_retry_at: Optional[str] = None,
        delivered_at: Optional[str] = None,
        last_error: Optional[str] = None,
    ) -> None:
        updates = ["status = ?"]
        params: List[Any] = [status]
        if retry_count is not None:
            updates.append("retry_count = ?")
            params.append(retry_count)
        if next_retry_at is not None:
            updates.append("next_retry_at = ?")
            params.append(next_retry_at)
        if delivered_at is not None:
            updates.append("delivered_at = ?")
            params.append(delivered_at)
        if last_error is not None:
            updates.append("last_error = ?")
            params.append(last_error)
        params.append(event_id)

        sql = f"UPDATE saas_outbox SET {', '.join(updates)} WHERE event_id = ?"
        with self._get_connection() as conn:
            conn.execute(sql, params)
            conn.commit()

    def get_saas_outbox_stats(self) -> Dict[str, Any]:
        sql = """
        SELECT status, COUNT(*) as cnt FROM saas_outbox GROUP BY status
        """
        with self._get_connection() as conn:
            rows = conn.execute(sql).fetchall()
            counts = {r["status"]: r["cnt"] for r in rows}
            total = sum(counts.values())
            pending = counts.get("PENDING", 0)
            retrying = counts.get("RETRYING", 0)
            delivered = counts.get("DELIVERED", 0)
            failed = counts.get("FAILED", 0)
            return {
                "total": total,
                "pending": pending,
                "retrying": retrying,
                "delivered": delivered,
                "failed": failed,
                "queue_depth": pending + retrying,
            }

    def get_saas_deliveries(self, limit: int = 50) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM saas_outbox ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Scenario C: Security Events
    # ------------------------------------------------------------------

    def save_security_event(
        self,
        event_id: str,
        timestamp: str,
        account_pseudonym: str,
        source_pseudonym: str,
        status: str,
        failure_count_in_window: int,
        risk_level: str,
        detection_reason: str,
        recommended_investigation: str,
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO security_events (
            event_id, timestamp, account_pseudonym, source_pseudonym, status,
            failure_count_in_window, risk_level, detection_reason,
            recommended_investigation, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id) DO UPDATE SET
            failure_count_in_window = excluded.failure_count_in_window,
            risk_level = excluded.risk_level,
            detection_reason = excluded.detection_reason
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (
                event_id, timestamp, account_pseudonym, source_pseudonym, status,
                failure_count_in_window, risk_level, detection_reason,
                recommended_investigation, now_iso
            ))
            conn.commit()
            return cur.lastrowid or 0

    def get_security_events(self, limit: int = 50, risk_level: Optional[str] = None) -> List[Dict[str, Any]]:
        if risk_level:
            sql = "SELECT * FROM security_events WHERE risk_level = ? ORDER BY id DESC LIMIT ?"
            params = (risk_level.upper(), limit)
        else:
            sql = "SELECT * FROM security_events ORDER BY id DESC LIMIT ?"
            params = (limit,)
        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def get_recent_security_failures(self, source_pseudonym: str, window_seconds: int = 60) -> int:
        cutoff_dt = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        cutoff_str = cutoff_dt.isoformat()
        sql = """
        SELECT COUNT(*) as cnt FROM security_events
        WHERE source_pseudonym = ? AND status = 'FAILED' AND timestamp >= ?
        """
        with self._get_connection() as conn:
            row = conn.execute(sql, (source_pseudonym, cutoff_str)).fetchone()
            return int(row["cnt"]) if row else 0

    def get_security_summary(self) -> Dict[str, Any]:
        recent_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=300)).isoformat()
        sql = """
        SELECT
            COUNT(*) as total_events,
            SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as total_failures,
            MAX(CASE
                WHEN risk_level = 'CRITICAL' THEN 4
                WHEN risk_level = 'HIGH' THEN 3
                WHEN risk_level = 'MEDIUM' THEN 2
                ELSE 1 END) as max_risk_num
        FROM security_events WHERE timestamp >= ?
        """
        with self._get_connection() as conn:
            row = conn.execute(sql, (recent_cutoff,)).fetchone()
            risk_map = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", None: "LOW"}
            max_num = row["max_risk_num"] if row else None
            return {
                "active_risk_level": risk_map.get(max_num, "LOW"),
                "recent_failures_5m": int(row["total_failures"] or 0) if row else 0,
                "recent_events_5m": int(row["total_events"] or 0) if row else 0,
            }

    # ------------------------------------------------------------------
    # Scenario D: Network Latency Records
    # ------------------------------------------------------------------

    def save_latency_record(
        self,
        timestamp: str,
        target: str,
        latency_ms: float,
        baseline_ms: float,
        severity: str,
        operational_hypothesis: str,
        jitter_ms: float = 0.0,
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO network_latency_records (
            timestamp, target, latency_ms, baseline_ms, severity,
            jitter_ms, operational_hypothesis, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (
                timestamp, target, latency_ms, baseline_ms, severity,
                jitter_ms, operational_hypothesis, now_iso
            ))
            conn.commit()
            return cur.lastrowid

    def get_latest_latency(self) -> Optional[Dict[str, Any]]:
        sql = "SELECT * FROM network_latency_records ORDER BY id DESC LIMIT 1"
        with self._get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return dict(row) if row else None

    def get_latency_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM network_latency_records ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Scenario H: Remediation Simulation Records
    # ------------------------------------------------------------------

    def save_remediation_proposal(
        self,
        remediation_id: str,
        incident_id: Optional[int],
        action_type: str,
        description: str,
        policy_result: str,
        approval_status: str = "PENDING",
    ) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO remediation_records (
            remediation_id, incident_id, action_type, description,
            policy_result, approval_status, simulation_status, rollback_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 'NOT_REQUESTED', ?)
        ON CONFLICT(remediation_id) DO NOTHING
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (
                remediation_id, incident_id, action_type, description,
                policy_result, approval_status, now_iso
            ))
            conn.commit()
            return cur.lastrowid or 0

    def get_remediation_proposals(self, limit: int = 50) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM remediation_records ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_remediation_by_id(self, remediation_id: str) -> Optional[Dict[str, Any]]:
        sql = "SELECT * FROM remediation_records WHERE remediation_id = ?"
        with self._get_connection() as conn:
            row = conn.execute(sql, (remediation_id,)).fetchone()
            return dict(row) if row else None

    def update_remediation_approval(self, remediation_id: str, status: str, approved_by: Optional[str] = None) -> bool:
        sql = "UPDATE remediation_records SET approval_status = ?, approved_by = ? WHERE remediation_id = ?"
        with self._get_connection() as conn:
            cur = conn.execute(sql, (status, approved_by, remediation_id))
            conn.commit()
            return cur.rowcount > 0

    def update_remediation_simulation(
        self,
        remediation_id: str,
        status: str,
        simulation_output: Optional[str] = None,
    ) -> bool:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        UPDATE remediation_records
        SET simulation_status = ?, simulation_output = ?, executed_at = ?
        WHERE remediation_id = ?
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (status, simulation_output, now_iso, remediation_id))
            conn.commit()
            return cur.rowcount > 0

    def update_remediation_rollback(
        self,
        remediation_id: str,
        rollback_status: str = "SIMULATED_ROLLED_BACK",
    ) -> bool:
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        UPDATE remediation_records
        SET rollback_status = ?, simulation_status = 'ROLLED_BACK', rolled_back_at = ?
        WHERE remediation_id = ?
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (rollback_status, now_iso, remediation_id))
            conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Agent Management operations (Cloud Architecture)
    # ------------------------------------------------------------------

    def register_agent(
        self,
        agent_id: str,
        hostname: str,
        os_info: str,
        auth_token_hash: str,
    ) -> int:
        """Register a new monitoring agent."""
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO agents (
            agent_id, hostname, os_info, status, enrolled_at, last_heartbeat, is_revoked, auth_token_hash
        ) VALUES (?, ?, ?, 'ACTIVE', ?, ?, 0, ?)
        ON CONFLICT(agent_id) DO UPDATE SET
            hostname = excluded.hostname,
            os_info = excluded.os_info,
            status = 'ACTIVE',
            is_revoked = 0,
            last_heartbeat = excluded.last_heartbeat,
            auth_token_hash = excluded.auth_token_hash
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (agent_id, hostname, os_info, now_iso, now_iso, auth_token_hash))
            conn.commit()
            return cur.lastrowid or 0

    def get_agents(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List registered agents, excluding sensitive token hashes from output."""
        sql = """
        SELECT id, agent_id, hostname, os_info, status, enrolled_at, last_heartbeat, last_telemetry_at, is_revoked
        FROM agents ORDER BY last_heartbeat DESC LIMIT ?
        """
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_agent_by_id(self, agent_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve agent by unique ID."""
        sql = """
        SELECT id, agent_id, hostname, os_info, status, enrolled_at, last_heartbeat, last_telemetry_at, is_revoked, auth_token_hash
        FROM agents WHERE agent_id = ?
        """
        with self._get_connection() as conn:
            row = conn.execute(sql, (agent_id,)).fetchone()
            return dict(row) if row else None

    def get_agent_by_token_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        """Retrieve agent matching auth token hash."""
        sql = """
        SELECT id, agent_id, hostname, os_info, status, enrolled_at, last_heartbeat, last_telemetry_at, is_revoked
        FROM agents WHERE auth_token_hash = ?
        """
        with self._get_connection() as conn:
            row = conn.execute(sql, (token_hash,)).fetchone()
            return dict(row) if row else None

    def update_agent_heartbeat(self, agent_id: str, timestamp: Optional[str] = None) -> bool:
        """Update last heartbeat timestamp for agent."""
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        sql = "UPDATE agents SET last_heartbeat = ?, status = 'ACTIVE' WHERE agent_id = ? AND is_revoked = 0"
        with self._get_connection() as conn:
            cur = conn.execute(sql, (ts, agent_id))
            conn.commit()
            return cur.rowcount > 0

    def update_agent_telemetry_ts(self, agent_id: str, timestamp: Optional[str] = None) -> bool:
        """Update last telemetry timestamp and heartbeat for agent."""
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        sql = """
        UPDATE agents
        SET last_telemetry_at = ?, last_heartbeat = ?, status = 'ACTIVE'
        WHERE agent_id = ? AND is_revoked = 0
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (ts, ts, agent_id))
            conn.commit()
            return cur.rowcount > 0

    def revoke_agent(self, agent_id: str) -> bool:
        """Revoke agent credentials immediately."""
        sql = "UPDATE agents SET is_revoked = 1, status = 'REVOKED' WHERE agent_id = ?"
        with self._get_connection() as conn:
            cur = conn.execute(sql, (agent_id,))
            conn.commit()
            return cur.rowcount > 0

    def count_active_agents(self) -> int:
        """Count active unrevoked agents."""
        sql = "SELECT COUNT(*) as cnt FROM agents WHERE is_revoked = 0"
        with self._get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Enrollment Tokens operations
    # ------------------------------------------------------------------

    def create_enrollment_token(self, token: str, created_by: str, expires_at: str) -> int:
        """Create a new agent enrollment token."""
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO enrollment_tokens (token, created_by, created_at, expires_at, is_used, is_revoked)
        VALUES (?, ?, ?, ?, 0, 0)
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (token, created_by, now_iso, expires_at))
            conn.commit()
            return cur.lastrowid or 0

    def get_enrollment_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Look up enrollment token and check usability."""
        sql = "SELECT * FROM enrollment_tokens WHERE token = ?"
        with self._get_connection() as conn:
            row = conn.execute(sql, (token,)).fetchone()
            return dict(row) if row else None

    def mark_enrollment_token_used(self, token: str) -> bool:
        """Mark token as used after successful agent registration."""
        sql = "UPDATE enrollment_tokens SET is_used = 1 WHERE token = ?"
        with self._get_connection() as conn:
            cur = conn.execute(sql, (token,))
            conn.commit()
            return cur.rowcount > 0

    def revoke_enrollment_token(self, token: str) -> bool:
        """Revoke enrollment token before use."""
        sql = "UPDATE enrollment_tokens SET is_revoked = 1 WHERE token = ?"
        with self._get_connection() as conn:
            cur = conn.execute(sql, (token,))
            conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # User Management operations
    # ------------------------------------------------------------------

    def create_user(self, username: str, password_hash: str, role: str = "viewer") -> int:
        """Create a user account."""
        now_iso = datetime.now(timezone.utc).isoformat()
        sql = """
        INSERT INTO users (username, password_hash, role, created_at, is_active)
        VALUES (?, ?, ?, ?, 1)
        ON CONFLICT(username) DO UPDATE SET
            password_hash = excluded.password_hash,
            role = excluded.role,
            is_active = 1
        """
        with self._get_connection() as conn:
            cur = conn.execute(sql, (username.strip().lower(), password_hash, role, now_iso))
            conn.commit()
            return cur.lastrowid or 0

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        """Fetch user by username."""
        sql = "SELECT * FROM users WHERE username = ? AND is_active = 1"
        with self._get_connection() as conn:
            row = conn.execute(sql, (username.strip().lower(),)).fetchone()
            return dict(row) if row else None

    def get_users(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List active users (excluding password hashes)."""
        sql = "SELECT id, username, role, created_at, is_active FROM users ORDER BY id ASC LIMIT ?"
        with self._get_connection() as conn:
            rows = conn.execute(sql, (limit,)).fetchall()
            return [dict(r) for r in rows]

    def count_users(self) -> int:
        """Count registered users."""
        sql = "SELECT COUNT(*) as cnt FROM users"
        with self._get_connection() as conn:
            row = conn.execute(sql).fetchone()
            return int(row["cnt"]) if row else 0
