"""
AlgoSafe — local_collector/agent.py
Configurable, privacy-preserving Local Monitoring Agent.

Guarantees:
  - Real local machine metric collection via psutil.
  - Pre-flight Privacy Engine: redacts secrets and verifies allowlist before cloud export.
  - Persistent SQLite outbox buffering when cloud API is unreachable.
  - Exponential backoff retry logic (2s to 60s) with duplicate suppression.
  - Auto-enrollment using an admin-issued single-use enrollment token.
  - Dual-mode operation: records locally in SQLite AND forwards to cloud HTTPS API.
"""

import os
import json
import time
import socket
import logging
import platform
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from local_collector.metrics import SystemMetrics
from local_collector.collector import Collector
from local_collector.storage import Storage, DEFAULT_DB_PATH
from local_collector.network_latency import NetworkLatencyMonitor
from privacy_engine.log_scanner import SafeLogScanner

logger = logging.getLogger("algosafe.agent")


class AlgoSafeAgent:
    """
    Local AlgoSafe monitoring agent capable of dual-mode operation:
    local monitoring and secure cloud HTTPS telemetry forwarding.
    """

    def __init__(
        self,
        cloud_url: Optional[str] = None,
        agent_token: Optional[str] = None,
        enrollment_token: Optional[str] = None,
        local_db_path: str = DEFAULT_DB_PATH,
        interval_seconds: float = 5.0,
        credentials_file: Optional[str] = None,
    ):
        self.cloud_url = (cloud_url or os.environ.get("CLOUD_API_URL") or "").rstrip("/")
        self.agent_token = agent_token or os.environ.get("AGENT_TOKEN")
        self.enrollment_token = enrollment_token or os.environ.get("ENROLLMENT_TOKEN")
        self.local_db_path = local_db_path
        self.interval_seconds = interval_seconds
        self.running = False

        # Credentials cache file path
        if credentials_file:
            self.credentials_file = credentials_file
        else:
            base_dir = os.path.dirname(self.local_db_path) if self.local_db_path != ":memory:" else "data"
            self.credentials_file = os.path.join(base_dir, "agent_credentials.json")

        self.storage = Storage(db_path=self.local_db_path)
        self.scanner = SafeLogScanner(storage=self.storage)
        self.latency_monitor = NetworkLatencyMonitor(storage=self.storage)

        # In-memory retry backoff state
        self.consecutive_failures = 0
        self.next_retry_time = 0.0
        self.agent_id: Optional[str] = None

        # Load cached credentials if available
        self._load_cached_credentials()

    def _load_cached_credentials(self) -> None:
        """Load previously provisioned agent credentials from local file."""
        if os.path.exists(self.credentials_file):
            try:
                with open(self.credentials_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if not self.agent_token and data.get("agent_token"):
                        self.agent_token = data["agent_token"]
                    if data.get("agent_id"):
                        self.agent_id = data["agent_id"]
                logger.info("Loaded cached agent credentials: agent_id=%s", self.agent_id)
            except Exception as e:
                logger.warning("Could not read agent credentials file: %s", e)

    def _save_cached_credentials(self, agent_id: str, agent_token: str) -> None:
        """
        Persist provisioned agent credentials locally with restricted access permissions.
        Ensures credentials file is readable only by the current user/process.
        """
        try:
            os.makedirs(os.path.dirname(self.credentials_file), exist_ok=True)
            with open(self.credentials_file, "w", encoding="utf-8") as f:
                json.dump({"agent_id": agent_id, "agent_token": agent_token}, f, indent=2)

            # Restrict file permissions to current user only
            if platform.system() == "Windows":
                username = os.environ.get("USERNAME")
                if username:
                    subprocess.run(
                        ["icacls", self.credentials_file, "/inheritance:r", "/grant:r", f"{username}:(R,W)"],
                        capture_output=True,
                        check=False,
                    )
            else:
                try:
                    os.chmod(self.credentials_file, 0o600)
                except Exception:
                    pass

            logger.info("Saved agent credentials to %s (access permissions restricted)", self.credentials_file)
        except Exception as e:
            logger.warning("Could not persist agent credentials: %s", e)

    def auto_enroll(self) -> bool:
        """
        Enroll with the cloud backend using enrollment_token if agent_token is missing.
        """
        if self.agent_token or not self.cloud_url or not self.enrollment_token:
            return bool(self.agent_token)

        endpoint = f"{self.cloud_url}/api/agents/register"
        payload = {
            "enrollment_token": self.enrollment_token,
            "hostname": platform.node() or "localhost",
            "os_info": f"{platform.system()} {platform.release()}",
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body_bytes,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("success"):
                    self.agent_id = data.get("agent_id")
                    self.agent_token = data.get("agent_token")
                    self._save_cached_credentials(self.agent_id, self.agent_token)
                    logger.info("Agent auto-enrollment successful: agent_id=%s", self.agent_id)
                    return True
        except Exception as e:
            logger.error("Agent auto-enrollment failed: %s", e)

        return False

    def send_heartbeat(self) -> bool:
        """Send periodic agent heartbeat to cloud backend."""
        if not self.cloud_url or not self.agent_token:
            return False

        endpoint = f"{self.cloud_url}/api/agents/heartbeat"
        req = urllib.request.Request(
            endpoint,
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Agent-Token": self.agent_token,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status == 200
        except Exception as e:
            logger.debug("Heartbeat ping failed: %s", e)
            return False

    def forward_telemetry(self, metric_data: Dict[str, Any], latency_data: Optional[Dict[str, Any]] = None) -> bool:
        """
        Deliver sanitized telemetry over HTTPS to cloud backend.
        Buffers in local outbox if transmission fails.
        """
        if not self.cloud_url or not self.agent_token:
            return False

        # Privacy gate pre-flight check: ensure no secrets leave the agent
        allowlist_check = self.scanner.test_export_allowlist(metric_data)
        if not allowlist_check.get("allowed", False):
            logger.warning("Telemetry rejected by privacy gate: %s", allowlist_check.get("rejected_keys"))
            return False

        # Check backoff window
        now_ts = time.time()
        if now_ts < self.next_retry_time:
            # Still in backoff window: buffer locally in outbox
            self._buffer_outbox(metric_data, latency_data)
            return False

        # First flush any pending buffered outbox records
        self._flush_buffered_outbox()

        # Send current metric
        endpoint = f"{self.cloud_url}/api/telemetry/ingest"
        payload = {
            "metrics": [metric_data],
            "latency": latency_data,
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=body_bytes,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Agent-Token": self.agent_token,
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                if resp.status == 200:
                    self.consecutive_failures = 0
                    self.next_retry_time = 0.0
                    return True
        except Exception as e:
            logger.warning("Cloud telemetry forwarding failed: %s (buffering locally)", e)
            self.consecutive_failures += 1
            backoff_sec = min(60.0, 2.0 * (2 ** (self.consecutive_failures - 1)))
            self.next_retry_time = now_ts + backoff_sec
            self._buffer_outbox(metric_data, latency_data)
            return False

        return False

    def _buffer_outbox(self, metric_data: Dict[str, Any], latency_data: Optional[Dict[str, Any]] = None) -> None:
        """Persist permitted telemetry in local SQLite outbox during outages."""
        event_id = f"evt_agt_{int(time.time() * 1000)}_{os.getpid()}"
        payload = {
            "metric": metric_data,
            "latency": latency_data,
            "buffered_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            from saas_delivery.client import SaaSOutboxManager, MockSaaSReceiver
            mgr = SaaSOutboxManager(storage=self.storage, receiver=MockSaaSReceiver(is_online=False))
            mgr.enqueue_permitted_metadata(event_id, payload)
        except Exception as e:
            logger.warning("Failed to buffer outbox record: %s", e)

    def _flush_buffered_outbox(self) -> int:
        """Attempt to flush buffered telemetry from local outbox to cloud."""
        if not self.cloud_url or not self.agent_token:
            return 0

        # Query pending records from local outbox
        stats = self.storage.get_saas_outbox_stats()
        if stats.get("queue_depth", 0) == 0:
            return 0

        records = self.storage.get_saas_deliveries(limit=20)
        pending = [r for r in records if r.get("status") in ("PENDING", "RETRYING")]
        flushed_count = 0

        for r in pending:
            event_id = r["event_id"]
            try:
                payload = json.loads(r["payload_json"])
                metric_part = payload.get("metric") or payload
                lat_part = payload.get("latency")

                endpoint = f"{self.cloud_url}/api/telemetry/ingest"
                req_body = json.dumps({"metrics": [metric_part], "latency": lat_part}).encode("utf-8")
                req = urllib.request.Request(
                    endpoint,
                    data=req_body,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "X-Agent-Token": self.agent_token,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    if resp.status == 200:
                        self.storage.update_saas_outbox_status(event_id, "DELIVERED")
                        flushed_count += 1
            except Exception:
                # Still failing, pause flush
                break

        if flushed_count > 0:
            logger.info("Flushed %d buffered outbox records to cloud API.", flushed_count)
        return flushed_count

    def step(self) -> Dict[str, Any]:
        """
        Execute one complete agent collection, local persistence, and cloud transmission cycle.
        """
        # 1. Collect OS metrics via psutil (Phase 1 local collector logic)
        from local_collector.metrics import read_system_metrics
        metric = read_system_metrics()

        # 2. Local persistence in SQLite
        metric_id = self.storage.save_metric(metric)

        # 3. Check network latency
        latency_rec = None
        try:
            latency_rec = self.latency_monitor.measure_latency(mock_ms=None)
        except Exception:
            pass

        # 4. Prepare metric dict for cloud transmission
        metric_dict = {
            "timestamp": metric.timestamp,
            "hostname": metric.hostname,
            "os_info": metric.os_info,
            "cpu_percent": metric.cpu_percent,
            "ram_percent": metric.ram_percent,
            "disk_percent": metric.disk_percent,
            "net_bytes_sent": metric.net_bytes_sent,
            "net_bytes_recv": metric.net_bytes_recv,
            "net_upload_rate": metric.net_upload_rate,
            "net_download_rate": metric.net_download_rate,
            "uptime_seconds": metric.uptime_seconds,
        }

        # 5. Cloud delivery (if configured)
        cloud_success = False
        if self.cloud_url:
            if not self.agent_token:
                self.auto_enroll()
            if self.agent_token:
                cloud_success = self.forward_telemetry(metric_dict, latency_rec)

        return {
            "metric_id": metric_id,
            "metric": metric_dict,
            "latency": latency_rec,
            "cloud_forwarded": cloud_success,
            "queue_depth": self.storage.get_saas_outbox_stats().get("queue_depth", 0),
        }

    def run(self) -> None:
        """Run agent monitoring daemon loop."""
        self.running = True
        print("=========================================================")
        print(" AlgoSafe Local Monitoring Agent (Cloud & Local)")
        print(f" Host: {platform.node()} ({platform.system()} {platform.release()})")
        print(f" Local Storage: {self.local_db_path}")
        print(f" Cloud Forwarding: {self.cloud_url or 'Disabled (Local-only mode)'}")
        print(" Press Ctrl+C to stop.")
        print("=========================================================")

        if self.cloud_url and not self.agent_token:
            print(" Attempting cloud auto-enrollment...")
            if self.auto_enroll():
                print(f" ✓ Enrolled as agent: {self.agent_id}")
            else:
                print(" ⚠ Enrollment pending: check ENROLLMENT_TOKEN or provision token.")

        last_heartbeat = 0.0

        try:
            while self.running:
                res = self.step()
                m = res["metric"]
                cloud_status = "✓ Cloud" if res["cloud_forwarded"] else (f"Buffering ({res['queue_depth']} queued)" if self.cloud_url else "Local")
                print(f"[{m['timestamp'][11:19]}] CPU: {m['cpu_percent']:.1f}% | RAM: {m['ram_percent']:.1f}% | Disk: {m['disk_percent']:.1f}% | Mode: {cloud_status}")

                # Send heartbeat every 15 seconds
                now = time.time()
                if self.cloud_url and self.agent_token and (now - last_heartbeat > 15.0):
                    self.send_heartbeat()
                    last_heartbeat = now

                time.sleep(self.interval_seconds)
        except KeyboardInterrupt:
            print("\n Stopping AlgoSafe Agent cleanly.")
        finally:
            self.running = False
