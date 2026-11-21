"""
AlgoSafe — metrics.py
Collects system metrics from the local machine using psutil.

What this file does:
  - Reads CPU, RAM, disk, and network statistics from the OS.
  - Calculates network upload/download rates between readings.
  - Returns a clean, typed snapshot called SystemMetrics.

Privacy guarantee:
  - psutil is used ONLY to read local OS counters.
  - No sockets are opened. No data is sent over the network.
  - No file contents, passwords, or personal data are accessed.
"""

import socket
import platform
import time
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Optional, Tuple

import psutil


@dataclass
class SystemMetrics:
    """
    A single snapshot of system health metrics.
    All 10 fields match the AlgoSafe Phase 1 specification.
    """
    timestamp: str           # 1. UTC ISO 8601 string (e.g. "2026-11-20T16:00:00+00:00")
    hostname: str            # 2. Computer name
    os_info: str             # 3. OS name and version
    cpu_percent: float       # 4. CPU usage percentage (0–100)
    ram_percent: float       # 5. RAM usage percentage (0–100)
    disk_percent: float      # 6. Disk usage percentage (0–100)
    net_bytes_sent: int      # 7. Total bytes sent since boot
    net_bytes_recv: int      # 8. Total bytes received since boot
    net_upload_rate: float   # 9. Upload speed in bytes/sec (derived)
    net_download_rate: float # 10. Download speed in bytes/sec (derived)
    uptime_seconds: float    # 11. Seconds since the system booted (bonus, in spec)


class MetricsCollector:
    """
    Collects system metrics from the local machine.

    Keeps track of the previous network byte counters so it can
    calculate upload/download rates (bytes per second) between calls.
    On the very first call, rates are reported as 0.0.
    """

    def __init__(self):
        # Previous network reading — used to compute rate
        self._prev_bytes_sent: Optional[int] = None
        self._prev_bytes_recv: Optional[int] = None
        self._prev_time: Optional[float] = None

    def collect(self) -> SystemMetrics:
        """
        Collect a full snapshot of system metrics.

        Returns:
            SystemMetrics: A dataclass containing all 10 metrics + timestamp.

        Raises:
            RuntimeError: If any psutil call fails (e.g. permission error).
        """
        try:
            # --- 1. UTC Timestamp ---
            # We use timezone.utc so the timestamp is always UTC, regardless
            # of the local machine's timezone setting.
            timestamp = datetime.now(timezone.utc).isoformat()

            # --- 2 & 3. Hostname and OS info ---
            hostname = socket.gethostname()
            os_info = platform.platform()

            # --- 4. CPU usage ---
            # interval=1 tells psutil to measure CPU over 1 second.
            # This gives a more accurate reading than an instant sample.
            cpu_percent = psutil.cpu_percent(interval=1)

            # --- 5. RAM usage ---
            ram = psutil.virtual_memory()
            ram_percent = ram.percent

            # --- 6. Disk usage ---
            # On Windows use "C:\", on Linux/macOS use "/".
            disk_path = "C:\\" if platform.system() == "Windows" else "/"
            disk = psutil.disk_usage(disk_path)
            disk_percent = disk.percent

            # --- 7, 8, 9, 10. Network bytes and rates ---
            net = psutil.net_io_counters()
            net_bytes_sent = net.bytes_sent
            net_bytes_recv = net.bytes_recv

            # time.monotonic() is used for rate calculations because it
            # never goes backwards (unlike wall-clock time).
            current_time = time.monotonic()
            upload_rate, download_rate = self._calculate_rates(
                net_bytes_sent, net_bytes_recv, current_time
            )

            # --- 11. System uptime ---
            uptime_seconds = time.time() - psutil.boot_time()

            return SystemMetrics(
                timestamp=timestamp,
                hostname=hostname,
                os_info=os_info,
                cpu_percent=cpu_percent,
                ram_percent=ram_percent,
                disk_percent=disk_percent,
                net_bytes_sent=net_bytes_sent,
                net_bytes_recv=net_bytes_recv,
                net_upload_rate=upload_rate,
                net_download_rate=download_rate,
                uptime_seconds=uptime_seconds,
            )

        except Exception as e:
            # Wrap any psutil or OS error in a clear AlgoSafe message
            raise RuntimeError(
                f"AlgoSafe: Failed to collect metrics — {e}"
            ) from e

    def _calculate_rates(
        self,
        bytes_sent: int,
        bytes_recv: int,
        current_time: float,
    ) -> Tuple[float, float]:
        """
        Calculate network upload and download rates in bytes/sec.

        How it works:
          - Compares current byte counters with the previous reading.
          - Divides the difference by the elapsed time.
          - On the first call, there is no previous reading → returns (0.0, 0.0).

        Args:
            bytes_sent:   Current total bytes sent (from psutil).
            bytes_recv:   Current total bytes received (from psutil).
            current_time: Current monotonic clock time.

        Returns:
            Tuple[float, float]: (upload_rate_bytes_per_sec, download_rate_bytes_per_sec)
        """
        if self._prev_bytes_sent is None:
            # First reading — no previous data to compare against
            upload_rate = 0.0
            download_rate = 0.0
        else:
            elapsed = current_time - self._prev_time
            if elapsed > 0:
                upload_rate = (bytes_sent - self._prev_bytes_sent) / elapsed
                download_rate = (bytes_recv - self._prev_bytes_recv) / elapsed
            else:
                # Avoid division by zero (shouldn't happen with monotonic clock)
                upload_rate = 0.0
                download_rate = 0.0

        # Store current values for the next call
        self._prev_bytes_sent = bytes_sent
        self._prev_bytes_recv = bytes_recv
        self._prev_time = current_time

        return upload_rate, download_rate
