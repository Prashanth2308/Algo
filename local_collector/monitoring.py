"""
AlgoSafe — monitoring.py
Checks collected metrics against thresholds and manages alerts.

What this file does:
  - Defines the alert thresholds (CPU>85%, RAM>85%, Disk>90%).
  - For each collection cycle, compares metric values to thresholds.
  - Creates a new alert when a threshold is crossed FOR THE FIRST TIME.
  - Suppresses duplicate alerts while the condition is still ongoing.
  - Resolves an open alert when the metric drops back below its threshold.

Alert Deduplication Logic:
  ┌─────────────────────────────────────────────────────────────────┐
  │ If value > threshold:                                           │
  │   → Check DB for an open (unresolved) alert for this metric.   │
  │   → If open alert EXISTS  → suppress (do nothing).             │
  │   → If open alert MISSING → write a new alert.                 │
  │                                                                 │
  │ If value <= threshold:                                          │
  │   → Resolve any open alert for this metric (mark resolved=1).  │
  │   → This allows a new alert to be created next time it spikes. │
  └─────────────────────────────────────────────────────────────────┘
"""

from typing import List, Optional, Dict, Any

from local_collector.storage import Storage

# -----------------------------------------------------------------
# Alert thresholds — edit these to change sensitivity.
# Alert fires when the value is STRICTLY GREATER THAN the threshold.
# -----------------------------------------------------------------
THRESHOLDS: Dict[str, float] = {
    "cpu":  85.0,   # CPU usage above 85%
    "ram":  85.0,   # RAM usage above 85%
    "disk": 90.0,   # Disk usage above 90%
}


class AlertMonitor:
    """
    Evaluates system metrics against defined thresholds.

    Uses Storage to read existing alerts (for deduplication)
    and to write new or resolved alerts.

    Args:
        storage: A Storage instance (real database or in-memory for tests).
    """

    def __init__(self, storage: Storage):
        self.storage = storage

    def check(self, metric) -> List[Dict[str, Any]]:
        """
        Evaluate a full SystemMetrics snapshot against all thresholds.

        Checks CPU, RAM, and disk in sequence.
        For each metric, either creates a new alert, suppresses a duplicate,
        or resolves an existing open alert.

        Args:
            metric: A SystemMetrics dataclass instance.

        Returns:
            List of newly created alert dicts. Empty list = no new alerts.
        """
        newly_created = []

        # List of (metric_name, actual_value, threshold)
        checks = [
            ("cpu",  metric.cpu_percent,  THRESHOLDS["cpu"]),
            ("ram",  metric.ram_percent,  THRESHOLDS["ram"]),
            ("disk", metric.disk_percent, THRESHOLDS["disk"]),
        ]

        for metric_name, value, threshold in checks:
            new_alert = self._evaluate(metric_name, value, threshold, metric.timestamp)
            if new_alert is not None:
                newly_created.append(new_alert)

        return newly_created

    def _evaluate(
        self,
        metric_name: str,
        value: float,
        threshold: float,
        timestamp: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Evaluate a single metric against its threshold and act accordingly.

        Args:
            metric_name: "cpu", "ram", or "disk".
            value:       The current metric value.
            threshold:   The alert threshold.
            timestamp:   UTC ISO 8601 string from the metric snapshot.

        Returns:
            A dict representing the new alert if one was created, else None.
        """
        if value > threshold:
            # --- Threshold breached ---

            # Deduplication check: is there already an open alert?
            open_alert = self.storage.get_open_alert(metric_name)
            if open_alert is not None:
                # Condition is still ongoing. Suppress duplicate.
                return None

            # New breach — create a fresh alert
            message = (
                f"AlgoSafe Alert: {metric_name.upper()} usage is {value:.1f}% "
                f"(threshold: {threshold:.0f}%)"
            )
            alert_id = self.storage.save_alert(
                timestamp=timestamp,
                metric_name=metric_name,
                value=value,
                threshold=threshold,
                message=message,
            )
            return {
                "id": alert_id,
                "timestamp": timestamp,
                "metric_name": metric_name,
                "value": value,
                "threshold": threshold,
                "message": message,
                "resolved": False,
            }

        else:
            # --- Below threshold ---
            # Resolve any open alert so the next spike can create a fresh one.
            self.storage.resolve_alert(metric_name)
            return None
