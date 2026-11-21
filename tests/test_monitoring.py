"""
AlgoSafe — tests/test_monitoring.py
Tests for threshold alerting and deduplication (monitoring.py).

Covers:
  - CPU alert fires above 85%.
  - RAM alert fires above 85%.
  - Disk alert fires above 90%.
  - No alert fires when values are at or below threshold.
  - Alert message contains metric name and value.
  - All three alerts can fire simultaneously.
  - Duplicate alerts are suppressed (deduplication).
  - Alert is resolved when metric drops back below threshold.
  - New alert fires after a resolved alert (re-spike).
  - 10 consecutive high readings produce exactly 1 alert.
"""

import pytest
from local_collector.storage import Storage
from local_collector.monitoring import AlertMonitor, THRESHOLDS
from local_collector.metrics import SystemMetrics


# ------------------------------------------------------------------
# Helper: build a test metric with configurable overrides.
# All defaults are SAFE (below every threshold).
# ------------------------------------------------------------------

def make_test_metric(**overrides) -> SystemMetrics:
    """Return a SystemMetrics with all values safely below thresholds."""
    defaults = dict(
        timestamp="2026-11-20T16:00:00+00:00",
        hostname="test-host",
        os_info="TestOS 1.0",
        cpu_percent=50.0,    # Safe: threshold is 85%
        ram_percent=60.0,    # Safe: threshold is 85%
        disk_percent=70.0,   # Safe: threshold is 90%
        net_bytes_sent=1000,
        net_bytes_recv=2000,
        net_upload_rate=100.0,
        net_download_rate=200.0,
        uptime_seconds=3600.0,
    )
    defaults.update(overrides)
    return SystemMetrics(**defaults)


# ------------------------------------------------------------------
# Shared fixtures
# ------------------------------------------------------------------

@pytest.fixture
def storage():
    return Storage(db_path=":memory:")


@pytest.fixture
def monitor(storage):
    return AlertMonitor(storage)


# ------------------------------------------------------------------
# Tests: Threshold alert triggering
# ------------------------------------------------------------------

class TestThresholdAlerts:
    """Verify that alerts fire exactly when thresholds are crossed."""

    def test_cpu_alert_fires_above_85_percent(self, monitor):
        """CPU at 90% must create a CPU alert."""
        alerts = monitor.check(make_test_metric(cpu_percent=90.0))
        cpu_alerts = [a for a in alerts if a["metric_name"] == "cpu"]
        assert len(cpu_alerts) == 1
        assert cpu_alerts[0]["value"] == 90.0

    def test_cpu_no_alert_at_exactly_85_percent(self, monitor):
        """CPU at exactly 85% must NOT trigger an alert (threshold is strictly above 85)."""
        alerts = monitor.check(make_test_metric(cpu_percent=85.0))
        cpu_alerts = [a for a in alerts if a["metric_name"] == "cpu"]
        assert len(cpu_alerts) == 0

    def test_cpu_no_alert_below_threshold(self, monitor):
        """CPU at 70% must not create any alert."""
        alerts = monitor.check(make_test_metric(cpu_percent=70.0))
        cpu_alerts = [a for a in alerts if a["metric_name"] == "cpu"]
        assert len(cpu_alerts) == 0

    def test_ram_alert_fires_above_85_percent(self, monitor):
        """RAM at 90% must create a RAM alert."""
        alerts = monitor.check(make_test_metric(ram_percent=90.0))
        ram_alerts = [a for a in alerts if a["metric_name"] == "ram"]
        assert len(ram_alerts) == 1

    def test_ram_no_alert_at_exactly_85_percent(self, monitor):
        """RAM at exactly 85% must NOT trigger an alert."""
        alerts = monitor.check(make_test_metric(ram_percent=85.0))
        ram_alerts = [a for a in alerts if a["metric_name"] == "ram"]
        assert len(ram_alerts) == 0

    def test_disk_alert_fires_above_90_percent(self, monitor):
        """Disk at 95% must create a disk alert."""
        alerts = monitor.check(make_test_metric(disk_percent=95.0))
        disk_alerts = [a for a in alerts if a["metric_name"] == "disk"]
        assert len(disk_alerts) == 1

    def test_disk_no_alert_at_exactly_90_percent(self, monitor):
        """Disk at exactly 90% must NOT trigger an alert."""
        alerts = monitor.check(make_test_metric(disk_percent=90.0))
        disk_alerts = [a for a in alerts if a["metric_name"] == "disk"]
        assert len(disk_alerts) == 0

    def test_no_alerts_when_all_metrics_safe(self, monitor):
        """No alerts should fire when all metrics are within safe limits."""
        alerts = monitor.check(make_test_metric())  # All defaults are safe
        assert alerts == []

    def test_all_three_alerts_fire_simultaneously(self, monitor):
        """CPU, RAM, and disk all breaching at once must produce 3 alerts."""
        metric = make_test_metric(cpu_percent=90.0, ram_percent=90.0, disk_percent=95.0)
        alerts = monitor.check(metric)
        assert len(alerts) == 3
        names = {a["metric_name"] for a in alerts}
        assert names == {"cpu", "ram", "disk"}

    def test_alert_records_correct_threshold(self, monitor):
        """The alert's threshold field must match THRESHOLDS['cpu']."""
        alerts = monitor.check(make_test_metric(cpu_percent=90.0))
        assert alerts[0]["threshold"] == THRESHOLDS["cpu"]

    def test_alert_message_contains_metric_name_uppercase(self, monitor):
        """Alert message must contain the metric name in uppercase (e.g. 'CPU')."""
        alerts = monitor.check(make_test_metric(cpu_percent=92.5))
        assert "CPU" in alerts[0]["message"]

    def test_alert_message_contains_actual_value(self, monitor):
        """Alert message must contain the actual metric value."""
        alerts = monitor.check(make_test_metric(cpu_percent=92.5))
        assert "92.5" in alerts[0]["message"]


# ------------------------------------------------------------------
# Tests: Alert deduplication
# ------------------------------------------------------------------

class TestAlertDeduplication:
    """Verify that the deduplication logic prevents repeated alerts."""

    def test_second_high_cpu_reading_suppressed(self, monitor, storage):
        """
        Two consecutive high CPU readings must produce only ONE alert.
        The second check must be suppressed because an open alert exists.
        """
        high_cpu = make_test_metric(cpu_percent=90.0)
        first_alerts = monitor.check(high_cpu)
        second_alerts = monitor.check(high_cpu)

        assert len(first_alerts) == 1   # First check: alert created
        assert len(second_alerts) == 0  # Second check: suppressed

        # Confirm the database holds exactly 1 CPU alert
        all_in_db = storage.get_recent_alerts(limit=20)
        cpu_in_db = [a for a in all_in_db if a["metric_name"] == "cpu"]
        assert len(cpu_in_db) == 1

    def test_alert_resolved_when_metric_recovers(self, monitor, storage):
        """When CPU drops below threshold, the open alert must be resolved."""
        monitor.check(make_test_metric(cpu_percent=90.0))  # Create alert
        monitor.check(make_test_metric(cpu_percent=70.0))  # Should resolve it

        all_in_db = storage.get_recent_alerts(limit=20)
        cpu_in_db = [a for a in all_in_db if a["metric_name"] == "cpu"]
        assert len(cpu_in_db) == 1
        assert cpu_in_db[0]["resolved"] == 1  # 1 = resolved in SQLite

    def test_new_alert_fires_after_resolution(self, monitor, storage):
        """After an alert is resolved, a new spike must create a new alert."""
        monitor.check(make_test_metric(cpu_percent=90.0))  # Alert 1 created
        monitor.check(make_test_metric(cpu_percent=70.0))  # Alert 1 resolved
        new = monitor.check(make_test_metric(cpu_percent=92.0))  # Alert 2 must fire

        assert len(new) == 1  # New alert created

        all_in_db = storage.get_recent_alerts(limit=20)
        cpu_in_db = [a for a in all_in_db if a["metric_name"] == "cpu"]
        assert len(cpu_in_db) == 2  # Two distinct alerts in DB

    def test_ten_consecutive_high_readings_produce_one_alert(self, monitor, storage):
        """10 continuous high CPU readings must still produce only 1 alert."""
        for _ in range(10):
            monitor.check(make_test_metric(cpu_percent=95.0))

        all_in_db = storage.get_recent_alerts(limit=20)
        cpu_in_db = [a for a in all_in_db if a["metric_name"] == "cpu"]
        assert len(cpu_in_db) == 1

    def test_cpu_dedup_does_not_affect_ram_alerts(self, monitor, storage):
        """An open CPU alert must not suppress a RAM alert."""
        monitor.check(make_test_metric(cpu_percent=90.0))  # Open CPU alert
        alerts = monitor.check(make_test_metric(cpu_percent=90.0, ram_percent=90.0))

        # CPU is suppressed (ongoing), RAM is new
        ram_new = [a for a in alerts if a["metric_name"] == "ram"]
        cpu_new = [a for a in alerts if a["metric_name"] == "cpu"]
        assert len(ram_new) == 1
        assert len(cpu_new) == 0
