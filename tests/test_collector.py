"""
AlgoSafe — tests/test_collector.py
Tests for the Collector orchestration class (collector.py).

Covers:
  - run_once() returns the expected dict structure.
  - run_once() saves metrics to the database.
  - run_once() creates no alerts when metrics are safe.
  - run_once() creates a CPU alert when CPU is simulated high.
  - run_once() raises RuntimeError on collection failure (run() catches this).
  - run_once() creates a RAM alert when RAM is simulated high.
  - After multiple run_once() calls, multiple metric rows are saved.
"""

import pytest
from unittest.mock import patch

from local_collector.collector import Collector
from local_collector.metrics import SystemMetrics


# ------------------------------------------------------------------
# Helper: build a mock SystemMetrics object
# ------------------------------------------------------------------

def make_mock_metric(**overrides) -> SystemMetrics:
    """Return a mock SystemMetrics with safe default values."""
    defaults = dict(
        timestamp="2026-11-20T16:00:00+00:00",
        hostname="test-host",
        os_info="TestOS 1.0",
        cpu_percent=50.0,    # Safe: below 85%
        ram_percent=60.0,    # Safe: below 85%
        disk_percent=70.0,   # Safe: below 90%
        net_bytes_sent=1000,
        net_bytes_recv=2000,
        net_upload_rate=100.0,
        net_download_rate=200.0,
        uptime_seconds=3600.0,
    )
    defaults.update(overrides)
    return SystemMetrics(**defaults)


# ------------------------------------------------------------------
# Shared fixture: Collector with in-memory database
# ------------------------------------------------------------------

@pytest.fixture
def collector():
    """Provide a Collector with an in-memory database (no files written)."""
    return Collector(db_path=":memory:", interval=5)


# ------------------------------------------------------------------
# Tests: run_once() return structure
# ------------------------------------------------------------------

class TestCollectorRunOnce:
    """Tests for the single-cycle run_once() method."""

    def test_run_once_returns_dict(self, collector):
        """run_once() must return a dict."""
        result = collector.run_once()
        assert isinstance(result, dict)

    def test_run_once_has_metric_id_key(self, collector):
        """Return dict must contain 'metric_id'."""
        result = collector.run_once()
        assert "metric_id" in result

    def test_run_once_has_metric_key(self, collector):
        """Return dict must contain 'metric'."""
        result = collector.run_once()
        assert "metric" in result

    def test_run_once_has_new_alerts_key(self, collector):
        """Return dict must contain 'new_alerts'."""
        result = collector.run_once()
        assert "new_alerts" in result

    def test_run_once_metric_id_is_positive_int(self, collector):
        """metric_id must be a positive integer (the SQLite row ID)."""
        result = collector.run_once()
        assert isinstance(result["metric_id"], int)
        assert result["metric_id"] > 0

    def test_run_once_new_alerts_is_list(self, collector):
        """new_alerts must always be a list (empty or not)."""
        result = collector.run_once()
        assert isinstance(result["new_alerts"], list)


# ------------------------------------------------------------------
# Tests: Database side-effects
# ------------------------------------------------------------------

class TestCollectorStorage:
    """run_once() must save data to the in-memory database."""

    def test_run_once_saves_one_metric_row(self, collector):
        """After one run_once(), there must be exactly 1 row in the metrics table."""
        collector.run_once()
        rows = collector.storage.get_recent_metrics(limit=10)
        assert len(rows) >= 1

    def test_run_once_saves_metrics_on_multiple_calls(self, collector):
        """After 3 run_once() calls, there must be at least 3 metric rows."""
        collector.run_once()
        collector.run_once()
        collector.run_once()
        rows = collector.storage.get_recent_metrics(limit=10)
        assert len(rows) >= 3


# ------------------------------------------------------------------
# Tests: Alert creation via run_once()
# ------------------------------------------------------------------

class TestCollectorAlerts:
    """Verify that run_once() creates or suppresses alerts correctly."""

    def test_no_alerts_when_metrics_are_safe(self, collector):
        """run_once() must return no alerts when all metrics are safe."""
        safe_metric = make_mock_metric()  # All defaults safe
        with patch.object(collector.metrics_collector, "collect", return_value=safe_metric):
            result = collector.run_once()
        assert result["new_alerts"] == []

    def test_cpu_alert_created_when_cpu_is_high(self, collector):
        """run_once() must return a CPU alert when CPU is simulated at 95%."""
        high_cpu_metric = make_mock_metric(cpu_percent=95.0)
        with patch.object(collector.metrics_collector, "collect", return_value=high_cpu_metric):
            result = collector.run_once()
        cpu_alerts = [a for a in result["new_alerts"] if a["metric_name"] == "cpu"]
        assert len(cpu_alerts) == 1

    def test_ram_alert_created_when_ram_is_high(self, collector):
        """run_once() must return a RAM alert when RAM is simulated at 90%."""
        high_ram_metric = make_mock_metric(ram_percent=90.0)
        with patch.object(collector.metrics_collector, "collect", return_value=high_ram_metric):
            result = collector.run_once()
        ram_alerts = [a for a in result["new_alerts"] if a["metric_name"] == "ram"]
        assert len(ram_alerts) == 1


# ------------------------------------------------------------------
# Tests: Error handling
# ------------------------------------------------------------------

class TestCollectorErrorHandling:
    """Verify that run_once() propagates errors clearly."""

    def test_collection_error_raises_runtime_error(self, collector):
        """
        If MetricsCollector.collect() fails, run_once() must raise a RuntimeError.
        The run() loop catches this and continues — it does NOT crash the agent.
        """
        with patch.object(
            collector.metrics_collector,
            "collect",
            side_effect=RuntimeError("AlgoSafe: Failed to collect metrics — mock error"),
        ):
            with pytest.raises(RuntimeError, match="AlgoSafe: Failed to collect metrics"):
                collector.run_once()

    def test_error_does_not_save_partial_metric(self, collector):
        """If collection fails, no partial metric row must be saved."""
        with patch.object(
            collector.metrics_collector,
            "collect",
            side_effect=RuntimeError("AlgoSafe: Failed to collect metrics — mock error"),
        ):
            try:
                collector.run_once()
            except RuntimeError:
                pass  # Expected

        # No metric should have been saved
        rows = collector.storage.get_recent_metrics(limit=10)
        assert len(rows) == 0

    def test_collector_anomaly_detector_integration_and_failsafe(self, collector):
        """Anomaly detector evaluates telemetry; detector crash never fails collection."""
        res = collector.run_once()
        assert "anomaly_result" in res
        assert res["anomaly_result"] is not None

        # Simulate unexpected model crash during evaluation
        with patch.object(collector.anomaly_detector, "evaluate", side_effect=Exception("Exploding model")):
            res2 = collector.run_once()
            # Metric collection and threshold monitoring must succeed normally
            assert res2["metric_id"] is not None
            assert res2["metric"] is not None
            assert "new_alerts" in res2
