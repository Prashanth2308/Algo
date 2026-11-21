"""
AlgoSafe — tests/test_metrics.py
Tests for system metric collection (metrics.py).

Covers:
  - All 10 required fields are present.
  - Values are in valid ranges (CPU/RAM/Disk: 0–100).
  - Timestamp is UTC ISO 8601 format.
  - Network rates are 0.0 on first call, non-negative on second.
  - Errors from psutil are wrapped in a clear RuntimeError.
  - Hostname and OS info are non-empty strings.
"""

import pytest
from unittest.mock import patch
from datetime import datetime, timezone

from local_collector.metrics import MetricsCollector, SystemMetrics


class TestMetricsDataTypes:
    """All returned fields must have the correct Python types."""

    def setup_method(self):
        self.collector = MetricsCollector()

    def test_collect_returns_system_metrics_instance(self):
        """collect() must return a SystemMetrics dataclass, not a plain dict."""
        result = self.collector.collect()
        assert isinstance(result, SystemMetrics), (
            "Expected a SystemMetrics instance but got: " + type(result).__name__
        )

    def test_cpu_percent_is_float(self):
        result = self.collector.collect()
        assert isinstance(result.cpu_percent, float)

    def test_ram_percent_is_float(self):
        result = self.collector.collect()
        assert isinstance(result.ram_percent, float)

    def test_disk_percent_is_float(self):
        result = self.collector.collect()
        assert isinstance(result.disk_percent, float)

    def test_net_bytes_sent_is_int(self):
        result = self.collector.collect()
        assert isinstance(result.net_bytes_sent, int)

    def test_net_bytes_recv_is_int(self):
        result = self.collector.collect()
        assert isinstance(result.net_bytes_recv, int)


class TestMetricsFields:
    """All 10 required metric fields must be present and non-None."""

    def setup_method(self):
        self.collector = MetricsCollector()
        self.result = self.collector.collect()

    def test_field_timestamp_present(self):
        assert self.result.timestamp is not None

    def test_field_hostname_present(self):
        assert self.result.hostname is not None

    def test_field_os_info_present(self):
        assert self.result.os_info is not None

    def test_field_cpu_percent_present(self):
        assert self.result.cpu_percent is not None

    def test_field_ram_percent_present(self):
        assert self.result.ram_percent is not None

    def test_field_disk_percent_present(self):
        assert self.result.disk_percent is not None

    def test_field_net_bytes_sent_present(self):
        assert self.result.net_bytes_sent is not None

    def test_field_net_bytes_recv_present(self):
        assert self.result.net_bytes_recv is not None

    def test_field_net_upload_rate_present(self):
        assert self.result.net_upload_rate is not None

    def test_field_net_download_rate_present(self):
        assert self.result.net_download_rate is not None

    def test_field_uptime_seconds_present(self):
        assert self.result.uptime_seconds is not None


class TestMetricsValueRanges:
    """Metric values must be within physically meaningful ranges."""

    def setup_method(self):
        self.collector = MetricsCollector()

    def test_cpu_percent_in_range_0_to_100(self):
        result = self.collector.collect()
        assert 0.0 <= result.cpu_percent <= 100.0, (
            f"CPU percent out of range: {result.cpu_percent}"
        )

    def test_ram_percent_in_range_0_to_100(self):
        result = self.collector.collect()
        assert 0.0 <= result.ram_percent <= 100.0, (
            f"RAM percent out of range: {result.ram_percent}"
        )

    def test_disk_percent_in_range_0_to_100(self):
        result = self.collector.collect()
        assert 0.0 <= result.disk_percent <= 100.0, (
            f"Disk percent out of range: {result.disk_percent}"
        )

    def test_net_bytes_sent_non_negative(self):
        result = self.collector.collect()
        assert result.net_bytes_sent >= 0

    def test_net_bytes_recv_non_negative(self):
        result = self.collector.collect()
        assert result.net_bytes_recv >= 0

    def test_uptime_seconds_is_positive(self):
        """System must have been running for at least 1 second."""
        result = self.collector.collect()
        assert result.uptime_seconds > 0, (
            f"Uptime should be positive but got: {result.uptime_seconds}"
        )


class TestTimestamp:
    """Timestamp must be UTC and in ISO 8601 format."""

    def setup_method(self):
        self.collector = MetricsCollector()

    def test_timestamp_is_valid_iso_8601(self):
        """Timestamp must parse as a valid ISO 8601 datetime."""
        result = self.collector.collect()
        # This raises ValueError if the format is wrong
        parsed = datetime.fromisoformat(result.timestamp)
        assert parsed is not None

    def test_timestamp_has_timezone_info(self):
        """Timestamp must include timezone info (UTC)."""
        result = self.collector.collect()
        parsed = datetime.fromisoformat(result.timestamp)
        assert parsed.tzinfo is not None, "Timestamp missing timezone info"

    def test_timestamp_is_string(self):
        result = self.collector.collect()
        assert isinstance(result.timestamp, str)


class TestNetworkRates:
    """Network rate calculation logic."""

    def test_upload_rate_zero_on_first_call(self):
        """
        On the very first collection, there's no previous reading,
        so upload rate must be 0.0.
        """
        fresh_collector = MetricsCollector()
        result = fresh_collector.collect()
        assert result.net_upload_rate == 0.0

    def test_download_rate_zero_on_first_call(self):
        """Download rate must also be 0.0 on the first call."""
        fresh_collector = MetricsCollector()
        result = fresh_collector.collect()
        assert result.net_download_rate == 0.0

    def test_rates_non_negative_on_second_call(self):
        """After a second collection, rates should be >= 0."""
        collector = MetricsCollector()
        collector.collect()           # First call: initialises counters
        result = collector.collect()  # Second call: calculates rates
        assert result.net_upload_rate >= 0.0
        assert result.net_download_rate >= 0.0


class TestStringFields:
    """Hostname and OS info must be non-empty strings."""

    def setup_method(self):
        self.collector = MetricsCollector()

    def test_hostname_is_non_empty_string(self):
        result = self.collector.collect()
        assert isinstance(result.hostname, str)
        assert len(result.hostname) > 0

    def test_os_info_is_non_empty_string(self):
        result = self.collector.collect()
        assert isinstance(result.os_info, str)
        assert len(result.os_info) > 0


class TestErrorHandling:
    """Errors from psutil must be caught and re-raised as RuntimeError."""

    def test_psutil_error_raises_runtime_error(self):
        """
        If psutil.cpu_percent raises an OSError (e.g. hardware failure),
        collect() must raise a RuntimeError with 'AlgoSafe' in the message,
        NOT let the raw OSError propagate.
        """
        collector = MetricsCollector()
        with patch("psutil.cpu_percent", side_effect=OSError("mock hardware failure")):
            with pytest.raises(RuntimeError, match="AlgoSafe: Failed to collect metrics"):
                collector.collect()

    def test_error_message_contains_original_cause(self):
        """The RuntimeError message should include the underlying error cause."""
        collector = MetricsCollector()
        with patch("psutil.cpu_percent", side_effect=OSError("disk read error")):
            with pytest.raises(RuntimeError, match="disk read error"):
                collector.collect()
