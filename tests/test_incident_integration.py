"""
AlgoSafe — tests/test_incident_integration.py
Integration tests for Collector + Event Correlation Engine (Stage 2).
Guarantees:
  - Uses isolated in-memory (:memory:) SQLite storage.
  - Zero modifications to production database (data/algosafe.db).
  - Verifies fail-safe isolation, threshold alert preservation, and zero network calls.
"""

import socket
import pytest
from unittest.mock import MagicMock

from local_collector.collector import Collector
from local_collector.metrics import SystemMetrics
from local_collector.storage import Storage
from event_correlation import EventCorrelationEngine, IncidentCorrelatorConfig


def make_clean_metric(cpu=15.0, ram=50.0, disk=45.0, up=10000.0, down=40000.0, ts="2026-11-21T02:00:00Z"):
    return SystemMetrics(
        timestamp=ts,
        hostname="test-host",
        os_info="Linux-Test",
        cpu_percent=cpu,
        ram_percent=ram,
        disk_percent=disk,
        net_bytes_sent=1000,
        net_bytes_recv=2000,
        net_upload_rate=up,
        net_download_rate=down,
        uptime_seconds=3600.0,
    )


def test_collector_run_once_integrates_incident_correlation():
    """Collector.run_once() executes correlation and saves incident to SQLite when threshold triggers."""
    collector = Collector(
        db_path=":memory:",
        enable_privacy_gateway=True,
        enable_anomaly_detector=False,  # Test threshold alert correlation directly
        enable_event_correlation=True,
    )
    storage = collector.storage

    # Synthetic spike that triggers CPU threshold alert (> 85%)
    spike_metric = make_clean_metric(cpu=88.0, ts="2026-11-21T02:05:00Z")
    collector.metrics_collector.collect = MagicMock(return_value=spike_metric)

    res = collector.run_once()

    assert res["metric_id"] is not None
    assert len(res["new_alerts"]) == 1
    assert res["new_alerts"][0]["metric_name"] == "cpu"
    assert res["incident_result"] is not None
    assert res["incident_result"]["active_incident"] is not None
    assert res["incident_result"]["active_incident"]["likely_cause"] == "CPU_SATURATION_COMPUTE"

    # Verify incident persisted in SQLite
    incidents = storage.get_incidents()
    assert len(incidents) == 1
    assert incidents[0]["likely_cause"] == "CPU_SATURATION_COMPUTE"
    assert incidents[0]["status"] == "open"


def test_collector_fails_safe_when_correlation_engine_crashes():
    """If correlation engine crashes, Collector.run_once() completes without crashing."""
    collector = Collector(
        db_path=":memory:",
        enable_privacy_gateway=True,
        enable_anomaly_detector=False,
        enable_event_correlation=True,
    )
    storage = collector.storage

    # Force correlation engine to throw an unexpected exception
    mock_engine = MagicMock()
    mock_engine.process_cycle.side_effect = RuntimeError("Simulated crash in RCA engine")
    collector.event_correlation_engine = mock_engine

    clean_metric = make_clean_metric(cpu=20.0)
    collector.metrics_collector.collect = MagicMock(return_value=clean_metric)

    # Must NOT raise RuntimeError!
    res = collector.run_once()

    assert res["metric_id"] is not None
    assert res["incident_result"] is None
    # Metrics table still receives the record
    recent = storage.get_recent_metrics()
    assert len(recent) == 1
    assert recent[0]["cpu_percent"] == 20.0


def test_zero_network_connections_during_collector_cycle():
    """Event correlation engine does NOT open any network sockets during collection loop."""
    collector = Collector(
        db_path=":memory:",
        enable_privacy_gateway=True,
        enable_anomaly_detector=False,
        enable_event_correlation=True,
    )

    spike_metric = make_clean_metric(cpu=88.0, up=50000000.0)
    collector.metrics_collector.collect = MagicMock(return_value=spike_metric)

    original_socket = socket.socket
    socket_calls = []

    def mock_socket(*args, **kwargs):
        socket_calls.append((args, kwargs))
        raise RuntimeError("Network socket creation is strictly forbidden in local collector!")

    socket.socket = mock_socket
    try:
        res = collector.run_once()
        assert len(socket_calls) == 0
        assert res["metric_id"] is not None
    finally:
        socket.socket = original_socket
