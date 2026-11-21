"""
AlgoSafe — tests/test_event_correlation.py
Comprehensive isolated unit tests for Phase 4C: Root-Cause Analysis & Event Correlation.
Guarantees:
  - Uses isolated in-memory (:memory:) SQLite databases exclusively.
  - Zero modifications to production database (data/algosafe.db).
  - Tests all 15 core design and safety requirements.
"""

import json
from datetime import datetime, timezone, timedelta
import pytest

from local_collector.storage import Storage
from event_correlation.models import NormalizedEvent, Incident
from event_correlation.normalizer import EventNormalizer, compute_event_id
from event_correlation.confidence import HeuristicConfidenceCalculator
from event_correlation.rules import RCARuleEvaluator
from event_correlation.engine import EventCorrelationEngine, IncidentCorrelatorConfig


@pytest.fixture
def mem_storage():
    """Isolated in-memory SQLite storage."""
    return Storage(db_path=":memory:")


# =============================================================================
# 1. Event Normalization & Full SHA-256 ID Generation
# =============================================================================

def test_event_normalization_full_sha256(mem_storage):
    """EventNormalizer generates full 64-char SHA-256 event_id and preserves T_event."""
    alert = {
        "metric_name": "cpu",
        "value": 78.5,
        "threshold": 70.0,
        "timestamp": "2026-11-21T01:00:00+00:00",
        "message": "CPU threshold crossed",
    }
    ne = EventNormalizer.normalize_threshold_alert(alert)
    assert ne is not None
    assert len(ne.event_id) == 64  # Full SHA-256
    assert ne.metric_name == "cpu"
    assert ne.timestamp == "2026-11-21T01:00:00+00:00"
    assert ne.severity == "medium"

    # Deterministic matching
    expected_id = compute_event_id("threshold_alert", "cpu", "2026-11-21T01:00:00+00:00", 78.5)
    assert ne.event_id == expected_id


# =============================================================================
# 2. Out-of-Order Early Event Chronological Sorting
# =============================================================================

def test_out_of_order_early_event_chronological_sorting(mem_storage):
    """Events arriving out of order expand incident start timestamp and are sorted."""
    engine = EventCorrelationEngine(storage=mem_storage)
    t0 = datetime(2026, 11, 21, 1, 0, 20, tzinfo=timezone.utc)
    t_early = datetime(2026, 11, 21, 1, 0, 5, tzinfo=timezone.utc)

    # 1. First event at T=20s
    engine.process_cycle(
        new_alerts=[{"metric_name": "cpu", "value": 75.0, "threshold": 70.0, "timestamp": t0.isoformat()}]
    )
    inc = engine.active_incident
    assert inc is not None
    assert inc.timestamp == t0.isoformat()

    # 2. Early event arrives at T=5s (within 60s window)
    engine.process_cycle(
        new_alerts=[{"metric_name": "ram", "value": 75.0, "threshold": 70.0, "timestamp": t_early.isoformat()}]
    )
    assert inc.timestamp == t_early.isoformat()
    assert inc.last_seen == t0.isoformat()
    # Verify chronological order in signals
    assert inc.signals[0].timestamp == t_early.isoformat()
    assert inc.signals[1].timestamp == t0.isoformat()


# =============================================================================
# 3. Persistent Duplicate Suppression via processed_events
# =============================================================================

def test_persistent_duplicate_suppression(mem_storage):
    """Replayed events with identical event_id are rejected and do not inflate signals."""
    engine = EventCorrelationEngine(storage=mem_storage)
    ts = "2026-11-21T01:10:00+00:00"
    alert = {"metric_name": "cpu", "value": 82.0, "threshold": 70.0, "timestamp": ts}

    # Cycle 1: initial ingestion
    res1 = engine.process_cycle(new_alerts=[alert])
    assert len(engine.active_incident.signals) == 1

    # Cycle 2: identical event replayed
    res2 = engine.process_cycle(new_alerts=[alert])
    assert len(engine.active_incident.signals) == 1  # Unchanged!
    assert any(r["reason_code"] == "DUPLICATE_EVENT" for r in res2["rejections"])

    # Verify event recorded in SQLite processed_events table
    assert mem_storage.is_event_processed(engine.active_incident.signals[0].event_id)


# =============================================================================
# 4. Duplicate Replay Rejection After Incident Resolution
# =============================================================================

def test_duplicate_replay_after_incident_resolution(mem_storage):
    """Replaying an event after incident resolution does NOT create a new incident."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=2)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    ts = "2026-11-21T01:15:00+00:00"
    alert = {"metric_name": "cpu", "value": 80.0, "threshold": 70.0, "timestamp": ts}

    # Ingest alert
    engine.process_cycle(new_alerts=[alert])
    inc_id = engine.active_incident.id
    assert inc_id is not None

    # Resolve incident with 2 clean cycles
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert engine.active_incident is None
    resolved = mem_storage.get_incident_by_id(inc_id)
    assert resolved["status"] == "resolved"

    # Replay the original event after resolution
    res_replay = engine.process_cycle(new_alerts=[alert])
    assert engine.active_incident is None  # No new incident created!
    assert any(r["reason_code"] == "DUPLICATE_EVENT" for r in res_replay["rejections"])
    assert len(mem_storage.get_incidents(status="all")) == 1


# =============================================================================
# 5. Correlation-Window Closure Without False Resolution
# =============================================================================

def test_correlation_closure_without_false_resolution(mem_storage):
    """Closing a correlation window must set correlation_state='closed' while status remains 'open'."""
    config = IncidentCorrelatorConfig(inactivity_window_seconds=10)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    t0 = datetime(2026, 11, 21, 1, 20, 0, tzinfo=timezone.utc)

    # Ingest event
    engine.process_cycle(
        new_alerts=[{"metric_name": "cpu", "value": 85.0, "threshold": 70.0, "timestamp": t0.isoformat()}]
    )
    inc = engine.active_incident
    assert inc.correlation_state == "accumulating"
    assert inc.status == "open"

    # Force correlation window closure via method
    engine._close_active_correlation("TEST_TIMEOUT")
    assert inc.correlation_state == "closed"
    assert inc.status == "open"  # NEVER resolved by timeout!

    # Verify database state
    db_inc = mem_storage.get_incident_by_id(inc.id)
    assert db_inc["correlation_state"] == "closed"
    assert db_inc["status"] == "open"


# =============================================================================
# 6. Concurrent Unresolved Incidents & Independent Recovery
# =============================================================================

def test_concurrent_unresolved_incidents_independent_recovery(mem_storage):
    """Multiple unresolved incidents coexist and track recovery counters independently."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=3)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    t0 = datetime(2026, 11, 21, 1, 30, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 11, 21, 1, 32, 0, tzinfo=timezone.utc)

    # 1. Open Incident A (CPU)
    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 75.0, "threshold": 70.0, "timestamp": t0.isoformat()}])
    inc_a = engine.active_incident
    inc_a_id = inc_a.id
    engine._close_active_correlation("INACTIVITY_TEST")

    # 2. Open Incident B (Disk)
    engine.process_cycle(new_alerts=[{"metric_name": "disk", "value": 91.0, "threshold": 80.0, "timestamp": t1.isoformat()}])
    inc_b = engine.active_incident
    inc_b_id = inc_b.id

    assert inc_a_id != inc_b_id
    assert len(engine.open_incidents) == 2
    open_in_db = mem_storage.get_open_incidents()
    assert len(open_in_db) == 2

    # Advance clean recovery cycles
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert inc_a.recovery_clean_cycles == 2
    assert inc_b.recovery_clean_cycles == 2

    # 3rd clean cycle resolves both
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert len(engine.open_incidents) == 0
    assert mem_storage.get_incident_by_id(inc_a_id)["status"] == "resolved"
    assert mem_storage.get_incident_by_id(inc_b_id)["status"] == "resolved"


# =============================================================================
# 7. Sliding-Window Anti-Chaining (Max Duration Cap & Split)
# =============================================================================

def test_sliding_window_max_duration_split(mem_storage):
    """Events past max_incident_duration_seconds force a correlation split and link split_from_id."""
    config = IncidentCorrelatorConfig(inactivity_window_seconds=60, max_incident_duration_seconds=100)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    base_t = datetime(2026, 11, 21, 1, 40, 0, tzinfo=timezone.utc)

    # Event 1 at T=0
    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 75.0, "threshold": 70.0, "timestamp": base_t.isoformat()}])
    first_id = engine.active_incident.id

    # Event 2 at T=50s (within 100s cap)
    t_50 = base_t + timedelta(seconds=50)
    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 76.0, "threshold": 70.0, "timestamp": t_50.isoformat()}])
    assert engine.active_incident.id == first_id

    # Event 3 at T=120s (exceeds 100s max duration cap)
    t_120 = base_t + timedelta(seconds=120)
    res_split = engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 77.0, "threshold": 70.0, "timestamp": t_120.isoformat()}])
    assert any("CORRELATION_SPLIT" in a for a in res_split["actions"])

    # New incident created and linked to first_id
    second_id = engine.active_incident.id
    assert second_id != first_id
    assert engine.active_incident.split_from_id == first_id


# =============================================================================
# 8. Late Events After Correlation Split (Closed Immutability)
# =============================================================================

def test_late_events_closed_incident_immutability(mem_storage):
    """Late events arriving for a closed window do not reopen or mutate the closed incident."""
    config = IncidentCorrelatorConfig(inactivity_window_seconds=30)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    t0 = datetime(2026, 11, 21, 2, 0, 0, tzinfo=timezone.utc)

    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 75.0, "threshold": 70.0, "timestamp": t0.isoformat()}])
    inc1 = engine.active_incident
    inc1_id = inc1.id

    # Close correlation on inc1
    engine._close_active_correlation("TIMEOUT")
    assert inc1.correlation_state == "closed"

    # Late event arrives with timestamp belonging to inc1 window
    t_late = t0 + timedelta(seconds=10)
    late_alert = {"metric_name": "ram", "value": 75.0, "threshold": 70.0, "timestamp": t_late.isoformat()}
    engine.process_cycle(new_alerts=[late_alert])

    # Closed incident inc1 remains immutable (1 signal only)
    db_inc1 = mem_storage.get_incident_by_id(inc1_id)
    signals1 = json.loads(db_inc1["signals"])
    assert len(signals1) == 1
    assert db_inc1["correlation_state"] == "closed"


# =============================================================================
# 9. Valid Clean Telemetry Recovery
# =============================================================================

def test_valid_clean_telemetry_recovery(mem_storage):
    """Requires exactly N clean cycles to resolve."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=4)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    ts = "2026-11-21T02:10:00+00:00"

    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 78.0, "threshold": 70.0, "timestamp": ts}])
    inc = engine.active_incident
    assert inc.status == "open"

    # Cycles 1 to 3: remains open
    for i in range(1, 4):
        engine.process_cycle(is_clean_cycle=True, collector_online=True)
        assert inc.recovery_clean_cycles == i
        assert inc.status == "open"

    # Cycle 4: resolves
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert inc.status == "resolved"
    assert engine.active_incident is None


# =============================================================================
# 10. Missing Telemetry & Stale Collector Freezes Recovery
# =============================================================================

def test_missing_telemetry_or_stale_collector_freezes_recovery(mem_storage):
    """When collector is stale/offline or telemetry missing, recovery counter does NOT advance."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=3)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    ts = "2026-11-21T02:20:00+00:00"

    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 78.0, "threshold": 70.0, "timestamp": ts}])
    inc = engine.active_incident

    # Cycle 1: Clean
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert inc.recovery_clean_cycles == 1

    # Cycle 2: Collector stalled / offline
    engine.process_cycle(is_clean_cycle=False, collector_online=False)
    assert inc.recovery_clean_cycles == 1  # FROZEN! Stays 1

    # Cycle 3: Missing telemetry
    engine.process_cycle(is_clean_cycle=False, collector_online=True)
    assert inc.recovery_clean_cycles == 1  # FROZEN! Stays 1

    assert inc.status == "open"


# =============================================================================
# 11. Incident Recurrence Tracking
# =============================================================================

def test_incident_recurrence_tracking(mem_storage):
    """A new incident within 300s of prior resolution with same cause links predecessor_id."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=2, recurrence_window_seconds=300)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    t0 = datetime(2026, 11, 21, 2, 30, 0, tzinfo=timezone.utc)

    # 1. Open and resolve incident 1
    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 85.0, "threshold": 70.0, "timestamp": t0.isoformat()}])
    inc1_id = engine.active_incident.id
    t_clean1 = t0 + timedelta(seconds=5)
    t_clean2 = t0 + timedelta(seconds=10)
    engine.process_cycle(is_clean_cycle=True, collector_online=True, cycle_timestamp=t_clean1.isoformat())
    engine.process_cycle(is_clean_cycle=True, collector_online=True, cycle_timestamp=t_clean2.isoformat())
    assert engine.active_incident is None

    # 2. Recurrence 60 seconds later with same cause
    t_recur = t0 + timedelta(seconds=60)
    engine.process_cycle(new_alerts=[{"metric_name": "cpu", "value": 88.0, "threshold": 70.0, "timestamp": t_recur.isoformat()}])
    inc2 = engine.active_incident

    assert inc2.id != inc1_id
    assert inc2.is_recurrent is True or inc2.is_recurrent == 1
    assert inc2.predecessor_id == inc1_id


# =============================================================================
# 12. Heuristic Confidence: Dimensionality Anti-Inflation
# =============================================================================

def test_confidence_repeated_polling_does_not_inflate(mem_storage):
    """Repeated events on the same metric add ZERO dimensional confidence."""
    # Scenario A: Single metric (CPU) repeated 20 times
    signals_single = []
    base_t = datetime(2026, 11, 21, 2, 40, 0, tzinfo=timezone.utc)
    for i in range(20):
        ts = (base_t + timedelta(seconds=i * 2)).isoformat()
        signals_single.append(NormalizedEvent(
            event_id=f"cpu_ev_{i}",
            timestamp=ts,
            source_type="threshold_alert",
            metric_name="cpu",
            severity="medium",
            value=75.0,
            threshold_or_baseline=70.0,
            deviation_z=2.5,
        ))

    hypo_single = RCARuleEvaluator.evaluate(signals_single)
    conf_single = HeuristicConfidenceCalculator.calculate(hypo_single, signals_single)

    # Scenario B: Multi-metric independent convergence (CPU + Upload + AI Anomaly)
    signals_multi = [
        NormalizedEvent("ev_1", base_t.isoformat(), "threshold_alert", "cpu", "medium", 75.0, 70.0, 2.5),
        NormalizedEvent("ev_2", base_t.isoformat(), "metric_spike", "net_upload", "high", 50000000.0, 10000.0, 5.0),
        NormalizedEvent("ev_3", base_t.isoformat(), "ai_anomaly", "multi_variate", "high", 0.88, 0.50, None),
    ]
    hypo_multi = RCARuleEvaluator.evaluate(signals_multi)
    conf_multi = HeuristicConfidenceCalculator.calculate(hypo_multi, signals_multi)

    # Multi-dimensional convergence must score significantly higher than repeated single-metric polling
    assert conf_single <= 0.50
    assert conf_multi >= 0.70
    assert conf_multi > conf_single


# =============================================================================
# 13. Contradictory Signal Confidence Penalty
# =============================================================================

def test_contradictory_signal_confidence_penalty():
    """Contradictory telemetry severely penalizes heuristic confidence."""
    signals = [
        NormalizedEvent("ev_1", "2026-11-21T02:50:00Z", "threshold_alert", "cpu", "medium", 12.0, 70.0, -0.5),
    ]
    # Evaluate with hypothesis claiming CPU saturation
    hypo = RCARuleEvaluator.evaluate(signals)
    hypo.matched_rule = "CPU_SATURATION_COMPUTE"

    conf = HeuristicConfidenceCalculator.calculate(hypo, signals)
    assert conf <= 0.20  # Penalized near floor (0.10)


# =============================================================================
# 14. Severity Boundary and Non-Escalation
# =============================================================================

def test_severity_boundary_two_high_do_not_escalate_to_critical(mem_storage):
    """Two HIGH signals must NOT automatically escalate to CRITICAL."""
    engine = EventCorrelationEngine(storage=mem_storage)
    ts = "2026-11-21T02:55:00Z"

    # Ingest two HIGH signals (Upload burst + AI High Anomaly)
    signals = [
        NormalizedEvent("ev_1", ts, "metric_spike", "net_upload", "high", 50000000.0, 10000.0, 4.2),
        NormalizedEvent("ev_2", ts, "ai_anomaly", "multi_variate", "high", 0.88, 0.50, None),
    ]

    sev = engine._compute_severity(signals)
    assert sev == "high"  # NOT critical!


# =============================================================================
# 15. Privacy & Secret Leakage Prevention
# =============================================================================

def test_privacy_and_secret_leakage_prevention(mem_storage):
    """Incident evidence and summaries strictly strip non-telemetry fields and secrets."""
    engine = EventCorrelationEngine(storage=mem_storage)
    ts = "2026-11-21T03:00:00Z"

    # Simulate alert containing unauthorized secret keys and arbitrary command line
    malicious_alert = {
        "metric_name": "cpu",
        "value": 75.0,
        "threshold": 70.0,
        "timestamp": ts,
        "message": "CPU alert with secret password=supersecret and auth_token=ghp_1234567890",
        "extra_secret_field": "confidential_internal_ip_192.168.1.50",
    }

    engine.process_cycle(new_alerts=[malicious_alert])
    inc = engine.active_incident
    assert inc is not None

    # Check stored JSON in database
    db_inc = mem_storage.get_incident_by_id(inc.id)
    raw_signals_str = db_inc["signals"]
    raw_evidence_str = db_inc["evidence"]

    assert "supersecret" not in raw_signals_str
    assert "ghp_1234567890" not in raw_signals_str
    assert "confidential_internal_ip" not in raw_signals_str
    assert "extra_secret_field" not in raw_signals_str

    assert "supersecret" not in raw_evidence_str
    assert "ghp_1234567890" not in raw_evidence_str


# =============================================================================
# 16. Recovery Counter Reset, Unresolved Alert, & Restart Invariants
# =============================================================================

def test_unhealthy_cycle_resets_recovery_counter(mem_storage):
    """An unhealthy cycle (alert or anomaly) resets consecutive recovery clean cycles to 0."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=6)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    ts0 = datetime(2026, 11, 21, 3, 0, 0, tzinfo=timezone.utc)

    # 1. Open incident
    engine.process_cycle(
        new_alerts=[{"metric_name": "cpu", "value": 88.0, "threshold": 70.0, "timestamp": ts0.isoformat()}],
        cycle_timestamp=ts0.isoformat(),
    )
    inc = engine.active_incident
    assert inc.recovery_clean_cycles == 0

    # 2. Advance 3 clean cycles -> reaches 3/6
    for i in range(1, 4):
        t = ts0 + timedelta(seconds=i * 5)
        engine.process_cycle(is_clean_cycle=True, collector_online=True, cycle_timestamp=t.isoformat())
    assert inc.recovery_clean_cycles == 3
    db_inc = mem_storage.get_incident_by_id(inc.id)
    assert db_inc["recovery_clean_cycles"] == 3

    # 3. Unhealthy cycle with new alert -> resets counter to 0 in memory and storage
    t_unhealthy = ts0 + timedelta(seconds=20)
    engine.process_cycle(
        new_alerts=[{"metric_name": "cpu", "value": 89.0, "threshold": 70.0, "timestamp": t_unhealthy.isoformat()}],
        is_clean_cycle=False,
        collector_online=True,
        cycle_timestamp=t_unhealthy.isoformat(),
    )
    assert inc.recovery_clean_cycles == 0
    db_inc = mem_storage.get_incident_by_id(inc.id)
    assert db_inc["recovery_clean_cycles"] == 0
    assert db_inc["status"] == "open"


def test_unresolved_alert_in_storage_prevents_recovery(mem_storage):
    """An unresolved threshold alert in storage prevents clean cycle advancement and resets counter."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=6)
    engine = EventCorrelationEngine(storage=mem_storage, config=config)
    ts0 = datetime(2026, 11, 21, 3, 10, 0, tzinfo=timezone.utc)

    # Open incident and simulate 2 clean cycles
    engine.process_cycle(
        new_alerts=[{"metric_name": "ram", "value": 90.0, "threshold": 80.0, "timestamp": ts0.isoformat()}],
        cycle_timestamp=ts0.isoformat(),
    )
    inc = engine.active_incident
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert inc.recovery_clean_cycles == 2

    # Now simulate an ongoing open alert in storage (e.g. CPU > 85%)
    mem_storage.save_alert(
        timestamp=ts0.isoformat(),
        metric_name="cpu",
        value=89.0,
        threshold=85.0,
        message="CPU threshold alert",
    )

    # Clean cycle attempt while alert is still open in storage -> must reset or freeze, not advance
    engine.process_cycle(is_clean_cycle=True, collector_online=True)
    assert inc.recovery_clean_cycles == 0  # Alert ongoing -> cannot recover


def test_recovery_progress_survives_backend_restart(mem_storage):
    """Recovery progress and open incidents are hydrated from storage upon engine restart."""
    config = IncidentCorrelatorConfig(recovery_clean_cycles=6)
    engine1 = EventCorrelationEngine(storage=mem_storage, config=config)
    ts0 = datetime(2026, 11, 21, 3, 20, 0, tzinfo=timezone.utc)

    # 1. Open incident and accumulate 4 clean cycles
    engine1.process_cycle(
        new_alerts=[{"metric_name": "cpu", "value": 90.0, "threshold": 70.0, "timestamp": ts0.isoformat()}],
        cycle_timestamp=ts0.isoformat(),
    )
    inc_id = engine1.active_incident.id
    for _ in range(4):
        engine1.process_cycle(is_clean_cycle=True, collector_online=True)
    assert engine1.open_incidents[inc_id].recovery_clean_cycles == 4

    # 2. Simulate restart: instantiate brand new engine pointing to same storage
    engine2 = EventCorrelationEngine(storage=mem_storage, config=config)
    assert inc_id in engine2.open_incidents
    reconstituted = engine2.open_incidents[inc_id]
    assert reconstituted.recovery_clean_cycles == 4
    assert reconstituted.status == "open"

    # 3. 5th clean cycle advances from 4 to 5
    engine2.process_cycle(is_clean_cycle=True, collector_online=True)
    assert reconstituted.recovery_clean_cycles == 5

    # 4. 6th clean cycle resolves the incident
    engine2.process_cycle(is_clean_cycle=True, collector_online=True)
    assert reconstituted.status == "resolved"
    assert mem_storage.get_incident_by_id(inc_id)["status"] == "resolved"

