"""
AlgoSafe — event_correlation/engine.py
Core Event Correlation & Root-Cause Analysis coordinator.
Manages dual-window correlation, independent incident recovery, recurrence,
out-of-order event ordering, and persistent deduplication.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Set, Tuple

from event_correlation.models import (
    NormalizedEvent,
    EvidenceFactor,
    RCAHypothesis,
    Incident,
    EventRejection,
)
from event_correlation.normalizer import EventNormalizer
from event_correlation.deduplicator import EventDeduplicator
from event_correlation.rules import RCARuleEvaluator
from event_correlation.confidence import HeuristicConfidenceCalculator

logger = logging.getLogger("algosafe.event_correlation")


@dataclass(frozen=True)
class IncidentCorrelatorConfig:
    """
    Configuration parameters for the correlation and RCA engine.
    """
    inactivity_window_seconds: int = 60      # Max gap between events in an accumulating incident
    max_incident_duration_seconds: int = 1800 # 30 min hard cap on a single correlation window
    recovery_clean_cycles: int = 6          # Consecutive verified clean cycles to resolve (30s)
    recurrence_window_seconds: int = 300    # 5 min window to link recurrent incident after resolution
    retention_hours_processed_events: int = 24 # Rolling retention for event deduplication


class EventCorrelationEngine:
    """
    Coordinates event normalization, deduplication, time-window grouping,
    RCA evaluation, and incident lifecycle management.
    """

    def __init__(
        self,
        storage: Optional[Any] = None,
        config: Optional[IncidentCorrelatorConfig] = None,
    ):
        self.storage = storage
        self.config = config or IncidentCorrelatorConfig()
        self.deduplicator = EventDeduplicator(storage=self.storage)

        # Active accumulating incident (if any)
        self.active_incident: Optional[Incident] = None

        # Track all open incidents in memory (synced with storage)
        self.open_incidents: Dict[int, Incident] = {}

        # Last resolved incident tracker for recurrence linkage
        self.last_resolved_incident_id: Optional[int] = None
        self.last_resolved_time: Optional[datetime] = None
        self.last_resolved_cause: Optional[str] = None

        # Rejection audit log (in-memory rolling buffer)
        self.rejections: List[EventRejection] = []

        # Hydrate open incidents from storage so recovery survives restarts
        self._hydrate_from_storage()

    def _row_to_incident(self, row: Dict[str, Any]) -> Optional[Incident]:
        """Convert a database row dictionary into an Incident object."""
        try:
            signals = []
            signals_raw = row.get("signals")
            if isinstance(signals_raw, str):
                try:
                    parsed = json.loads(signals_raw)
                    if isinstance(parsed, list):
                        for s in parsed:
                            if isinstance(s, dict):
                                signals.append(NormalizedEvent(**s))
                except Exception:
                    pass
            elif isinstance(signals_raw, list):
                for s in signals_raw:
                    if isinstance(s, NormalizedEvent):
                        signals.append(s)
                    elif isinstance(s, dict):
                        signals.append(NormalizedEvent(**s))

            evidence = []
            evidence_raw = row.get("evidence")
            if isinstance(evidence_raw, str):
                try:
                    parsed = json.loads(evidence_raw)
                    if isinstance(parsed, list):
                        for e in parsed:
                            if isinstance(e, dict):
                                evidence.append(EvidenceFactor(**e))
                except Exception:
                    pass
            elif isinstance(evidence_raw, list):
                for e in evidence_raw:
                    if isinstance(e, EvidenceFactor):
                        evidence.append(e)
                    elif isinstance(e, dict):
                        evidence.append(EvidenceFactor(**e))

            return Incident(
                id=row.get("id"),
                timestamp=row.get("timestamp", ""),
                last_seen=row.get("last_seen", ""),
                resolved_at=row.get("resolved_at"),
                status=row.get("status", "open"),
                correlation_state=row.get("correlation_state", "closed"),
                severity=row.get("severity", "low"),
                title=row.get("title", ""),
                summary=row.get("summary", ""),
                likely_cause=row.get("likely_cause", ""),
                confidence=float(row.get("confidence", 0.0)),
                root_cause_explanation=row.get("root_cause_explanation", ""),
                signals=signals,
                evidence=evidence,
                recovery_clean_cycles=int(row.get("recovery_clean_cycles", 0)),
                is_recurrent=int(bool(row.get("is_recurrent", 0))),
                predecessor_id=row.get("predecessor_id"),
                split_from_id=row.get("split_from_id"),
            )
        except Exception as e:
            logger.warning("Failed to reconstitute Incident from row %s: %s", row.get("id"), e)
            return None

    def _hydrate_from_storage(self):
        """
        Hydrate open incidents and last resolved incident from storage on initialization.
        Ensures recovery progress survives backend restarts.
        """
        if self.storage is None or not hasattr(self.storage, "get_open_incidents"):
            return

        try:
            open_rows = self.storage.get_open_incidents()
            for row in open_rows:
                inc = self._row_to_incident(row)
                if inc and inc.id:
                    self.open_incidents[inc.id] = inc
                    if inc.correlation_state == "accumulating":
                        self.active_incident = inc

            # Also restore last resolved incident for recurrence linking
            if hasattr(self.storage, "get_incidents"):
                resolved_rows = self.storage.get_incidents(status="resolved", limit=1)
                if resolved_rows:
                    last_res = resolved_rows[0]
                    self.last_resolved_incident_id = last_res.get("id")
                    if last_res.get("resolved_at"):
                        try:
                            self.last_resolved_time = datetime.fromisoformat(last_res["resolved_at"])
                        except Exception:
                            self.last_resolved_time = None
                    self.last_resolved_cause = last_res.get("likely_cause")
        except Exception as e:
            logger.warning("EventCorrelationEngine storage hydration failed safely: %s", e)

    def process_cycle(
        self,
        new_alerts: Optional[List[Dict[str, Any]]] = None,
        anomaly_result: Optional[Any] = None,
        metric_spikes: Optional[List[Dict[str, Any]]] = None,
        is_clean_cycle: bool = False,
        collector_online: bool = True,
        cycle_timestamp: Optional[str] = None,
        telemetry_missing: bool = False,
    ) -> Dict[str, Any]:
        """
        Process a single collection cycle:
          1. Normalize incoming signals.
          2. Deduplicate using persistent full SHA-256 event IDs.
          3. Group unique events into active incident or create new incident.
          4. Close correlation if window expired (without falsely resolving).
          5. Evaluate recovery counters for all open incidents on clean cycles.
          6. Persist changes atomically in SQLite.

        Returns:
            Dict containing active_incident, open_incident_count, rejections, and actions.
        """
        new_alerts = new_alerts or []
        metric_spikes = metric_spikes or []
        actions_taken = []

        # -------------------------------------------------------------
        # 1. Normalization
        # -------------------------------------------------------------
        normalized_candidates: List[NormalizedEvent] = []

        for alt in new_alerts:
            ne = EventNormalizer.normalize_threshold_alert(alt)
            if ne:
                normalized_candidates.append(ne)

        if anomaly_result:
            ai_events = EventNormalizer.normalize_ai_anomaly(anomaly_result)
            normalized_candidates.extend(ai_events)

        for spk in metric_spikes:
            ne = EventNormalizer.normalize_metric_spike(
                metric_name=spk.get("metric_name", ""),
                value=spk.get("value", 0.0),
                baseline_mean=spk.get("baseline_mean", 0.0),
                z_score=spk.get("z_score", 0.0),
                timestamp_iso=spk.get("timestamp", datetime.now(timezone.utc).isoformat()),
            )
            if ne:
                normalized_candidates.append(ne)

        # -------------------------------------------------------------
        # 2. Persistent Deduplication & Quarantining
        # -------------------------------------------------------------
        unique_events: List[NormalizedEvent] = []
        for ev in normalized_candidates:
            if self.deduplicator.is_duplicate(ev.event_id):
                rej = EventRejection(
                    event_id=ev.event_id,
                    reason_code="DUPLICATE_EVENT",
                    reason_message="Event ID was already processed or persisted.",
                    timestamp=ev.timestamp,
                )
                self.rejections.append(rej)
                continue
            unique_events.append(ev)

        # -------------------------------------------------------------
        # 3. Correlation & Incident Lifecycle Ingestion
        # -------------------------------------------------------------
        if unique_events:
            self._ingest_events(unique_events, actions_taken)

        # -------------------------------------------------------------
        # 4. Check Inactivity / Max-Duration Window Closure
        # -------------------------------------------------------------
        if self.active_incident and self.active_incident.correlation_state == "accumulating":
            if not unique_events:
                self._check_correlation_window_closure(actions_taken, cycle_timestamp)

        # -------------------------------------------------------------
        # 5. Recovery Counter Evaluation
        # -------------------------------------------------------------
        # Check storage for open threshold alerts if storage is available
        open_threshold_alerts = []
        if self.storage is not None and hasattr(self.storage, "get_open_alerts"):
            try:
                open_threshold_alerts = [
                    a for a in self.storage.get_open_alerts()
                    if a.get("metric_name") != "collector"
                ]
            except Exception:
                pass

        has_unhealthy_signal = (
            bool(normalized_candidates) or
            bool(new_alerts) or
            bool(metric_spikes) or
            bool(open_threshold_alerts) or
            (anomaly_result is not None and (
                getattr(anomaly_result, "is_anomaly", False) or
                getattr(anomaly_result, "anomaly_score", 0.0) >= 0.50
            ))
        )

        if not collector_online or telemetry_missing:
            # Collector offline/stale or missing telemetry: freeze all recovery counters
            logger.debug("Collector offline/stale or telemetry missing: freezing incident recovery counters.")
        elif is_clean_cycle and not normalized_candidates and not open_threshold_alerts:
            self._advance_recovery_counters(actions_taken, cycle_timestamp)
        elif has_unhealthy_signal:
            self._reset_recovery_counters(actions_taken)
        else:
            # Telemetry missing or inconclusive (not clean, but no active unhealthy signal): freeze
            logger.debug("Telemetry missing or inconclusive: freezing incident recovery counters.")

        return {
            "active_incident": self.active_incident.to_dict() if self.active_incident else None,
            "open_incident_count": len(self.open_incidents),
            "rejections": [r.__dict__ for r in self.rejections[-10:]],
            "actions": actions_taken,
        }

    def _ingest_events(self, events: List[NormalizedEvent], actions: List[str]):
        """
        Ingest unique events into the active incident or split/create a new incident.
        """
        # Sort events chronologically by T_event
        events_sorted = sorted(events, key=lambda e: datetime.fromisoformat(e.timestamp))

        for ev in events_sorted:
            ev_dt = datetime.fromisoformat(ev.timestamp)

            if self.active_incident is None or self.active_incident.correlation_state == "closed":
                # Create a fresh incident
                self._create_new_incident(ev, actions)
            else:
                # Active incident exists in 'accumulating' state
                start_dt = datetime.fromisoformat(self.active_incident.timestamp)
                last_dt = datetime.fromisoformat(self.active_incident.last_seen)

                # Check max duration cap
                duration_sec = abs((ev_dt - start_dt).total_seconds())
                if duration_sec > self.config.max_incident_duration_seconds:
                    # Forced split due to max duration timeout
                    self._close_active_correlation("MAX_DURATION_EXCEEDED")
                    actions.append("CORRELATION_SPLIT_MAX_DURATION")
                    self._create_new_incident(ev, actions, split_from_id=self.active_incident.id if self.active_incident else None)
                    continue

                # Check inactivity gap
                gap_sec = (ev_dt - last_dt).total_seconds()
                if gap_sec > self.config.inactivity_window_seconds:
                    # Inactivity gap exceeded: close active correlation window and create new incident
                    self._close_active_correlation("INACTIVITY_GAP_EXCEEDED")
                    actions.append("CORRELATION_SPLIT_INACTIVITY")
                    self._create_new_incident(ev, actions, split_from_id=self.active_incident.id if self.active_incident else None)
                    continue

                # Check out-of-order early arrival (event before start time)
                if ev_dt < start_dt:
                    early_gap = (start_dt - ev_dt).total_seconds()
                    if early_gap <= self.config.inactivity_window_seconds and (last_dt - ev_dt).total_seconds() <= self.config.max_incident_duration_seconds:
                        # Admissible early event: expand start timestamp
                        self.active_incident.timestamp = ev.timestamp
                    else:
                        # Too early / outside window: quarantine
                        rej = EventRejection(
                            event_id=ev.event_id,
                            reason_code="OUT_OF_ORDER_REJECTED",
                            reason_message="Event arrived too early to merge into accumulating incident.",
                            timestamp=ev.timestamp,
                        )
                        self.rejections.append(rej)
                        continue

                # Normal append to active accumulating incident
                self._append_event_to_active(ev, actions)

    def _create_new_incident(
        self,
        initial_event: NormalizedEvent,
        actions: List[str],
        split_from_id: Optional[int] = None,
    ):
        """
        Create a new incident and persist atomically with its initial event.
        """
        initial_signals = [initial_event]
        hypothesis = RCARuleEvaluator.evaluate(initial_signals)
        confidence = HeuristicConfidenceCalculator.calculate(hypothesis, initial_signals)
        severity = self._compute_severity(initial_signals)

        # Check recurrence
        is_recurrent = 0
        predecessor_id = None
        ev_dt = datetime.fromisoformat(initial_event.timestamp)

        if split_from_id is None and self.last_resolved_incident_id and self.last_resolved_time:
            time_since_resolved = abs((ev_dt - self.last_resolved_time).total_seconds())
            if (time_since_resolved <= self.config.recurrence_window_seconds and
                    self.last_resolved_cause == hypothesis.likely_cause):
                is_recurrent = 1
                predecessor_id = self.last_resolved_incident_id

        incident = Incident(
            id=None,
            timestamp=initial_event.timestamp,
            last_seen=initial_event.timestamp,
            resolved_at=None,
            status="open",
            correlation_state="accumulating",
            severity=severity,
            title=hypothesis.title,
            summary=hypothesis.observed_facts,
            likely_cause=hypothesis.likely_cause,
            confidence=confidence,
            root_cause_explanation=hypothesis.explanation,
            signals=initial_signals,
            evidence=hypothesis.evidence_factors,
            recovery_clean_cycles=0,
            is_recurrent=is_recurrent,
            predecessor_id=predecessor_id,
            split_from_id=split_from_id,
        )

        # Persist atomically in storage
        if self.storage is not None and hasattr(self.storage, "save_incident_atomic"):
            try:
                inc_data = {
                    "timestamp": incident.timestamp,
                    "last_seen": incident.last_seen,
                    "resolved_at": None,
                    "status": incident.status,
                    "correlation_state": incident.correlation_state,
                    "severity": incident.severity,
                    "title": incident.title,
                    "summary": incident.summary,
                    "likely_cause": incident.likely_cause,
                    "confidence": incident.confidence,
                    "root_cause_explanation": incident.root_cause_explanation,
                    "signals": json.dumps([s.to_dict() for s in incident.signals]),
                    "evidence": json.dumps([e.to_dict() for e in incident.evidence]),
                    "recovery_clean_cycles": 0,
                    "is_recurrent": incident.is_recurrent,
                    "predecessor_id": incident.predecessor_id,
                    "split_from_id": incident.split_from_id,
                }
                event_rows = [initial_event.to_dict()]
                inc_id = self.storage.save_incident_atomic(inc_data, event_rows)
                incident.id = inc_id
            except Exception as e:
                logger.error("Failed to save incident atomically: %s", e)
                # Assign temporary synthetic ID if storage failed
                incident.id = hash(initial_event.event_id) % 100000

        self.deduplicator.mark_processed(initial_event.event_id)
        self.active_incident = incident
        if incident.id:
            self.open_incidents[incident.id] = incident

        actions.append(f"INCIDENT_OPENED:{incident.likely_cause}")

    def _append_event_to_active(self, event: NormalizedEvent, actions: List[str]):
        """
        Append a unique event to the active incident and update RCA atomically.
        """
        assert self.active_incident is not None

        # Chronological insertion
        self.active_incident.signals.append(event)
        self.active_incident.signals.sort(key=lambda s: datetime.fromisoformat(s.timestamp))
        self.active_incident.last_seen = max(self.active_incident.last_seen, event.timestamp)

        # Reset clean recovery counter when new anomalous signal arrives
        self.active_incident.recovery_clean_cycles = 0

        # Re-evaluate RCA and confidence
        hypothesis = RCARuleEvaluator.evaluate(self.active_incident.signals)
        self.active_incident.likely_cause = hypothesis.likely_cause
        self.active_incident.title = hypothesis.title
        self.active_incident.summary = hypothesis.observed_facts
        self.active_incident.root_cause_explanation = hypothesis.explanation
        self.active_incident.evidence = hypothesis.evidence_factors
        self.active_incident.confidence = HeuristicConfidenceCalculator.calculate(
            hypothesis, self.active_incident.signals
        )
        self.active_incident.severity = self._compute_severity(self.active_incident.signals)

        # Persist update atomically
        if self.storage is not None and self.active_incident.id:
            try:
                update_data = {
                    "last_seen": self.active_incident.last_seen,
                    "severity": self.active_incident.severity,
                    "title": self.active_incident.title,
                    "summary": self.active_incident.summary,
                    "likely_cause": self.active_incident.likely_cause,
                    "confidence": self.active_incident.confidence,
                    "root_cause_explanation": self.active_incident.root_cause_explanation,
                    "signals": json.dumps([s.to_dict() for s in self.active_incident.signals]),
                    "evidence": json.dumps([e.to_dict() for e in self.active_incident.evidence]),
                    "recovery_clean_cycles": 0,
                }
                new_event_rows = [event.to_dict()]
                self.storage.update_incident_atomic(self.active_incident.id, update_data, new_event_rows)
            except Exception as e:
                logger.error("Failed to update incident atomically: %s", e)

        self.deduplicator.mark_processed(event.event_id)
        actions.append(f"INCIDENT_UPDATED:{self.active_incident.likely_cause}")

    def _check_correlation_window_closure(self, actions: List[str], cycle_timestamp: Optional[str] = None):
        """
        Check if inactivity gap or max duration requires closing correlation.
        NOTE: Closing correlation NEVER resolves an incident!
        Uses event time (cycle_timestamp) when provided, falling back to wall-clock time.
        """
        assert self.active_incident is not None
        if cycle_timestamp:
            try:
                ref_dt = datetime.fromisoformat(cycle_timestamp)
            except Exception:
                ref_dt = datetime.now(timezone.utc)
        else:
            ref_dt = datetime.now(timezone.utc)

        if ref_dt.tzinfo is None:
            ref_dt = ref_dt.replace(tzinfo=timezone.utc)

        last_dt = datetime.fromisoformat(self.active_incident.last_seen)
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=timezone.utc)

        gap_sec = (ref_dt - last_dt).total_seconds()
        if gap_sec > self.config.inactivity_window_seconds:
            self._close_active_correlation("INACTIVITY_GAP_EXCEEDED")
            actions.append("CORRELATION_CLOSED_INACTIVITY")

    def _close_active_correlation(self, reason: str):
        """
        Transition active incident correlation_state to 'closed'.
        Preserves status = 'open'.
        """
        if self.active_incident and self.active_incident.correlation_state == "accumulating":
            self.active_incident.correlation_state = "closed"
            if self.storage is not None and self.active_incident.id:
                try:
                    self.storage.close_incident_correlation(self.active_incident.id)
                except Exception as e:
                    logger.error("Failed to close correlation state in storage: %s", e)
            logger.info("Correlation window closed for Incident #%s (%s); incident remains OPEN.",
                        self.active_incident.id, reason)

    def _advance_recovery_counters(self, actions: List[str], cycle_timestamp: Optional[str] = None):
        """
        Increment independent recovery counters for all open incidents on clean cycles.
        Resolves an incident when it reaches recovery_clean_cycles (6).
        """
        now_iso = cycle_timestamp or datetime.now(timezone.utc).isoformat()
        resolved_ids = []

        for inc_id, incident in list(self.open_incidents.items()):
            incident.recovery_clean_cycles += 1

            # Persist updated recovery counter
            if self.storage is not None and inc_id:
                try:
                    self.storage.update_incident_recovery_counter(inc_id, incident.recovery_clean_cycles)
                except Exception:
                    pass

            # Check if incident reached resolution threshold
            if incident.recovery_clean_cycles >= self.config.recovery_clean_cycles:
                incident.status = "resolved"
                incident.correlation_state = "closed"
                incident.resolved_at = now_iso

                if self.storage is not None and inc_id:
                    try:
                        self.storage.resolve_incident(inc_id, now_iso)
                    except Exception as e:
                        logger.error("Failed to resolve incident in storage: %s", e)

                # Record for recurrence tracking using event-time resolved_at
                self.last_resolved_incident_id = inc_id
                self.last_resolved_time = datetime.fromisoformat(incident.resolved_at)
                self.last_resolved_cause = incident.likely_cause

                resolved_ids.append(inc_id)
                actions.append(f"INCIDENT_RESOLVED:{incident.likely_cause}")
                logger.info("Incident #%s resolved after %d clean cycles.", inc_id, incident.recovery_clean_cycles)

        for rid in resolved_ids:
            self.open_incidents.pop(rid, None)
            if self.active_incident and self.active_incident.id == rid:
                self.active_incident = None

    def _reset_recovery_counters(self, actions: List[str]):
        """
        Reset consecutive recovery counters for all open incidents on an unhealthy cycle.
        Persists reset to storage.
        """
        for inc_id, incident in list(self.open_incidents.items()):
            if incident.recovery_clean_cycles > 0:
                incident.recovery_clean_cycles = 0
                if self.storage is not None and inc_id:
                    try:
                        self.storage.update_incident_recovery_counter(inc_id, 0)
                    except Exception as e:
                        logger.error("Failed to reset recovery counter in storage: %s", e)
                actions.append(f"INCIDENT_RECOVERY_RESET:{inc_id}")
                logger.info("Incident #%s recovery counter reset to 0 due to unhealthy cycle.", inc_id)

    def _compute_severity(self, signals: List[NormalizedEvent]) -> str:
        """
        Enforce strict severity hierarchy: LOW -> MEDIUM -> HIGH -> CRITICAL.
        Two HIGH signals do NOT automatically become CRITICAL.
        """
        severities = [s.severity for s in signals]

        # 1. Any CRITICAL signal triggers CRITICAL
        if "critical" in severities:
            return "critical"

        # 2. Extreme multi-vector divergence (>= 3 distinct dimensions with z >= 4.0)
        extreme_dims = set()
        for s in signals:
            if s.deviation_z is not None and abs(s.deviation_z) >= 4.0:
                extreme_dims.add(s.metric_name)
        if len(extreme_dims) >= 3:
            return "critical"

        # 3. HIGH if any constituent signal is high or >= 2 distinct dimensions in medium
        if "high" in severities:
            return "high"

        medium_dims = {s.metric_name for s in signals if s.severity == "medium"}
        if len(medium_dims) >= 2:
            return "high"

        if "medium" in severities:
            return "medium"

        return "low"
