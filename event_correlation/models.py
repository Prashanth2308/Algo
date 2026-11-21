"""
AlgoSafe — event_correlation/models.py
Data structures for normalized signals, RCA hypotheses, and incident lifecycles.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any


@dataclass(frozen=True)
class NormalizedEvent:
    """
    Standardized representation of a single telemetry signal.
    """
    event_id: str                      # Full 64-char SHA-256 hash
    timestamp: str                     # UTC ISO 8601 (T_event)
    source_type: str                   # "threshold_alert", "ai_anomaly", "metric_spike"
    metric_name: str                   # "cpu", "ram", "disk", "net_upload", "net_download"
    severity: str                      # "low", "medium", "high", "critical"
    value: float                       # Observed numerical value
    threshold_or_baseline: float       # Static threshold or baseline mean
    deviation_z: Optional[float] = None # Z-score deviation if computed
    message: str = ""                  # Safe human-readable description

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source_type": self.source_type,
            "metric_name": self.metric_name,
            "severity": self.severity,
            "value": self.value,
            "threshold_or_baseline": self.threshold_or_baseline,
            "deviation_z": round(self.deviation_z, 2) if self.deviation_z is not None else None,
            "message": self.message,
        }


@dataclass(frozen=True)
class EvidenceFactor:
    """
    Concrete observable evidentiary finding supporting an RCA hypothesis.
    """
    factor: str                        # Short category (e.g. "Outbound Traffic Outlier")
    detail: str                        # Safe formatted observation
    metric_name: str                   # Telemetry dimension
    deviation_z: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "factor": self.factor,
            "detail": self.detail,
            "metric_name": self.metric_name,
            "deviation_z": round(self.deviation_z, 2) if self.deviation_z is not None else None,
        }


@dataclass
class RCAHypothesis:
    """
    Deterministic root cause evaluation result distinguishing observed facts from possible causes.
    """
    likely_cause: str                  # Canonical identifier (e.g., 'OUTBOUND_TRAFFIC_SPIKE')
    title: str                         # Safe title (e.g., 'Outbound Traffic Spike & CPU Divergence')
    observed_facts: str                # Strictly verified telemetry measurements
    possible_causes: str               # Plausible operational interpretations
    explanation: str                   # Synthesized safe explanation
    matched_rule: str                  # Rule name
    evidence_factors: List[EvidenceFactor] = field(default_factory=list)


@dataclass
class EventRejection:
    """
    Auditable record of a signal discarded or quarantined at ingestion.
    """
    event_id: str
    reason_code: str                   # 'DUPLICATE_EVENT', 'WINDOW_CLOSED_EXPIRED', 'UNSUPPORTED_METRIC'
    reason_message: str
    timestamp: str


@dataclass
class Incident:
    """
    Active or resolved incident state container.
    """
    id: Optional[int]
    timestamp: str                     # First event UTC timestamp
    last_seen: str                     # Latest event UTC timestamp
    resolved_at: Optional[str]
    status: str                        # 'open', 'resolved'
    correlation_state: str             # 'accumulating', 'closed'
    severity: str                      # 'low', 'medium', 'high', 'critical'
    title: str
    summary: str
    likely_cause: str
    confidence: float                  # Bounded heuristic index in [0.10, 0.95]
    root_cause_explanation: str
    signals: List[NormalizedEvent] = field(default_factory=list)
    evidence: List[EvidenceFactor] = field(default_factory=list)
    recovery_clean_cycles: int = 0     # Independent recovery counter
    is_recurrent: int = 0
    predecessor_id: Optional[int] = None
    split_from_id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "last_seen": self.last_seen,
            "resolved_at": self.resolved_at,
            "status": self.status,
            "correlation_state": self.correlation_state,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "likely_cause": self.likely_cause,
            "confidence": round(self.confidence, 4),
            "root_cause_explanation": self.root_cause_explanation,
            "signals": [s.to_dict() for s in self.signals],
            "evidence": [e.to_dict() for e in self.evidence],
            "recovery_clean_cycles": self.recovery_clean_cycles,
            "is_recurrent": bool(self.is_recurrent),
            "predecessor_id": self.predecessor_id,
            "split_from_id": self.split_from_id,
        }
