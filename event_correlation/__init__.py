"""
AlgoSafe — event_correlation package
Deterministic, local-first Root-Cause Analysis and Event Correlation.
"""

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
from event_correlation.engine import EventCorrelationEngine, IncidentCorrelatorConfig

__all__ = [
    "NormalizedEvent",
    "EvidenceFactor",
    "RCAHypothesis",
    "Incident",
    "EventRejection",
    "EventNormalizer",
    "EventDeduplicator",
    "RCARuleEvaluator",
    "HeuristicConfidenceCalculator",
    "EventCorrelationEngine",
    "IncidentCorrelatorConfig",
]
