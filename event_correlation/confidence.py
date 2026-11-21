"""
AlgoSafe — event_correlation/confidence.py
Calculates bounded heuristic evidence scores for RCA hypotheses.
Guarantees:
  - Heuristic score strictly bounded in [0.10, 0.95].
  - Repeated polling of a single metric adds ZERO dimensional confidence.
  - Multi-dimensional diversity and source convergence increase score.
  - Contradictory evidence reduces score.
  - Never described as or treated as a probability.
"""

from datetime import datetime, timezone
from typing import List, Set, Dict, Any, Optional

from event_correlation.models import NormalizedEvent, RCAHypothesis


METRIC_FAMILIES = {
    "cpu": "cpu",
    "ram": "ram",
    "disk": "disk",
    "net_upload": "net_upload",
    "net_download": "net_download",
}


class HeuristicConfidenceCalculator:
    """
    Computes transparent, auditable heuristic evidence scores in [0.10, 0.95].
    """

    @classmethod
    def calculate(
        cls,
        hypothesis: RCAHypothesis,
        signals: List[NormalizedEvent],
    ) -> float:
        """
        Calculate the heuristic evidence score for an RCA hypothesis.
        """
        if not signals:
            return 0.10

        rule_name = hypothesis.matched_rule

        # 1. Base Prior
        if rule_name in ("OUTBOUND_TRAFFIC_SPIKE", "CPU_SATURATION_COMPUTE", "SUSTAINED_RAM_GROWTH",
                         "HIGH_DISK_CONSUMPTION", "INBOUND_TRAFFIC_FLOOD", "MULTI_METRIC_SATURATION"):
            c_base = 0.40
        elif rule_name == "TRANSIENT_METRIC_SPIKE":
            c_base = 0.30
        else:
            c_base = 0.25  # UNCORRELATED_ANOMALY or unknown

        # 2. Independent Dimensionality Factor (Anti-Inflation)
        # Distinct metric families exhibiting significant divergence
        distinct_families: Set[str] = set()
        for s in signals:
            fam = METRIC_FAMILIES.get(s.metric_name)
            if fam:
                if (s.deviation_z is not None and abs(s.deviation_z) >= 2.0) or s.source_type == "threshold_alert":
                    distinct_families.add(fam)

        d_count = len(distinct_families)
        # Repeated polling of a single metric (D=1) adds 0.00!
        delta_dim = min(0.25, 0.10 * max(0, d_count - 1))

        # 3. Multi-Source Convergence
        has_alert = any(s.source_type == "threshold_alert" for s in signals)
        has_metric_spike = any(s.source_type == "metric_spike" for s in signals)
        has_high_ai = any(s.source_type == "ai_anomaly" and s.value >= 0.85 for s in signals)
        has_med_ai = any(s.source_type == "ai_anomaly" and s.value >= 0.70 for s in signals)

        delta_source = 0.0
        if has_alert and has_metric_spike:
            delta_source += 0.10
        if has_high_ai:
            delta_source += 0.15
        elif has_med_ai:
            delta_source += 0.05
        delta_source = min(0.20, delta_source)

        # 4. Temporal Proximity
        delta_temporal = 0.0
        try:
            timestamps = [datetime.fromisoformat(s.timestamp) for s in signals]
            min_ts = min(timestamps)
            max_ts = max(timestamps)
            span_seconds = abs((max_ts - min_ts).total_seconds())

            if span_seconds <= 15.0:
                delta_temporal = 0.10
            elif span_seconds <= 60.0:
                delta_temporal = 0.05
            else:
                delta_temporal = 0.00
        except Exception:
            delta_temporal = 0.00

        # 5. Contradictory Evidence Penalty
        delta_conflict = 0.0
        # Check rule contradictions
        if rule_name == "OUTBOUND_TRAFFIC_SPIKE":
            # If upload rate is verified below baseline while this rule was suggested
            upload_signals = [s for s in signals if s.metric_name == "net_upload"]
            if upload_signals and all((s.deviation_z or 0) < 1.0 for s in upload_signals):
                delta_conflict = 0.30
        elif rule_name == "CPU_SATURATION_COMPUTE":
            cpu_signals = [s for s in signals if s.metric_name == "cpu"]
            if cpu_signals and all(s.value < 20.0 for s in cpu_signals):
                delta_conflict = 0.30

        # Contradictory evidence invalidates temporal causality bonus
        if delta_conflict > 0.0:
            delta_temporal = 0.0

        # Final Bounded Score
        raw_score = c_base + delta_dim + delta_source + delta_temporal - delta_conflict
        bounded_score = max(0.10, min(0.95, raw_score))
        return round(bounded_score, 4)
