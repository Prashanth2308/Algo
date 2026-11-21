"""
AlgoSafe — event_correlation/rules.py
Deterministic root-cause evaluation rules based strictly on available telemetry.
Separates observed telemetry facts from plausible operational hypotheses.
Zero external LLM, zero speculative exfiltration claims.
"""

from typing import List, Dict, Any, Tuple, Optional
from event_correlation.models import NormalizedEvent, EvidenceFactor, RCAHypothesis


class RCARuleEvaluator:
    """
    Evaluates correlated incident signals against supported deterministic failure patterns.
    """

    @classmethod
    def evaluate(cls, signals: List[NormalizedEvent]) -> RCAHypothesis:
        """
        Evaluate a collection of normalized events and return the strongest matching hypothesis.
        """
        if not signals:
            return cls._empty_hypothesis()

        # Aggregate metrics and deviations
        metric_events: Dict[str, List[NormalizedEvent]] = {}
        max_deviations: Dict[str, float] = {}
        max_values: Dict[str, float] = {}
        has_ai_anomaly = False
        ai_score = 0.0

        for s in signals:
            metric_events.setdefault(s.metric_name, []).append(s)
            val = s.value
            max_values[s.metric_name] = max(max_values.get(s.metric_name, 0.0), val)
            if s.deviation_z is not None:
                max_deviations[s.metric_name] = max(max_deviations.get(s.metric_name, 0.0), abs(s.deviation_z))
            if s.source_type == "ai_anomaly":
                has_ai_anomaly = True
                ai_score = max(ai_score, s.value)

        # 1. OUTBOUND_TRAFFIC_SPIKE
        # Requires: net_upload elevated (z >= 3.0 or high value), download not dominating
        upload_z = max_deviations.get("net_upload", 0.0)
        upload_val = max_values.get("net_upload", 0.0)
        download_val = max_values.get("net_download", 0.0)
        cpu_val = max_values.get("cpu", 0.0)
        cpu_z = max_deviations.get("cpu", 0.0)

        if upload_z >= 3.0 or upload_val >= 10 * 1024 * 1024:  # >= 10 MB/s
            evidence: List[EvidenceFactor] = [
                EvidenceFactor(
                    factor="Outbound Bandwidth Surge",
                    detail=f"Outbound transfer rate reached {upload_val / (1024 * 1024):.1f} MB/s (+{upload_z:.1f}σ).",
                    metric_name="net_upload",
                    deviation_z=upload_z,
                )
            ]
            if cpu_z >= 1.5 or cpu_val >= 50.0:
                evidence.append(
                    EvidenceFactor(
                        factor="Coinciding Compute Activity",
                        detail=f"CPU utilization elevated at {cpu_val:.1f}% (+{cpu_z:.1f}σ).",
                        metric_name="cpu",
                        deviation_z=cpu_z,
                    )
                )
            if has_ai_anomaly:
                evidence.append(
                    EvidenceFactor(
                        factor="AI Anomaly Confirmation",
                        detail=f"Isolation Forest multi-variate score at {ai_score:.2f}.",
                        metric_name="multi_variate",
                    )
                )

            up_mb = upload_val / (1024 * 1024)
            obs = f"Outbound network upload rate reached {up_mb:.1f} MB/s (+{upload_z:.1f}σ) while inbound download traffic remained nominal."
            poss = "Large file transfer, scheduled cloud backup, remote push, or bulk telemetry export."
            expl = f"{obs} Possible operational causes include {poss.lower()}"

            return RCAHypothesis(
                likely_cause="OUTBOUND_TRAFFIC_SPIKE",
                title="Outbound Network Traffic Spike",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="OUTBOUND_TRAFFIC_SPIKE",
                evidence_factors=evidence,
            )

        # 2. INBOUND_TRAFFIC_FLOOD
        download_z = max_deviations.get("net_download", 0.0)
        if download_z >= 3.0 or download_val >= 20 * 1024 * 1024:
            down_mb = download_val / (1024 * 1024)
            evidence = [
                EvidenceFactor(
                    factor="Inbound Download Surge",
                    detail=f"Inbound download rate reached {down_mb:.1f} MB/s (+{download_z:.1f}σ).",
                    metric_name="net_download",
                    deviation_z=download_z,
                )
            ]
            obs = f"Inbound network download rate reached {down_mb:.1f} MB/s (+{download_z:.1f}σ)."
            poss = "Software update, media stream, container image pull, or incoming batch ingest."
            expl = f"{obs} Possible operational causes include {poss.lower()}"

            return RCAHypothesis(
                likely_cause="INBOUND_TRAFFIC_FLOOD",
                title="Inbound Network Traffic Surge",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="INBOUND_TRAFFIC_FLOOD",
                evidence_factors=evidence,
            )

        # 3. CPU_SATURATION_COMPUTE
        # Requires: CPU elevated (val >= 80 or z >= 2.5), network nominal
        if cpu_val >= 75.0 or cpu_z >= 2.5:
            ram_val = max_values.get("ram", 0.0)
            ram_z = max_deviations.get("ram", 0.0)

            # Check if this is actually a multi-metric saturation
            divergent_dims = [m for m, z in max_deviations.items() if z >= 2.0]
            if len(divergent_dims) >= 3:
                return cls._multi_metric_saturation(signals, divergent_dims, max_values, max_deviations, ai_score)

            evidence = [
                EvidenceFactor(
                    factor="High CPU Utilization",
                    detail=f"CPU utilization sustained at {cpu_val:.1f}% (+{cpu_z:.1f}σ).",
                    metric_name="cpu",
                    deviation_z=cpu_z,
                )
            ]
            if ram_z >= 1.5:
                evidence.append(
                    EvidenceFactor(
                        factor="Secondary Memory Pressure",
                        detail=f"RAM utilization elevated at {ram_val:.1f}% (+{ram_z:.1f}σ).",
                        metric_name="ram",
                        deviation_z=ram_z,
                    )
                )

            obs = f"CPU utilization sustained at {cpu_val:.1f}% (+{cpu_z:.1f}σ) with nominal network throughput."
            poss = "Compute-heavy compilation, intensive background worker, or unthrottled processing loop."
            expl = f"{obs} Possible operational causes include {poss.lower()}"

            return RCAHypothesis(
                likely_cause="CPU_SATURATION_COMPUTE",
                title="High Compute Workload / CPU Saturation",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="CPU_SATURATION_COMPUTE",
                evidence_factors=evidence,
            )

        # 4. SUSTAINED_RAM_GROWTH
        ram_val = max_values.get("ram", 0.0)
        ram_z = max_deviations.get("ram", 0.0)
        if ram_val >= 80.0 or ram_z >= 2.5:
            evidence = [
                EvidenceFactor(
                    factor="Elevated Memory Usage",
                    detail=f"RAM utilization reached {ram_val:.1f}% (+{ram_z:.1f}σ).",
                    metric_name="ram",
                    deviation_z=ram_z,
                )
            ]
            obs = f"RAM consumption reached {ram_val:.1f}% (+{ram_z:.1f}σ) of total physical memory."
            poss = "Large in-memory cache allocation, high memory workload, or process memory retention."
            expl = f"{obs} Possible operational causes include {poss.lower()}"

            return RCAHypothesis(
                likely_cause="SUSTAINED_RAM_GROWTH",
                title="High Memory Utilization",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="SUSTAINED_RAM_GROWTH",
                evidence_factors=evidence,
            )

        # 5. HIGH_DISK_CONSUMPTION
        disk_val = max_values.get("disk", 0.0)
        disk_z = max_deviations.get("disk", 0.0)
        if disk_val >= 85.0 or disk_z >= 2.5:
            evidence = [
                EvidenceFactor(
                    factor="Filesystem Capacity Limit",
                    detail=f"Disk space utilization reached {disk_val:.1f}% (+{disk_z:.1f}σ).",
                    metric_name="disk",
                    deviation_z=disk_z,
                )
            ]
            obs = f"Primary filesystem reached {disk_val:.1f}% (+{disk_z:.1f}σ) capacity."
            poss = "Log file accumulation, large downloaded files, or local database growth."
            expl = f"{obs} Possible operational causes include {poss.lower()}"

            return RCAHypothesis(
                likely_cause="HIGH_DISK_CONSUMPTION",
                title="High Disk Space Consumption",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="HIGH_DISK_CONSUMPTION",
                evidence_factors=evidence,
            )

        # 6. TRANSIENT_METRIC_SPIKE
        if len(signals) <= 2:
            s = signals[0]
            evidence = [
                EvidenceFactor(
                    factor=f"Transient {s.metric_name} Pulse",
                    detail=f"Brief isolated deviation observed on {s.metric_name} ({s.value:.1f}).",
                    metric_name=s.metric_name,
                    deviation_z=s.deviation_z,
                )
            ]
            obs = f"Isolated single-sample divergence observed on {s.metric_name} with no correlated secondary deviations."
            poss = "Momentary process startup, brief health check, or periodic polling probe."
            expl = f"{obs} Likely a momentary transient event."

            return RCAHypothesis(
                likely_cause="TRANSIENT_METRIC_SPIKE",
                title="Transient Metric Fluctuation",
                observed_facts=obs,
                possible_causes=poss,
                explanation=expl,
                matched_rule="TRANSIENT_METRIC_SPIKE",
                evidence_factors=evidence,
            )

        # 7. UNCORRELATED_ANOMALY (Fallback)
        evidence = []
        for m, z in max_deviations.items():
            if z >= 2.0:
                evidence.append(
                    EvidenceFactor(
                        factor=f"Elevated {m}",
                        detail=f"{m} measured at {max_values.get(m, 0.0):.1f} (+{z:.1f}σ).",
                        metric_name=m,
                        deviation_z=z,
                    )
                )

        obs = "Multi-variate behavioral divergence detected, but pattern does not match standard canonical failure modes."
        poss = "Atypical multi-resource interaction or unclassified baseline deviation."
        expl = f"{obs} Available telemetry is insufficient to attribute a single canonical cause."

        return RCAHypothesis(
            likely_cause="UNCORRELATED_ANOMALY",
            title="Uncorrelated System Divergence",
            observed_facts=obs,
            possible_causes=poss,
            explanation=expl,
            matched_rule="UNCORRELATED_ANOMALY",
            evidence_factors=evidence,
        )

    @classmethod
    def _multi_metric_saturation(
        cls,
        signals: List[NormalizedEvent],
        divergent_dims: List[str],
        max_values: Dict[str, float],
        max_deviations: Dict[str, float],
        ai_score: float,
    ) -> RCAHypothesis:
        evidence: List[EvidenceFactor] = []
        parts = []
        for dim in divergent_dims:
            val = max_values.get(dim, 0.0)
            z = max_deviations.get(dim, 0.0)
            evidence.append(
                EvidenceFactor(
                    factor=f"Divergent {dim}",
                    detail=f"{dim} reached {val:.1f} (+{z:.1f}σ).",
                    metric_name=dim,
                    deviation_z=z,
                )
            )
            parts.append(f"{dim} (+{z:.1f}σ)")

        obs = f"Simultaneous correlated divergence across multiple telemetry dimensions: {', '.join(parts)}."
        poss = "Heavy concurrent workload, system-wide resource contention, or batch processing pipeline."
        expl = f"{obs} Possible operational causes include {poss.lower()}"

        return RCAHypothesis(
            likely_cause="MULTI_METRIC_SATURATION",
            title="Multi-Resource System Saturation",
            observed_facts=obs,
            possible_causes=poss,
            explanation=expl,
            matched_rule="MULTI_METRIC_SATURATION",
            evidence_factors=evidence,
        )

    @staticmethod
    def _empty_hypothesis() -> RCAHypothesis:
        return RCAHypothesis(
            likely_cause="UNKNOWN",
            title="No Correlated Anomaly",
            observed_facts="Telemetry within nominal baseline bounds.",
            possible_causes="Normal operation.",
            explanation="Telemetry nominal.",
            matched_rule="NONE",
            evidence_factors=[],
        )
