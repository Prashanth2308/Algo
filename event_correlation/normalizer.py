"""
AlgoSafe — event_correlation/normalizer.py
Standardizes disparate telemetry signals into unified NormalizedEvent objects.
Enforces full 64-character SHA-256 event identity and preserves event-time UTC timestamps.
"""

import hashlib
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from event_correlation.models import NormalizedEvent


SUPPORTED_METRIC_NAMES = {
    "cpu": "cpu",
    "cpu_percent": "cpu",
    "ram": "ram",
    "ram_percent": "ram",
    "disk": "disk",
    "disk_percent": "disk",
    "net_upload": "net_upload",
    "net_upload_rate": "net_upload",
    "net_download": "net_download",
    "net_download_rate": "net_download",
}


def compute_event_id(source_type: str, metric_name: str, timestamp_iso: str, value: float) -> str:
    """
    Generate a deterministic, full 64-character SHA-256 event identity.
    """
    norm_val = round(float(value), 2)
    payload = f"{source_type}:{metric_name}:{timestamp_iso}:{norm_val}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_utc_timestamp(ts_str: Optional[str]) -> str:
    """
    Ensure timestamp string is valid UTC ISO 8601.
    """
    if not ts_str:
        return datetime.now(timezone.utc).isoformat()
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


class EventNormalizer:
    """
    Converts threshold alerts, AI anomalies, and metric divergences into NormalizedEvent instances.
    """

    @staticmethod
    def normalize_threshold_alert(alert: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """
        Normalize a static threshold alert row/dict.
        """
        raw_name = alert.get("metric_name", "").lower()
        canonical_metric = SUPPORTED_METRIC_NAMES.get(raw_name)
        if not canonical_metric:
            return None

        ts = parse_utc_timestamp(alert.get("timestamp"))
        val = float(alert.get("value", 0.0))
        thresh = float(alert.get("threshold", 0.0))

        # Severity mapping: threshold alerts are warning (medium) or critical
        severity = "medium"
        if canonical_metric in ("cpu", "ram") and val >= 85.0:
            severity = "critical"
        elif canonical_metric == "disk" and val >= 90.0:
            severity = "critical"

        event_id = compute_event_id("threshold_alert", canonical_metric, ts, val)
        # Predefined safe description: never copy raw alert['message'] to prevent secret/log leakage
        safe_msg = f"{canonical_metric.upper()} threshold alert ({val:.1f}% >= {thresh:.1f}%)."

        return NormalizedEvent(
            event_id=event_id,
            timestamp=ts,
            source_type="threshold_alert",
            metric_name=canonical_metric,
            severity=severity,
            value=val,
            threshold_or_baseline=thresh,
            deviation_z=None,
            message=safe_msg,
        )

    @staticmethod
    def normalize_ai_anomaly(
        anomaly: Any,
        metric_snapshot: Optional[Any] = None,
    ) -> List[NormalizedEvent]:
        """
        Normalize an AI anomaly result.
        Returns NormalizedEvent instances for the overall anomaly and each significant contributor.
        """
        events: List[NormalizedEvent] = []
        if not anomaly:
            return events

        # Extract fields whether AnomalyResult dataclass or dict
        if isinstance(anomaly, dict):
            ts = parse_utc_timestamp(anomaly.get("timestamp"))
            score = float(anomaly.get("anomaly_score", 0.0))
            severity = anomaly.get("severity", "medium").lower()
            explanation = anomaly.get("explanation", "AI anomaly detected.")
            contributors = anomaly.get("top_contributors", [])
        else:
            ts = parse_utc_timestamp(getattr(anomaly, "timestamp", None))
            score = float(getattr(anomaly, "anomaly_score", 0.0))
            severity = getattr(anomaly, "severity", "medium").lower()
            explanation = getattr(anomaly, "explanation", "AI anomaly detected.")
            contributors = getattr(anomaly, "top_contributors", [])

        if score < 0.50:
            return events

        # Top-level AI anomaly event
        ai_event_id = compute_event_id("ai_anomaly", "multi_variate", ts, score)
        events.append(
            NormalizedEvent(
                event_id=ai_event_id,
                timestamp=ts,
                source_type="ai_anomaly",
                metric_name="multi_variate",
                severity=severity,
                value=score,
                threshold_or_baseline=0.50,
                deviation_z=None,
                message=explanation,
            )
        )

        # Child contributor events
        if isinstance(contributors, list):
            for c in contributors:
                raw_feature = c.get("feature", "") if isinstance(c, dict) else getattr(c, "feature", "")
                canonical = SUPPORTED_METRIC_NAMES.get(raw_feature)
                if not canonical:
                    continue
                z = float(c.get("deviation_sigma", 0.0) if isinstance(c, dict) else getattr(c, "deviation_sigma", 0.0))
                val = float(c.get("raw_value", 0.0) if isinstance(c, dict) else getattr(c, "raw_value", 0.0))

                c_id = compute_event_id("ai_contributor", canonical, ts, val)
                c_sev = severity if severity in ("high", "critical") else "medium"
                events.append(
                    NormalizedEvent(
                        event_id=c_id,
                        timestamp=ts,
                        source_type="ai_contributor",
                        metric_name=canonical,
                        severity=c_sev,
                        value=val,
                        threshold_or_baseline=0.0,
                        deviation_z=z,
                        message=f"{canonical} contributed {z:.1f}σ to anomaly score {score:.2f}.",
                    )
                )

        return events

    @staticmethod
    def normalize_metric_spike(
        metric_name: str,
        value: float,
        baseline_mean: float,
        z_score: float,
        timestamp_iso: str,
    ) -> Optional[NormalizedEvent]:
        """
        Normalize a raw metric spike when deviation is significant (z >= 2.0).
        """
        canonical = SUPPORTED_METRIC_NAMES.get(metric_name.lower())
        if not canonical or abs(z_score) < 2.0:
            return None

        ts = parse_utc_timestamp(timestamp_iso)
        event_id = compute_event_id("metric_spike", canonical, ts, value)

        severity = "medium"
        if abs(z_score) >= 4.0:
            severity = "high"

        return NormalizedEvent(
            event_id=event_id,
            timestamp=ts,
            source_type="metric_spike",
            metric_name=canonical,
            severity=severity,
            value=value,
            threshold_or_baseline=baseline_mean,
            deviation_z=z_score,
            message=f"{canonical} spike detected: {value:.2f} (+{z_score:.1f}σ above baseline).",
        )
