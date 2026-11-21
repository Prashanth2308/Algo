"""
AlgoSafe — anomaly_detector/detector.py
Main coordinator for local AI anomaly detection.

Coordinates:
  - 5-feature extraction & log1p scaling
  - Clean baseline buffer management & contamination prevention
  - Train/calibration split (75% train / 25% calibration)
  - Historical SQLite metric bootstrapping with threshold alert quarantine
  - In-place severity lifecycle state machine (Medium -> High -> Critical)
  - Debouncing, duplicate suppression, and 3-cycle auto-recovery
  - Fail-safe isolation protecting local monitoring from unexpected model errors
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple, Union
import numpy as np

from anomaly_detector.features import FeaturePreprocessor
from anomaly_detector.model import IsolationForestModel
from anomaly_detector.explainer import explain_divergence

logger = logging.getLogger("algosafe.anomaly_detector")


@dataclass(frozen=True)
class AnomalyDetectorConfig:
    """
    Configuration parameters for the AnomalyDetector.
    """
    min_samples_for_training: int = 100  # Default 100 samples (~8.3 min), lower in tests
    retrain_interval_samples: int = 60   # Retrain baseline every 60 clean samples (~5 min)
    max_buffer_samples: int = 300        # Maximum rolling clean sample buffer size
    train_cal_split_ratio: float = 0.75  # 75% train, 25% calibration
    debounce_cycles_to_open: int = 2     # Consecutive cycles >= 0.70 to open anomaly
    debounce_cycles_to_critical: int = 3 # Consecutive cycles >= 0.95 for Critical severity
    recovery_cycles_to_resolve: int = 3  # Consecutive cycles < 0.50 to resolve anomaly


@dataclass
class AnomalyResult:
    """
    Result of evaluating a single metric snapshot against the anomaly detector.
    """
    timestamp: str
    status: str                         # "WARMING_UP", "ACTIVE", "DEGRADED"
    samples_collected: int
    samples_required: int
    anomaly_score: float                # Calibrated index in [0.0, 1.0]
    severity: str                       # "normal", "low", "medium", "high", "critical"
    is_anomaly: bool                    # True if >= medium severity and debounced
    explanation: str
    top_contributors: List[Dict[str, Any]]
    active_anomaly_id: Optional[int] = None
    event_action: Optional[str] = None  # "OPENED", "UPDATED", "UPGRADED", "RESOLVED", None


class AnomalyDetector:
    """
    Local AI Anomaly Detection Engine using scikit-learn Isolation Forest.
    """

    def __init__(self, config: Optional[AnomalyDetectorConfig] = None):
        self.config = config or AnomalyDetectorConfig()
        self.model = IsolationForestModel()
        self.status: str = "WARMING_UP"

        # Rolling buffer of clean feature vectors
        self.clean_vectors: List[np.ndarray] = []
        self.clean_timestamps: List[str] = []
        self.clean_samples_since_retrain: int = 0

        # State machine tracking active anomaly
        self.consecutive_anomaly_count: int = 0
        self.consecutive_normal_count: int = 0
        self.consecutive_critical_count: int = 0

        self.active_anomaly_id: Optional[int] = None
        self.active_peak_score: float = 0.0
        self.active_severity: str = "normal"

    def bootstrap_from_storage(self, storage: Any) -> int:
        """
        Bootstrap baseline from existing historical SQLite records on startup.
        Guarantees:
          - Validates every individual record (numeric, non-null, valid ranges).
          - Quarantines records within +/- 60s of any historical threshold alert.
          - Requires >= min_samples_for_training clean records.
          - Splits into train (75%) and calibration (25%) before fitting.
          - If insufficient, stores usable samples and remains WARMING_UP.

        Returns:
            int: Number of usable clean historical records ingested.
        """
        try:
            # Query recent metrics up to max buffer size
            raw_rows = storage.get_recent_metrics(limit=self.config.max_buffer_samples)
            if not raw_rows:
                return 0

            # Reverse to chronological order (oldest to newest)
            chronological_rows = list(reversed(raw_rows))

            # Query historical alerts to build quarantine timestamp set
            alerts = storage.get_alerts(status="all", limit=500)
            alert_timestamps: List[datetime] = []
            for a in alerts:
                try:
                    ts = datetime.fromisoformat(a["timestamp"])
                    if ts.tzinfo is None:
                        ts = ts.replace(tzinfo=timezone.utc)
                    alert_timestamps.append(ts)
                except Exception:
                    continue

            # Validate each historical record individually
            valid_vectors = []
            valid_ts = []

            for row in chronological_rows:
                vec = FeaturePreprocessor.extract_vector(row)
                if vec is None:
                    continue

                # Check alert quarantine (+/- 60s of any threshold alert)
                is_quarantined = False
                row_ts_str = row.get("timestamp")
                if row_ts_str:
                    try:
                        row_dt = datetime.fromisoformat(row_ts_str)
                        if row_dt.tzinfo is None:
                            row_dt = row_dt.replace(tzinfo=timezone.utc)
                        for alt_dt in alert_timestamps:
                            if abs((row_dt - alt_dt).total_seconds()) <= 60.0:
                                is_quarantined = True
                                break
                    except Exception:
                        pass

                if is_quarantined:
                    continue

                valid_vectors.append(vec)
                valid_ts.append(row.get("timestamp", datetime.now(timezone.utc).isoformat()))

            self.clean_vectors = valid_vectors
            self.clean_timestamps = valid_ts

            # Check if we have enough samples for both training and calibration
            if len(self.clean_vectors) >= self.config.min_samples_for_training:
                self._train_and_calibrate_model()
                self.status = "ACTIVE"
                logger.info(
                    "Anomaly detector bootstrapped successfully from %d historical records (ACTIVE).",
                    len(self.clean_vectors),
                )
            else:
                self.status = "WARMING_UP"
                logger.info(
                    "Anomaly detector warming up: %d/%d clean historical samples.",
                    len(self.clean_vectors),
                    self.config.min_samples_for_training,
                )

            return len(self.clean_vectors)

        except Exception as e:
            logger.warning("Anomaly detector historical bootstrap failed safely: %s", e)
            self.status = "WARMING_UP"
            return 0

    def _train_and_calibrate_model(self):
        """
        Split clean buffer into train and calibration subsets, then fit and calibrate.
        """
        n = len(self.clean_vectors)
        split_idx = int(n * self.config.train_cal_split_ratio)
        train_subset = self.clean_vectors[:split_idx]
        cal_subset = self.clean_vectors[split_idx:]

        self.model.train_and_calibrate(train_subset, cal_subset)
        self.clean_samples_since_retrain = 0

    def evaluate(
        self,
        metric: Union[Dict[str, Any], Any],
        storage: Optional[Any] = None,
    ) -> AnomalyResult:
        """
        Evaluate an incoming metric snapshot.

        Enforces:
          1. Clean-baseline strategy: scores snapshot BEFORE considering for training buffer.
          2. Quarantines anomalous snapshots (score >= 0.50 never enters training buffer).
          3. Debounces activation (2 cycles) and critical escalation (3 cycles).
          4. In-place upgrades (updates existing active record, zero duplicates).
          5. Auto-recovery (3 cycles < 0.50 resolves active anomaly).
          6. Fail-safe isolation (never crashes on invalid input or model error).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        if hasattr(metric, "timestamp") and metric.timestamp:
            now_iso = metric.timestamp
        elif isinstance(metric, dict) and metric.get("timestamp"):
            now_iso = metric["timestamp"]

        try:
            # 1. Feature extraction
            vec = FeaturePreprocessor.extract_vector(metric)
            if vec is None:
                # Invalid or corrupt snapshot: drop safely
                return AnomalyResult(
                    timestamp=now_iso,
                    status=self.status,
                    samples_collected=len(self.clean_vectors),
                    samples_required=self.config.min_samples_for_training,
                    anomaly_score=0.0,
                    severity="normal",
                    is_anomaly=False,
                    explanation="Invalid or incomplete metric values.",
                    top_contributors=[],
                )

            # 2. Check warm-up status
            if self.status == "WARMING_UP":
                # In warm-up: collect clean candidate samples
                self.clean_vectors.append(vec)
                self.clean_timestamps.append(now_iso)

                if len(self.clean_vectors) >= self.config.min_samples_for_training:
                    self._train_and_calibrate_model()
                    self.status = "ACTIVE"

                return AnomalyResult(
                    timestamp=now_iso,
                    status=self.status,
                    samples_collected=len(self.clean_vectors),
                    samples_required=self.config.min_samples_for_training,
                    anomaly_score=0.0,
                    severity="normal",
                    is_anomaly=False,
                    explanation="AI anomaly baseline calibrating from local telemetry.",
                    top_contributors=[],
                )

            # 3. Model Scoring (Score BEFORE training ingestion)
            score, raw_div = self.model.score_vector(vec)
            explanation, contributors = explain_divergence(vec, self.model.preprocessor)

            # 4. Clean-Baseline Contamination Prevention:
            # Only snapshots with score < 0.50 are admitted into the clean training buffer!
            if score < 0.50:
                self.clean_vectors.append(vec)
                self.clean_timestamps.append(now_iso)
                self.clean_samples_since_retrain += 1

                # Maintain maximum buffer window capacity
                if len(self.clean_vectors) > self.config.max_buffer_samples:
                    self.clean_vectors.pop(0)
                    self.clean_timestamps.pop(0)

                # Periodic retraining on fresh clean telemetry
                if self.clean_samples_since_retrain >= self.config.retrain_interval_samples:
                    self._train_and_calibrate_model()

            # 5. Severity Classification & Debouncing State Machine
            raw_severity = "normal"
            if score >= 0.95:
                raw_severity = "critical"
            elif score >= 0.85:
                raw_severity = "high"
            elif score >= 0.70:
                raw_severity = "medium"
            elif score >= 0.50:
                raw_severity = "low"

            event_action = None

            if score >= 0.70:
                # Anomaly observation
                self.consecutive_anomaly_count += 1
                self.consecutive_normal_count = 0

                if score >= 0.95:
                    self.consecutive_critical_count += 1
                else:
                    self.consecutive_critical_count = 0

                # Determine qualified severity band
                qualified_severity = "medium"
                if self.consecutive_critical_count >= self.config.debounce_cycles_to_critical:
                    qualified_severity = "critical"
                elif score >= 0.85:
                    qualified_severity = "high"

                # Check if qualified to open anomaly (>= 2 consecutive cycles)
                if self.consecutive_anomaly_count >= self.config.debounce_cycles_to_open:
                    if self.active_anomaly_id is None:
                        # OPEN NEW ANOMALY
                        self.active_peak_score = score
                        self.active_severity = qualified_severity
                        event_action = "OPENED"

                        if storage is not None and hasattr(storage, "save_ai_anomaly"):
                            import json
                            self.active_anomaly_id = storage.save_ai_anomaly(
                                timestamp=now_iso,
                                anomaly_score=score,
                                severity=self.active_severity,
                                explanation=explanation,
                                top_contributors=json.dumps(contributors),
                            )
                    else:
                        # EXISTING ACTIVE ANOMALY: In-place update or upgrade
                        prev_sev = self.active_severity
                        self.active_peak_score = max(self.active_peak_score, score)

                        # In-place severity upgrade logic (Medium -> High -> Critical)
                        severity_rank = {"medium": 1, "high": 2, "critical": 3}
                        if severity_rank.get(qualified_severity, 0) > severity_rank.get(self.active_severity, 0):
                            self.active_severity = qualified_severity
                            event_action = "UPGRADED"
                        else:
                            event_action = "UPDATED"

                        if storage is not None and hasattr(storage, "update_ai_anomaly"):
                            import json
                            storage.update_ai_anomaly(
                                anomaly_id=self.active_anomaly_id,
                                last_seen=now_iso,
                                anomaly_score=self.active_peak_score,
                                severity=self.active_severity,
                                explanation=explanation,
                                top_contributors=json.dumps(contributors),
                            )

            else:
                # Normal or Low observation
                self.consecutive_normal_count += 1
                self.consecutive_anomaly_count = 0
                self.consecutive_critical_count = 0

                # Auto-recovery: 3 consecutive normal cycles (< 0.50)
                if self.active_anomaly_id is not None and self.consecutive_normal_count >= self.config.recovery_cycles_to_resolve:
                    if storage is not None and hasattr(storage, "resolve_ai_anomaly"):
                        storage.resolve_ai_anomaly(self.active_anomaly_id)

                    event_action = "RESOLVED"
                    self.active_anomaly_id = None
                    self.active_peak_score = 0.0
                    self.active_severity = "normal"

            is_active_anomaly = (self.active_anomaly_id is not None)
            display_severity = self.active_severity if is_active_anomaly else raw_severity

            return AnomalyResult(
                timestamp=now_iso,
                status=self.status,
                samples_collected=len(self.clean_vectors),
                samples_required=self.config.min_samples_for_training,
                anomaly_score=round(score, 4),
                severity=display_severity,
                is_anomaly=is_active_anomaly,
                explanation=explanation,
                top_contributors=contributors,
                active_anomaly_id=self.active_anomaly_id,
                event_action=event_action,
            )

        except Exception as e:
            logger.error("Anomaly detector evaluation error (failing safe): %s", e)
            self.status = "DEGRADED"
            return AnomalyResult(
                timestamp=now_iso,
                status="DEGRADED",
                samples_collected=len(self.clean_vectors),
                samples_required=self.config.min_samples_for_training,
                anomaly_score=0.0,
                severity="normal",
                is_anomaly=False,
                explanation="AI anomaly engine in degraded state; monitoring unaffected.",
                top_contributors=[],
            )
