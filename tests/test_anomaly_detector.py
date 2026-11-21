"""
AlgoSafe — tests/test_anomaly_detector.py
Unit and integration tests for the anomaly_detector package.

Verifies:
  1. 5-feature extraction and log1p network scaling (uptime_seconds excluded).
  2. Separate model training, calibration, and third independent test validation:
     - Preprocessor & Isolation Forest fit strictly on D_train.
     - Calibration tuned on separate D_cal.
     - Third held-out clean normal dataset validates >= 95% samples score < 0.50.
     - Injected multi-sigma anomalies tested separately score >= 0.85.
     - Score calibration monotonicity.
  3. Clean-baseline contamination prevention (anomalous observations quarantined).
  4. Historical bootstrap with threshold alert quarantine.
  5. Severity lifecycle: 2-cycle debounce, in-place upgrades (Medium -> High -> Critical [3 cycles]),
     cooldown duplicate suppression, and 3-cycle auto-recovery.
  6. Constant feature (zero variance) resilience.
  7. Fail-safe error handling and local monitoring non-contamination.
"""

import os
import sys
import copy
import numpy as np
from datetime import datetime, timezone, timedelta
import pytest

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from anomaly_detector import (
    AnomalyDetector,
    AnomalyDetectorConfig,
    AnomalyResult,
    FeaturePreprocessor,
    IsolationForestModel,
    explain_divergence,
    APPROVED_FEATURE_NAMES,
)


def generate_synthetic_clean_metrics(n_samples=100, seed=42):
    """Generate realistic steady-state normal system metrics."""
    np.random.seed(seed)
    base_time = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
    metrics = []

    for i in range(n_samples):
        ts = (base_time + timedelta(seconds=i * 5)).isoformat()
        # Normal steady desktop/server operation
        cpu = float(np.clip(np.random.normal(15.0, 3.0), 5.0, 35.0))
        ram = float(np.clip(np.random.normal(50.0, 2.0), 40.0, 60.0))
        disk = float(np.clip(np.random.normal(45.0, 0.5), 44.0, 46.0))
        upload = float(np.clip(np.random.normal(10240.0, 2048.0), 1024.0, 51200.0))
        download = float(np.clip(np.random.normal(40960.0, 8192.0), 4096.0, 102400.0))

        metrics.append({
            "timestamp": ts,
            "hostname": "local-node-01",
            "os_info": "Linux",
            "cpu_percent": cpu,
            "ram_percent": ram,
            "disk_percent": disk,
            "net_upload_rate": upload,
            "net_download_rate": download,
            "uptime_seconds": 1000.0 + i * 5,
        })
    return metrics


# =============================================================================
# 1. Feature Extraction & Preprocessing Tests
# =============================================================================

class TestFeatureExtractionAndScaling:
    def test_feature_vector_contains_only_approved_5_features(self):
        """Feature vector must contain strictly the 5 approved features; uptime_seconds excluded."""
        assert len(APPROVED_FEATURE_NAMES) == 5
        assert "uptime_seconds" not in APPROVED_FEATURE_NAMES
        assert "hostname" not in APPROVED_FEATURE_NAMES

        metric = generate_synthetic_clean_metrics(1)[0]
        vec = FeaturePreprocessor.extract_vector(metric)
        assert vec is not None
        assert vec.shape == (5,)

    def test_log1p_transformation_applied_to_network_rates(self):
        """Network rates must be log1p-transformed prior to scaling."""
        metric = {
            "cpu_percent": 20.0,
            "ram_percent": 40.0,
            "disk_percent": 50.0,
            "net_upload_rate": 1000000.0,  # 1 MB/s
            "net_download_rate": 5000000.0,  # 5 MB/s
        }
        vec = FeaturePreprocessor.extract_vector(metric)
        assert vec is not None
        # Indices 3 and 4 are upload and download
        assert np.isclose(vec[3], np.log1p(1000000.0))
        assert np.isclose(vec[4], np.log1p(5000000.0))

    def test_missing_or_invalid_values_return_none(self):
        """Corrupt or missing metric values must safely return None without throwing."""
        bad_metric = {"cpu_percent": float("nan"), "ram_percent": 50.0}
        assert FeaturePreprocessor.extract_vector(bad_metric) is None
        assert FeaturePreprocessor.extract_vector(None) is None
        assert FeaturePreprocessor.extract_vector({"cpu_percent": -5.0}) is None


# =============================================================================
# 2. Score Calibration & Independent Validation
# =============================================================================

class TestModelCalibrationAndValidation:
    def test_train_calibration_separation_and_independent_validation(self):
        """
        Fits on D_train, calibrates on separate D_cal, and validates that
        >= 95% of a THIRD independent held-out normal dataset scores < 0.50.
        """
        all_normal = generate_synthetic_clean_metrics(160, seed=101)
        vectors = [FeaturePreprocessor.extract_vector(m) for m in all_normal]

        # Split: 80 train, 40 calibration, 40 independent validation
        d_train = vectors[:80]
        d_cal = vectors[80:120]
        d_test_independent = vectors[120:]

        model = IsolationForestModel(random_state=42)
        model.train_and_calibrate(d_train, d_cal)

        # Evaluate on the THIRD independent clean validation set
        test_scores = [model.score_vector(v)[0] for v in d_test_independent]
        normal_ratio = sum(1 for s in test_scores if s < 0.50) / len(test_scores)

        # Requirement 2: >= 95% of held-out normal test data must score below 0.50
        assert normal_ratio >= 0.95, f"Normal ratio was {normal_ratio:.2f}, expected >= 0.95"

    def test_injected_multi_sigma_anomalies_score_high(self):
        """Injected severe multi-metric anomalies must score >= 0.85 (High/Critical)."""
        all_normal = generate_synthetic_clean_metrics(120, seed=202)
        vectors = [FeaturePreprocessor.extract_vector(m) for m in all_normal]
        d_train = vectors[:80]
        d_cal = vectors[80:]

        model = IsolationForestModel(random_state=42)
        model.train_and_calibrate(d_train, d_cal)

        # Severe multi-metric anomaly: 80% CPU + 100 MB/s upload (normally 15% CPU / 10 KB/s upload)
        anomaly_metric = {
            "cpu_percent": 80.0,
            "ram_percent": 80.0,
            "disk_percent": 75.0,
            "net_upload_rate": 100 * 1024 * 1024.0,  # 100 MB/s
            "net_download_rate": 100 * 1024 * 1024.0,
        }
        anomaly_vec = FeaturePreprocessor.extract_vector(anomaly_metric)
        score, _ = model.score_vector(anomaly_vec)

        # Requirement 3: Injected anomalies score >= 0.85
        assert score >= 0.85, f"Expected anomaly score >= 0.85, got {score:.3f}"

    def test_calibration_monotonicity(self):
        """Anomaly score must monotonically increase as divergence from normal baseline increases."""
        all_normal = generate_synthetic_clean_metrics(120, seed=303)
        vectors = [FeaturePreprocessor.extract_vector(m) for m in all_normal]
        model = IsolationForestModel(random_state=42)
        model.train_and_calibrate(vectors[:80], vectors[80:])

        normal_metric = {"cpu_percent": 15.0, "ram_percent": 50.0, "disk_percent": 45.0, "net_upload_rate": 10000.0, "net_download_rate": 40000.0}
        mild_metric = {"cpu_percent": 45.0, "ram_percent": 65.0, "disk_percent": 45.0, "net_upload_rate": 500000.0, "net_download_rate": 40000.0}
        severe_metric = {"cpu_percent": 80.0, "ram_percent": 80.0, "disk_percent": 75.0, "net_upload_rate": 50000000.0, "net_download_rate": 40000.0}

        s_normal, _ = model.score_vector(FeaturePreprocessor.extract_vector(normal_metric))
        s_mild, _ = model.score_vector(FeaturePreprocessor.extract_vector(mild_metric))
        s_severe, _ = model.score_vector(FeaturePreprocessor.extract_vector(severe_metric))

        assert s_normal < s_mild <= s_severe


# =============================================================================
# 3. Clean-Baseline Strategy & Contamination Prevention
# =============================================================================

class TestCleanBaselineContaminationPrevention:
    def test_anomalous_observations_never_enter_training_buffer(self):
        """Snapshots with score >= 0.50 are quarantined and never enter the clean training buffer."""
        config = AnomalyDetectorConfig(min_samples_for_training=40, retrain_interval_samples=20)
        detector = AnomalyDetector(config=config)

        # Warm up detector with 40 clean samples
        warmup_samples = generate_synthetic_clean_metrics(40)
        for s in warmup_samples:
            detector.evaluate(s)
        assert detector.status == "ACTIVE"

        initial_clean_count = len(detector.clean_vectors)

        # Inject 10 consecutive severe anomalies
        severe_anomaly = {
            "cpu_percent": 82.0,
            "ram_percent": 82.0,
            "disk_percent": 80.0,
            "net_upload_rate": 80000000.0,
            "net_download_rate": 80000000.0,
        }
        for _ in range(10):
            res = detector.evaluate(severe_anomaly)
            assert res.anomaly_score >= 0.70

        # Verify: clean buffer did NOT grow by 10! Anomalies were quarantined!
        assert len(detector.clean_vectors) == initial_clean_count


# =============================================================================
# 4. Severity Lifecycle, Debouncing, and In-Place Upgrades
# =============================================================================

class TestSeverityLifecycleAndRecovery:
    def test_severity_debounce_upgrade_and_autorecovery(self):
        """
        Verifies:
          - 2-cycle debounce to open anomaly.
          - In-place severity upgrade from Medium -> High -> Critical (3 cycles).
          - Updating existing record rather than creating duplicates.
          - Auto-recovery after 3 consecutive normal cycles.
        """
        config = AnomalyDetectorConfig(
            min_samples_for_training=40,
            debounce_cycles_to_open=2,
            debounce_cycles_to_critical=3,
            recovery_cycles_to_resolve=3,
        )
        detector = AnomalyDetector(config=config)

        # Mock storage tracking calls
        class MockStorage:
            def __init__(self):
                self.records = {}
                self.next_id = 1
                self.resolved_ids = set()

            def save_ai_anomaly(self, timestamp, anomaly_score, severity, explanation, top_contributors):
                aid = self.next_id
                self.next_id += 1
                self.records[aid] = {
                    "severity": severity,
                    "score": anomaly_score,
                    "updates": 0,
                }
                return aid

            def update_ai_anomaly(self, anomaly_id, last_seen, anomaly_score, severity, explanation, top_contributors):
                if anomaly_id in self.records:
                    self.records[anomaly_id]["severity"] = severity
                    self.records[anomaly_id]["score"] = anomaly_score
                    self.records[anomaly_id]["updates"] += 1

            def resolve_ai_anomaly(self, anomaly_id):
                self.resolved_ids.add(anomaly_id)

        mock_storage = MockStorage()

        # Warm up
        for m in generate_synthetic_clean_metrics(40):
            detector.evaluate(m, storage=mock_storage)
        assert detector.status == "ACTIVE"

        medium_anomaly = {"cpu_percent": 30.0, "ram_percent": 60.0, "disk_percent": 45.0, "net_upload_rate": 15000.0, "net_download_rate": 40000.0}
        severe_critical = {"cpu_percent": 84.0, "ram_percent": 84.0, "disk_percent": 85.0, "net_upload_rate": 90000000.0, "net_download_rate": 90000000.0}
        clean_normal = {"cpu_percent": 15.0, "ram_percent": 50.0, "disk_percent": 45.0, "net_upload_rate": 10000.0, "net_download_rate": 40000.0}

        # Cycle 1: First medium anomaly reading -> debouncing (not yet opened in DB)
        res1 = detector.evaluate(medium_anomaly, storage=mock_storage)
        assert res1.event_action is None
        assert res1.active_anomaly_id is None

        # Cycle 2: Second consecutive medium reading -> OPENS ANOMALY in DB!
        res2 = detector.evaluate(medium_anomaly, storage=mock_storage)
        assert res2.event_action == "OPENED"
        assert res2.active_anomaly_id == 1
        assert len(mock_storage.records) == 1

        # Cycle 3: Critical reading 1 -> score updates, severity stays medium until debounced
        res3 = detector.evaluate(severe_critical, storage=mock_storage)
        assert res3.active_anomaly_id == 1
        assert len(mock_storage.records) == 1  # ZERO duplicates!

        # Cycle 4: Critical reading 2
        res4 = detector.evaluate(severe_critical, storage=mock_storage)
        assert res4.active_anomaly_id == 1
        assert len(mock_storage.records) == 1

        # Cycle 5: Critical reading 3 (consecutive_critical >= 3) -> UPGRADE TO CRITICAL!
        res5 = detector.evaluate(severe_critical, storage=mock_storage)
        assert res5.active_anomaly_id == 1
        assert res5.severity == "critical"
        assert res5.event_action == "UPGRADED"
        assert len(mock_storage.records) == 1  # Still exactly 1 record!

        # Cycles 6, 7, 8: Clean normal readings -> Auto-recovery on cycle 8 (3 consecutive)
        detector.evaluate(clean_normal, storage=mock_storage)
        detector.evaluate(clean_normal, storage=mock_storage)
        res8 = detector.evaluate(clean_normal, storage=mock_storage)

        assert res8.event_action == "RESOLVED"
        assert res8.active_anomaly_id is None
        assert 1 in mock_storage.resolved_ids


# =============================================================================
# 5. Historical Bootstrap & Threshold Quarantine
# =============================================================================

class TestHistoricalBootstrapAndQuarantine:
    def test_bootstrap_quarantines_threshold_alert_periods(self):
        """Historical records within +/- 60s of a threshold alert must be quarantined and excluded."""
        class MockStorageWithHistory:
            def __init__(self):
                self.base_time = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
                self.metrics = []
                # 60 clean records (minutes 0 to 5)
                for i in range(60):
                    ts = (self.base_time + timedelta(seconds=i * 5)).isoformat()
                    self.metrics.append({"timestamp": ts, "cpu_percent": 15.0, "ram_percent": 50.0, "disk_percent": 45.0, "net_upload_rate": 1000.0, "net_download_rate": 2000.0})

                # Threshold alert occurred at minute 2 (sample 24)
                alert_time = (self.base_time + timedelta(seconds=24 * 5)).isoformat()
                self.alerts = [{"timestamp": alert_time, "metric_name": "cpu", "value": 90.0, "resolved": 1}]

            def get_recent_metrics(self, limit):
                return self.metrics

            def get_alerts(self, status, limit):
                return self.alerts

        storage = MockStorageWithHistory()
        config = AnomalyDetectorConfig(min_samples_for_training=40)
        detector = AnomalyDetector(config=config)

        ingested = detector.bootstrap_from_storage(storage)
        # Total was 60. Alert was at 120s. Quarantine is [60s, 180s] -> 25 snapshots quarantined!
        # Usable is 60 - 25 = 35 < 40 minimum!
        assert ingested == 35
        # Insufficient clean samples: must remain WARMING_UP!
        assert detector.status == "WARMING_UP"


# =============================================================================
# 6. Zero Variance & Fail-Safe Isolation
# =============================================================================

class TestZeroVarianceAndFailSafe:
    def test_constant_features_do_not_cause_division_by_zero(self):
        """When all metrics remain strictly constant, preprocessor and model must not divide by zero."""
        constant_metrics = [
            {"cpu_percent": 10.0, "ram_percent": 50.0, "disk_percent": 45.0, "net_upload_rate": 0.0, "net_download_rate": 0.0}
            for _ in range(50)
        ]
        vectors = [FeaturePreprocessor.extract_vector(m) for m in constant_metrics]
        model = IsolationForestModel(random_state=42)
        # Fitting on zero-variance data
        model.train_and_calibrate(vectors[:35], vectors[35:])

        score, _ = model.score_vector(vectors[0])
        assert 0.0 <= score <= 1.0

    def test_exploding_model_fails_safe_without_crashing(self):
        """If the model raises an unexpected exception, detector sets DEGRADED and returns safely."""
        detector = AnomalyDetector()
        detector.status = "ACTIVE"
        detector.model.score_vector = lambda v: (_ for _ in ()).throw(RuntimeError("Unexpected model explosion"))

        valid_metric = {"cpu_percent": 15.0, "ram_percent": 50.0, "disk_percent": 45.0, "net_upload_rate": 1000.0, "net_download_rate": 2000.0}
        res = detector.evaluate(valid_metric)

        assert res.status == "DEGRADED"
        assert res.is_anomaly is False
