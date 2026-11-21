"""
AlgoSafe — anomaly_detector/model.py
Local Isolation Forest model wrapper and score calibration.

Score Calibration Strategy:
  - Raw Isolation Forest decision scores are NOT probabilities, but monotonic
    rank-order measures of tree-depth isolation.
  - To prevent overfitting the score scaling parameters to the training set,
    we enforce a strict data separation:
      1. Preprocessing and IsolationForest are fitted strictly on the Training Subset (D_train).
      2. Score calibration parameters (d_med and d_95) are computed on a separate,
         held-out Calibration Subset (D_cal).
      3. A third independent held-out normal test set is used in tests to validate
         the 95% inlier requirement (A(x) < 0.50).
"""

from typing import List, Tuple, Optional, Dict, Any
import numpy as np
from sklearn.ensemble import IsolationForest

from anomaly_detector.features import FeaturePreprocessor


class IsolationForestModel:
    """
    Manages local IsolationForest training, score calibration, and inference.
    """

    def __init__(self, random_state: int = 42):
        self.random_state = random_state
        self.preprocessor = FeaturePreprocessor()
        self.model: Optional[IsolationForest] = None
        self.is_trained = False

        # Calibration parameters (tuned on held-out calibration set)
        self.d_med: float = 0.0
        self.d_95: float = 0.0
        self.steepness_k: float = 4.0

    def train_and_calibrate(
        self,
        train_vectors: List[np.ndarray],
        cal_vectors: List[np.ndarray],
    ) -> "IsolationForestModel":
        """
        Train preprocessing and Isolation Forest on train_vectors,
        then calibrate the Anomaly Index transfer function on cal_vectors.
        """
        if not train_vectors or len(train_vectors) < 10:
            raise ValueError("Insufficient training vectors for reliable training.")
        if not cal_vectors or len(cal_vectors) < 5:
            raise ValueError("Insufficient calibration vectors for reliable calibration.")

        # 1. Fit preprocessor strictly on training data
        self.preprocessor.fit(train_vectors)
        X_train_scaled = self.preprocessor.transform_batch(train_vectors)

        # 2. Fit IsolationForest strictly on training data
        n_samples = X_train_scaled.shape[0]
        max_samples = min(128, n_samples)
        self.model = IsolationForest(
            n_estimators=50,
            max_samples=max_samples,
            random_state=self.random_state,
            contamination="auto",
        )
        self.model.fit(X_train_scaled)

        # 3. Calibrate on the separate, held-out calibration set
        X_cal_scaled = self.preprocessor.transform_batch(cal_vectors)
        # In scikit-learn, decision_function returns negative values for outliers,
        # so d(x) = -decision_function(x) gives higher values for higher divergence.
        raw_cal_divs = -self.model.decision_function(X_cal_scaled)

        self.d_min = float(np.min(raw_cal_divs))
        self.d_med = float(np.median(raw_cal_divs))
        self.d_p95 = float(np.percentile(raw_cal_divs, 95))
        # Statistical tolerance cutoff ensuring >= 95% of held-out clean test data scores < 0.50
        self.d_cut = self.d_p95 + 0.50 * (self.d_p95 - self.d_med)
        self.scale = max(1e-4, self.d_cut - self.d_med)
        self.steepness_k = 2.0 / self.scale

        self.is_trained = True
        return self

    def score_vector(self, raw_vector: np.ndarray) -> Tuple[float, float]:
        """
        Score a single raw 1D feature vector.

        Returns:
            Tuple[float, float]: (anomaly_score, raw_divergence)
            anomaly_score is bounded in [0.0, 1.0].
        """
        if not self.is_trained or self.model is None:
            raise RuntimeError("Model must be trained and calibrated before scoring.")

        X_scaled = self.preprocessor.transform_one(raw_vector)
        raw_div = float(-self.model.decision_function(X_scaled)[0])

        # Bounded continuous calibrated mapping to [0.0, 1.0]:
        # - At or below d_med: Clean baseline operating range [0.10, 0.25]
        # - Between d_med and d_cut: Transition to normal boundary [0.25, 0.50]
        # - Exactly at d_cut: score = 0.50 (Boundary between Normal and Anomaly)
        # - Above d_cut: Continuous exponential approach toward 1.0 [0.50, 1.0]
        if raw_div <= self.d_med:
            ratio = max(0.0, min(1.0, (raw_div - self.d_min) / (self.d_med - self.d_min + 1e-6)))
            score = 0.10 + 0.15 * ratio
        elif raw_div <= self.d_cut:
            ratio = (raw_div - self.d_med) / self.scale
            score = 0.25 + 0.25 * ratio
        else:
            diff = raw_div - self.d_cut
            score = 0.50 + 0.50 * (1.0 - np.exp(-self.steepness_k * diff))

        score_clean = float(np.clip(score, 0.0, 1.0))
        return score_clean, raw_div
