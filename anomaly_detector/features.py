"""
AlgoSafe — anomaly_detector/features.py
Feature extraction and preprocessing for local AI anomaly detection.

Features:
  Strictly 5 approved numeric telemetry metrics:
    1. cpu_percent       (0 - 100%)
    2. ram_percent       (0 - 100%)
    3. disk_percent      (0 - 100%)
    4. net_upload_rate   (bytes/sec, log1p-transformed)
    5. net_download_rate (bytes/sec, log1p-transformed)

Scaling Approach:
  - Network rates span exponential magnitudes (0 B/s to >100 MB/s); we apply
    log1p: ln(1 + rate) before fitting scalers, compressing heavy tails.
  - Percentage metrics are normalized via MinMax scaling with [0.0, 100.0] bounds.
  - Network rates are scaled using RobustScaler (median and interquartile range)
    fitted strictly on the training subset.
  - Epsilon smoothing (eps = 1e-6) prevents division-by-zero on constant features.
"""

import math
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
from sklearn.preprocessing import RobustScaler

APPROVED_FEATURE_NAMES = [
    "cpu_percent",
    "ram_percent",
    "disk_percent",
    "net_upload_rate",
    "net_download_rate",
]


class FeaturePreprocessor:
    """
    Extracts and scales the 5 approved numeric telemetry features.
    Guarantees:
      - Fits preprocessing exclusively on the training subset.
      - Applies log1p to network rates prior to fitting.
      - Epsilon smoothing prevents zero-variance division errors.
    """

    def __init__(self):
        self.scaler = RobustScaler()
        self.is_fitted = False
        self.feature_means: Optional[np.ndarray] = None
        self.feature_stds: Optional[np.ndarray] = None
        self.feature_names = APPROVED_FEATURE_NAMES

    @staticmethod
    def extract_vector(metric: Union[Dict[str, Any], Any]) -> Optional[np.ndarray]:
        """
        Extract the 5 approved numeric features from a metric snapshot.
        Returns a 1D numpy array of float64, or None if values are missing/invalid.
        """
        if metric is None:
            return None

        # Handle dataclass or dict
        if hasattr(metric, "__dict__") and not isinstance(metric, dict):
            m_dict = metric.__dict__
        elif isinstance(metric, dict):
            m_dict = metric
        else:
            return None

        try:
            cpu = float(m_dict.get("cpu_percent"))
            ram = float(m_dict.get("ram_percent"))
            disk = float(m_dict.get("disk_percent"))
            upload = float(m_dict.get("net_upload_rate"))
            download = float(m_dict.get("net_download_rate"))

            # Check for NaN, Inf, or negative rates
            for val in (cpu, ram, disk, upload, download):
                if math.isnan(val) or math.isinf(val):
                    return None

            if cpu < 0 or cpu > 100 or ram < 0 or ram > 100 or disk < 0 or disk > 100:
                return None

            if upload < 0 or download < 0:
                return None

            # Apply log1p to network rates before scaling
            upload_log = float(np.log1p(upload))
            download_log = float(np.log1p(download))

            # Percentage scaling to [0, 1]
            return np.array([
                cpu / 100.0,
                ram / 100.0,
                disk / 100.0,
                upload_log,
                download_log,
            ], dtype=np.float64)

        except (ValueError, TypeError):
            return None

    def fit(self, training_vectors: List[np.ndarray]) -> "FeaturePreprocessor":
        """
        Fit scalers and baseline statistics exclusively on training vectors.
        """
        if not training_vectors or len(training_vectors) < 5:
            raise ValueError("Insufficient training vectors to fit preprocessor.")

        X = np.vstack(training_vectors)
        self.scaler.fit(X)

        # Baseline mean and standard deviation for Z-score explanations
        self.feature_means = np.mean(X, axis=0)
        # Epsilon smoothing prevents std = 0 on constant features
        self.feature_stds = np.std(X, axis=0) + 1e-6
        self.is_fitted = True
        return self

    def transform_one(self, vector: np.ndarray) -> np.ndarray:
        """Transform a single 1D feature vector using the fitted scaler."""
        if not self.is_fitted:
            raise RuntimeError("Preprocessor must be fitted before transform.")
        X_2d = vector.reshape(1, -1)
        return self.scaler.transform(X_2d)

    def transform_batch(self, vectors: List[np.ndarray]) -> np.ndarray:
        """Transform a batch of 1D feature vectors."""
        if not self.is_fitted:
            raise RuntimeError("Preprocessor must be fitted before transform.")
        X_2d = np.vstack(vectors)
        return self.scaler.transform(X_2d)
