"""
AlgoSafe — anomaly_detector
Local AI Anomaly Detection package using scikit-learn Isolation Forest.

Exposes:
  - AnomalyDetector: Main coordinator managing warm-up, baseline, and scoring
  - AnomalyDetectorConfig: Configuration parameters
  - AnomalyResult: Scored snapshot container
  - FeaturePreprocessor: 5-feature extraction & log1p scaling
  - IsolationForestModel: Local Isolation Forest wrapper with score calibration
  - explain_divergence: Deterministic LLM-free feature contribution explainer
"""

from anomaly_detector.features import FeaturePreprocessor, APPROVED_FEATURE_NAMES
from anomaly_detector.model import IsolationForestModel
from anomaly_detector.explainer import explain_divergence
from anomaly_detector.detector import AnomalyDetector, AnomalyDetectorConfig, AnomalyResult

__all__ = [
    "AnomalyDetector",
    "AnomalyDetectorConfig",
    "AnomalyResult",
    "FeaturePreprocessor",
    "IsolationForestModel",
    "explain_divergence",
    "APPROVED_FEATURE_NAMES",
]
