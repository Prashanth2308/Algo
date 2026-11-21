"""
AlgoSafe — anomaly_detector/explainer.py
Deterministic, LLM-free feature contribution explainer.

Approach:
  - Compares the observed feature vector against the baseline mean and standard deviation:
      Z_i = |x_i - mu_i| / (sigma_i + eps)
  - Features with Z >= 2.0 (>= 2 standard deviations from baseline) are ranked
    as significant contributors.
  - Generates clear, human-readable explanations via deterministic templates
    with zero hallucination risk and zero external API dependencies.
"""

from typing import List, Dict, Any, Tuple
import numpy as np
from anomaly_detector.features import APPROVED_FEATURE_NAMES, FeaturePreprocessor


FEATURE_HUMAN_LABELS = {
    "cpu_percent": "CPU utilization",
    "ram_percent": "RAM usage",
    "disk_percent": "Disk space utilization",
    "net_upload_rate": "Network upload rate",
    "net_download_rate": "Network download rate",
}


def explain_divergence(
    raw_vector: np.ndarray,
    preprocessor: FeaturePreprocessor,
    top_n: int = 3,
) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Generate a deterministic explanation of which metrics contributed
    most significantly to an observed anomaly score.

    Returns:
        Tuple[str, List[Dict]]: (human_readable_explanation, top_contributors)
    """
    if not preprocessor.is_fitted or preprocessor.feature_means is None or preprocessor.feature_stds is None:
        return "Baseline statistics are not yet calibrated.", []

    means = preprocessor.feature_means
    stds = preprocessor.feature_stds

    # Compute Z-score deviations
    deviations = np.abs(raw_vector - means) / stds

    contributors = []
    for idx, name in enumerate(APPROVED_FEATURE_NAMES):
        z_score = float(deviations[idx])
        raw_val = float(raw_vector[idx])
        contributors.append({
            "feature": name,
            "label": FEATURE_HUMAN_LABELS.get(name, name),
            "deviation_sigma": round(z_score, 1),
            "raw_value": round(raw_val, 2),
        })

    # Sort descending by sigma deviation
    contributors.sort(key=lambda c: c["deviation_sigma"], reverse=True)
    top_contributors = contributors[:top_n]

    # Synthesize template explanation
    significant = [c for c in top_contributors if c["deviation_sigma"] >= 2.0]

    if not significant:
        # Multi-variate correlation divergence without any single massive outlier
        c1, c2 = top_contributors[0], top_contributors[1]
        explanation = (
            f"Multi-dimensional behavioral shift detected across {c1['label']} "
            f"({c1['deviation_sigma']}σ) and {c2['label']} ({c2['deviation_sigma']}σ)."
        )
    elif len(significant) == 1:
        s = significant[0]
        explanation = (
            f"Unusual divergence primarily driven by {s['label']} "
            f"at {s['deviation_sigma']}σ above baseline pattern."
        )
    else:
        parts = [f"{s['label']} ({s['deviation_sigma']}σ)" for s in significant[:2]]
        explanation = (
            f"Joint multi-metric divergence detected: {' coinciding with '.join(parts)}."
        )

    return explanation, top_contributors
