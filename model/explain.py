"""
deepdetect - SHAP explanations

A positive SHAP value means the feature supports the *predicted class*, whatever
that class is. It does not mean "looks like an attack".
"""

import logging

import numpy as np
import shap

from model.feature_config import FEATURE_COLS, FEATURE_DISPLAY_NAMES

logger = logging.getLogger(__name__)
_CACHE: dict = {}   # holds the explainer for the loaded model


def _get_explainer(model):
    if _CACHE.get("model") is not model:
        _CACHE.update(model=model, explainer=shap.TreeExplainer(model))
    return _CACHE["explainer"]


def class_shap_values(X: np.ndarray, model, class_index: int) -> tuple[np.ndarray, float]:
    """SHAP values and base value of one class, for a single-row X."""
    explainer = _get_explainer(model)
    values = np.asarray(explainer.shap_values(X))   # (samples, features, classes)
    if values.shape != (1, X.shape[1], len(model.classes_)):
        raise ValueError(f"Unexpected SHAP output shape {values.shape}")
    return values[0, :, class_index], float(explainer.expected_value[class_index])


def explain_prediction(X: np.ndarray, model, class_index: int, top_n: int = 3) -> list[dict]:
    """The top_n features that most influenced the predicted class."""
    try:
        values, _ = class_shap_values(X, model, class_index)
    except Exception:
        # An explanation is optional; the prediction is still valid without it.
        logger.exception("SHAP explanation failed")
        return []

    return [
        {
            "feature": FEATURE_COLS[i],
            "display_name": FEATURE_DISPLAY_NAMES[FEATURE_COLS[i]],
            "shap_value": round(float(values[i]), 5),
            "direction": "supports" if values[i] > 0 else "opposes",
            "feature_value": round(float(X[0, i]), 4),
        }
        for i in np.argsort(-np.abs(values))[:top_n]
    ]
