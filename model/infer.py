"""
deepdetect - Model inference
"""

import json
import os

import joblib
import numpy as np

from model.explain import explain_prediction
from model.feature_config import (
    ENCODER_ARTIFACT, FEATURE_COLS, METADATA_ARTIFACT, MODEL_ARTIFACT,
)

_BASE = os.path.dirname(os.path.abspath(__file__))
_MODEL = None
_ENCODER = None
_METADATA: dict = {}


class ModelUnavailable(RuntimeError):
    """No trained model is installed."""


def _artifact(rel: str) -> str:
    return os.path.join(_BASE, rel)


def load_model() -> bool:
    """Load the trained model. Returns False if there isn't one."""
    global _MODEL, _ENCODER, _METADATA
    paths = [_artifact(p) for p in (MODEL_ARTIFACT, ENCODER_ARTIFACT, METADATA_ARTIFACT)]
    if not all(os.path.exists(p) for p in paths):
        return False

    with open(paths[2], encoding="utf-8") as f:
        metadata = json.load(f)
    if metadata.get("feature_cols") != FEATURE_COLS:
        raise RuntimeError("Model was trained on different features. Run: python -m model.train")

    # joblib files can execute code: only ever load the project's own artifact.
    _MODEL, _ENCODER, _METADATA = joblib.load(paths[0]), joblib.load(paths[1]), metadata
    return True


def _require_model():
    if _MODEL is None and not load_model():
        raise ModelUnavailable("No trained model found. Run: python -m model.train")
    return _MODEL, _ENCODER


def get_metadata() -> dict:
    _require_model()
    return _METADATA


def _matrix(flows: list[dict]) -> np.ndarray:
    # A missing feature is a bug, so let it raise instead of defaulting to 0.
    return np.array([[flow[col] for col in FEATURE_COLS] for flow in flows], dtype=np.float64)


def predict_batch(flows: list[dict]) -> list[dict]:
    """Classify flows, without explanations."""
    if not flows:
        return []
    model, encoder = _require_model()
    probabilities = model.predict_proba(_matrix(flows))
    best = probabilities.argmax(axis=1)
    return [
        {
            "label": str(label),
            "confidence": round(float(row[i]), 3),
            "model_version": _METADATA.get("model_version", "unknown"),
            "shap_explanation": [],
        }
        for label, row, i in zip(encoder.inverse_transform(best), probabilities, best)
    ]


def predict_flow(flow: dict) -> dict:
    """Classify one flow and explain the prediction."""
    model, encoder = _require_model()
    prediction = predict_batch([flow])[0]
    class_index = list(encoder.classes_).index(prediction["label"])
    prediction["shap_explanation"] = explain_prediction(_matrix([flow]), model, class_index)
    return prediction
