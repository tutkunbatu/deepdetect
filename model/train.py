"""
deepdetect - Model training and evaluation

    python -m model.train                      # uses model/data/CICIDS2017.csv
    python -m model.train --data path/to.csv

Trains on 80% of CICIDS2017 and evaluates on every row of the held-out 20%.
Settings were chosen on a validation split; see model/experiments.py.
"""

import argparse
import json
import os
import re

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from model.feature_config import (
    ALERT_THRESHOLD, ENCODER_ARTIFACT, EVALUATION_ARTIFACT, FEATURE_COLS,
    METADATA_ARTIFACT, MODEL_ARTIFACT,
)

MODEL_VERSION = "3.0.0"
SEED = 42
# Best macro F1 on the validation split. "Balanced" (1.0) finds far more web
# attacks, but raises about five times as many false positives.
CLASS_WEIGHT_POWER = 0.25
_BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CSV = os.path.join(_BASE, "data", "CICIDS2017.csv")

CICIDS_COLUMNS = {
    "Flow Duration":               "flow_duration",
    "Total Fwd Packets":           "pkt_fwd",
    "Total Backward Packets":      "pkt_bwd",
    "Total Length of Fwd Packets": "bytes_fwd",
    "Total Length of Bwd Packets": "bytes_bwd",
    "Packet Length Mean":          "pkt_len_mean",
    "Packet Length Std":           "pkt_len_std",
    "Max Packet Length":           "pkt_len_max",
    "Fwd IAT Mean":                "fwd_iat_mean",
    "Bwd IAT Mean":                "bwd_iat_mean",
    "Flow Bytes/s":                "flow_bytes_per_sec",
    "Flow Packets/s":              "flow_pkts_per_sec",
    "Down/Up Ratio":               "down_up_ratio",
    "Destination Port":            "dst_port",
    "Label":                       "label",
}

# Keys are normalised by _normalise_label(). None means "exclude these rows".
LABEL_MAP = {
    "benign":                   "Normal",
    "dos hulk":                 "DoS",
    "dos goldeneye":            "DoS",
    "dos slowloris":            "DoS",
    "dos slowhttptest":         "DoS",
    "ddos":                     "DDoS",
    "portscan":                 "Port Scan",
    "ftp patator":              "Brute Force",
    "ssh patator":              "Brute Force",
    "bot":                      "Botnet",
    "web attack brute force":   "Web Attack",
    "web attack xss":           "Web Attack",
    "web attack sql injection": "Web Attack",
    "infiltration":             "Infiltration",
    "heartbleed":               None,   # 11 rows: too few to train or evaluate
}


def _normalise_label(raw: str) -> str:
    """The dash in 'Web Attack – XSS' is corrupted in many copies of the CSV."""
    return re.sub(r"[^A-Za-z0-9]+", " ", str(raw)).strip().lower()


def map_labels(raw: pd.Series) -> pd.Series:
    """Map dataset labels to classes. Unknown labels are an error, never 'Normal'."""
    keys = {value: _normalise_label(value) for value in raw.unique()}
    unknown = sorted(str(v) for v, k in keys.items() if k not in LABEL_MAP)
    if unknown:
        raise ValueError(f"Unknown labels in dataset: {unknown}")
    return raw.map({value: LABEL_MAP[k] for value, k in keys.items()})


def _clean_column(name: str) -> str:
    return name.replace("\ufeff", "").strip()


def load_dataset(path: str) -> tuple[pd.DataFrame, dict]:
    """Return the cleaned dataset and an account of every row removed."""
    print(f"Loading {path} ...")
    df = pd.read_csv(
        path,
        usecols=lambda c: _clean_column(c) in CICIDS_COLUMNS,
        encoding_errors="replace",
    )
    df.columns = [CICIDS_COLUMNS[_clean_column(c)] for c in df.columns]
    missing = set(CICIDS_COLUMNS.values()) - set(df.columns)
    if missing:
        raise ValueError(f"Dataset is missing columns: {sorted(missing)}")

    rows = {"raw": len(df)}
    df["label"] = map_labels(df["label"])

    keep = df["label"].notna()
    rows["removed_heartbleed"] = int((~keep).sum())
    df = df[keep]

    # Zero-duration flows have infinite rates.
    keep = np.isfinite(df[FEATURE_COLS]).all(axis=1)
    rows["removed_nan_or_infinite"] = int((~keep).sum())
    df = df[keep]

    keep = (df[FEATURE_COLS] >= 0).all(axis=1)
    rows["removed_negative"] = int((~keep).sum())
    df = df[keep].reset_index(drop=True)

    rows["used"] = len(df)
    rows["per_class"] = {k: int(v) for k, v in df["label"].value_counts().items()}
    print(json.dumps(rows, indent=2))
    return df, rows


def split(y: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Stratified 80/20 split, returned as row indices."""
    return train_test_split(np.arange(len(y)), test_size=0.2, random_state=SEED, stratify=y)


def softened_weights(y: np.ndarray, power: float) -> dict:
    """'balanced' weights raised to a power: 0 is unweighted, 1 is 'balanced'."""
    counts = np.bincount(y)
    return {i: float((len(y) / (len(counts) * c)) ** power) for i, c in enumerate(counts)}


def build_classifier(**overrides) -> RandomForestClassifier:
    params = dict(
        n_estimators=100,
        max_depth=25,
        min_samples_leaf=2,
        class_weight=None,
        n_jobs=max(1, (os.cpu_count() or 2) // 2),
        random_state=SEED,
    )
    params.update(overrides)
    return RandomForestClassifier(**params)


def evaluate(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict:
    """Metrics that matter for an IDS, not just accuracy."""
    ids = range(len(classes))
    report = classification_report(
        y_true, y_pred, labels=ids, target_names=classes, output_dict=True, zero_division=0,
    )
    normal = classes.index("Normal")
    is_attack, flagged = y_true != normal, y_pred != normal
    true_positives = int((is_attack & flagged).sum())
    false_positives = int((~is_attack & flagged).sum())
    return {
        "rows": len(y_true),
        "accuracy": round(float((y_true == y_pred).mean()), 4),
        "always_normal_accuracy": round(float((~is_attack).mean()), 4),
        "macro_f1": round(report["macro avg"]["f1-score"], 4),
        "attack_vs_normal": {
            "precision": round(true_positives / max(true_positives + false_positives, 1), 4),
            "recall": round(true_positives / max(int(is_attack.sum()), 1), 4),
            "false_positives_per_10k_normal": round(1e4 * false_positives / max(int((~is_attack).sum()), 1), 2),
        },
        "per_class": {
            c: {
                "precision": round(report[c]["precision"], 4),
                "recall": round(report[c]["recall"], 4),
                "f1": round(report[c]["f1-score"], 4),
                "support": int(report[c]["support"]),
            } for c in classes
        },
        "confusion_matrix": {
            "classes": classes,
            "rows_true_columns_predicted": confusion_matrix(y_true, y_pred, labels=ids).tolist(),
        },
    }


def evaluate_alerts(y_true: np.ndarray, y_pred: np.ndarray, score: np.ndarray, classes: list[str]) -> dict:
    """An attack prediction only raises an alert when its score is high enough."""
    normal = classes.index("Normal")
    alerted = (y_pred != normal) & (score >= ALERT_THRESHOLD)
    return {
        "threshold": ALERT_THRESHOLD,
        "share_alerted": {
            c: round(float(alerted[y_true == i].mean()), 4) for i, c in enumerate(classes) if i != normal
        },
        "false_alerts_per_10k_normal": round(1e4 * float(alerted[y_true == normal].mean()), 2),
    }


def seen_in_training(X: np.ndarray, train: np.ndarray, test: np.ndarray) -> np.ndarray:
    """True for test rows whose exact feature vector also occurs in training."""
    hashes = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    return np.isin(hashes[test], hashes[train])


def _write_json(rel_path: str, data: dict) -> None:
    path = os.path.join(_BASE, rel_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def main():
    parser = argparse.ArgumentParser(description="Train and evaluate deepdetect")
    parser.add_argument("--data", default=DEFAULT_CSV, help="CICIDS2017 CSV file")
    args = parser.parse_args()
    if not os.path.exists(args.data):
        parser.error(f"{args.data} not found. See 'Dataset' in README.md.")

    df, rows = load_dataset(args.data)
    encoder = LabelEncoder()
    y = encoder.fit_transform(df["label"])
    X = df[FEATURE_COLS].to_numpy(dtype=np.float64)
    del df
    classes = encoder.classes_.tolist()
    train_idx, test_idx = split(y)

    clf = build_classifier(class_weight=softened_weights(y[train_idx], CLASS_WEIGHT_POWER))
    print(f"Training on {len(train_idx):,} rows ...")
    clf.fit(X[train_idx], y[train_idx])

    print(f"Evaluating on all {len(test_idx):,} held-out rows ...")
    probabilities = clf.predict_proba(X[test_idx])
    y_pred = probabilities.argmax(axis=1)
    result = evaluate(y[test_idx], y_pred, classes)
    seen = seen_in_training(X, train_idx, test_idx)
    unseen = evaluate(y[test_idx][~seen], y_pred[~seen], classes)
    evaluation = {
        "dataset_rows": rows,
        "test": result,
        "test_alerts": evaluate_alerts(y[test_idx], y_pred, probabilities.max(axis=1), classes),
        "test_excluding_vectors_seen_in_training": {
            "share_of_test_rows_seen": round(float(seen.mean()), 4),
            **{k: unseen[k] for k in ("rows", "accuracy", "macro_f1", "attack_vs_normal")},
        },
    }

    importances = sorted(
        zip(FEATURE_COLS, clf.feature_importances_), key=lambda x: x[1], reverse=True,
    )
    metadata = {
        "model_version": MODEL_VERSION,
        "dataset": "CICIDS2017",
        "feature_cols": FEATURE_COLS,
        "classes": classes,
        "accuracy": result["accuracy"],
        "macro_f1": result["macro_f1"],
        "per_class_f1": {c: m["f1"] for c, m in result["per_class"].items()},
        "top10_features": [
            {"feature": f, "importance": round(float(i), 5)} for f, i in importances[:10]
        ],
    }

    _write_json(EVALUATION_ARTIFACT, evaluation)
    _write_json(METADATA_ARTIFACT, metadata)
    joblib.dump(clf, os.path.join(_BASE, MODEL_ARTIFACT), compress=3)
    joblib.dump(encoder, os.path.join(_BASE, ENCODER_ARTIFACT))
    print(json.dumps({k: v for k, v in result.items() if k != "confusion_matrix"}, indent=2))


if __name__ == "__main__":
    main()
