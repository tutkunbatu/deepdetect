"""
deepdetect - Model selection experiments

    python -m model.experiments

Compares feature sets and class weights on a validation split taken from the
training data. The held-out test set is never touched here.
"""

import argparse
import json
import time

import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from model.feature_config import EXPERIMENTS_ARTIFACT, FEATURE_COLS
from model.train import (
    DEFAULT_CSV, SEED, _write_json, build_classifier, evaluate,
    load_dataset, softened_weights, split,
)

NO_PORT = [f for f in FEATURE_COLS if f != "dst_port"]
NO_STD = [f for f in FEATURE_COLS if f != "pkt_len_std"]

EXPERIMENTS = {
    "all features":                 (FEATURE_COLS, {}),
    "without destination port":     (NO_PORT, {}),
    "destination port only":        (["dst_port"], {}),
    "without packet length std":    (NO_STD, {}),
    "all features, balanced":       (FEATURE_COLS, {"class_weight": "balanced"}),
    "all features, sqrt weights":   (FEATURE_COLS, {"class_weight": 0.5}),
    "all features, mild weights":   (FEATURE_COLS, {"class_weight": 0.25}),
    "all features, deeper trees":   (FEATURE_COLS, {"max_depth": None, "min_samples_leaf": 1}),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=DEFAULT_CSV)
    parser.add_argument("--trees", type=int, default=40)
    args = parser.parse_args()

    df, _ = load_dataset(args.data)
    encoder = LabelEncoder()
    y = encoder.fit_transform(df["label"])
    classes = encoder.classes_.tolist()
    train_idx, _test_idx = split(y)
    fit_idx, val_idx = train_test_split(
        train_idx, test_size=0.2, random_state=SEED, stratify=y[train_idx],
    )

    results = {}
    for name, (features, params) in EXPERIMENTS.items():
        start = time.time()
        params = dict(params)
        if isinstance(params.get("class_weight"), float):
            params["class_weight"] = softened_weights(y[fit_idx], params["class_weight"])
        X = df[features].to_numpy(dtype=np.float64)
        clf = build_classifier(n_estimators=args.trees, **params).fit(X[fit_idx], y[fit_idx])
        metrics = evaluate(y[val_idx], clf.predict(X[val_idx]), classes)
        results[name] = {k: metrics[k] for k in ("accuracy", "macro_f1", "attack_vs_normal", "per_class")}
        summary = {c: (m["precision"], m["recall"]) for c, m in metrics["per_class"].items()}
        print(f"\n{name}: macro F1 {metrics['macro_f1']} {metrics['attack_vs_normal']} "
              f"[{time.time() - start:.0f}s]\n  {json.dumps(summary)}", flush=True)

    _write_json(EXPERIMENTS_ARTIFACT, {
        "split": "validation (20% of the training data)",
        "trees": args.trees,
        "results": results,
    })


if __name__ == "__main__":
    main()
