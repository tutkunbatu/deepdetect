import numpy as np
import pandas as pd
import pytest

from model.explain import class_shap_values
from model.feature_config import FEATURE_COLS
from model.train import CICIDS_COLUMNS, evaluate, evaluate_alerts, load_dataset, map_labels


@pytest.mark.parametrize("dash", ["–", "\ufffd", "\x96", "-"])
def test_web_attacks_are_mapped_whatever_the_dash(dash):
    raw = pd.Series([f"Web Attack {dash} XSS", f"Web Attack {dash} Sql Injection", "BENIGN"])
    assert map_labels(raw).tolist() == ["Web Attack", "Web Attack", "Normal"]


def test_unknown_labels_are_an_error():
    with pytest.raises(ValueError, match="Unknown labels.*Mystery"):
        map_labels(pd.Series(["BENIGN", "Mystery"]))


def test_load_dataset_accounts_for_every_row(tmp_path):
    rows = pd.DataFrame(1.0, index=range(5), columns=[c for c in CICIDS_COLUMNS if c != "Label"])
    rows["Label"] = ["BENIGN", "Heartbleed", "DDoS", "Bot", "PortScan"]
    rows.loc[2, "Flow Bytes/s"] = np.inf
    rows.loc[3, "Flow Duration"] = -1
    path = tmp_path / "data.csv"
    rows.rename(columns=lambda c: f" {c}").to_csv(path, index=False)

    df, counts = load_dataset(str(path))
    assert df["label"].tolist() == ["Normal", "Port Scan"]
    removed = sum(v for k, v in counts.items() if k.startswith("removed_"))
    assert (removed, counts["raw"], counts["used"]) == (3, 5, 2)


def test_evaluate_alert_metrics():
    classes = ["DoS", "Normal", "Port Scan"]
    y_true = np.array([0, 0, 1, 1, 1, 1, 2])
    y_pred = np.array([0, 2, 1, 1, 1, 0, 1])
    # 2 of 3 attacks flagged (one under the wrong name), 1 of 4 normal flows flagged
    assert evaluate(y_true, y_pred, classes)["attack_vs_normal"] == {
        "precision": 0.6667, "recall": 0.6667, "false_positives_per_10k_normal": 2500.0,
    }


def test_only_high_scores_count_as_alerts():
    classes = ["DoS", "Normal"]
    y_true, y_pred = np.array([0, 0, 1, 1]), np.array([0, 0, 0, 1])
    result = evaluate_alerts(y_true, y_pred, np.array([0.9, 0.6, 0.95, 0.99]), classes)
    assert result["share_alerted"] == {"DoS": 0.5}
    assert result["false_alerts_per_10k_normal"] == 5000.0


def test_shap_values_add_up_to_the_predicted_probability(tiny_model):
    model, _ = tiny_model
    X = np.full((1, len(FEATURE_COLS)), 40.0)
    probabilities = model.predict_proba(X)[0]
    for i, probability in enumerate(probabilities):
        values, base = class_shap_values(X, model, i)
        assert base + values.sum() == pytest.approx(probability, abs=1e-6)
