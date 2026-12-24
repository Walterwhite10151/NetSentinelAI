"""Unit tests for binary, multiclass, Isolation Forest, and DecisionEngine evaluation."""

from __future__ import annotations

import numpy as np

from detection.model_manager import ModelManager
from detection.schema import CANONICAL_CLASSES, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.config import EvaluationConfig
from training.evaluator import (
    evaluate_binary_model,
    evaluate_isolation_forest,
    evaluate_model_manager,
    evaluate_multiclass_model,
)


def test_binary_metrics_and_fp_per_1k():
    y_true = np.array([0] * 100 + [1] * 50)
    probs = np.array([0.1] * 98 + [0.9] * 2 + [0.2] * 5 + [0.9] * 45)
    m = evaluate_binary_model(y_true, probs, model_name="test_bin", split_name="val", threshold=0.5)

    assert m.tn == 98 and m.fp == 2 and m.fn == 5 and m.tp == 45
    assert np.isclose(m.fpr, 0.02)
    assert np.isclose(m.fp_per_1k_benign, 20.0)
    assert np.isclose(m.fnr, 0.10)
    assert np.isclose(m.recall, 0.90)
    assert np.isclose(m.precision, 45.0 / 47.0)
    assert m.confusion_matrix == [[98, 2], [5, 45]]
    assert 0.0 <= m.roc_auc <= 1.0
    assert 0.0 <= m.pr_auc <= 1.0


def test_multiclass_metrics_with_missing_class():
    y_true = ["NORMAL", "NORMAL", "DOS_DDOS", "DOS_DDOS", "WEB_ATTACK"]
    probs = np.zeros((5, len(CANONICAL_CLASSES)))
    probs[0, 0] = 0.9; probs[0, 1] = 0.1
    probs[1, 0] = 0.8; probs[1, 1] = 0.2
    probs[2, 1] = 0.9; probs[2, 0] = 0.1
    probs[3, 1] = 0.85; probs[3, 5] = 0.15
    probs[4, 5] = 0.9; probs[4, 0] = 0.1

    m = evaluate_multiclass_model(y_true, probs, model_name="test_multi", split_name="val")
    assert m.accuracy == 1.0
    assert m.macro_f1 == 1.0
    assert "PORT_SCAN" in m.missing_classes
    assert m.per_class["PORT_SCAN"]["support"] == 0
    assert m.per_class["PORT_SCAN"]["f1"] is None
    assert len(m.confusion_matrix) == len(CANONICAL_CLASSES)


def test_isolation_forest_metrics_and_full_manager_eval(trained_model_manager: ModelManager):
    y_bin = np.array([0] * 20 + [1] * 10)
    scores = np.array([0.2] * 19 + [0.85] + [0.9] * 8 + [0.3] * 2)
    iso_m = evaluate_isolation_forest(y_bin, scores, anomaly_threshold=0.78, split_name="val")
    assert np.isclose(iso_m.benign_anomaly_rate, 0.05)
    assert np.isclose(iso_m.attack_anomaly_rate, 0.80)
    assert "MUST NOT be treated" in iso_m.disclaimer

    df_eval, y_eval = generate_synthetic_flows(n_per_class=10, seed=55)
    X_eval = validate_feature_dataframe(df_eval)
    full = evaluate_model_manager(
        trained_model_manager,
        X_eval,
        y_eval,
        split_name="test",
        eval_cfg=EvaluationConfig(run_decision_engine_eval=True),
    )
    assert set(full.binary_models.keys()) == {"rf_binary", "xgb_binary", "weighted_binary_ensemble"}
    assert set(full.multiclass_models.keys()) == {"rf_multiclass", "xgb_multiclass", "weighted_multiclass_ensemble"}
    assert full.decision_engine_summary is not None
    assert full.decision_engine_summary["evaluated_rows"] == len(X_eval)
    assert set(full.target_checks.keys()) == {
        "binary_precision",
        "binary_fpr",
        "binary_attack_recall",
        "multiclass_macro_f1",
    }
