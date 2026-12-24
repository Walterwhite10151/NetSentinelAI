"""Unit tests for calibration metrics, reliability bins, and calibration method selection."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from detection.schema import CANONICAL_CLASSES, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.calibration import (
    compute_binary_ece,
    compute_multiclass_ece,
    compute_probability_distribution,
    compute_reliability_bins,
    evaluate_calibration_methods,
    fit_calibrated_classifier,
)


def test_binary_ece_and_reliability_bins():
    y_true = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    y_perfect = np.array([0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0, 1.0])
    y_bad = np.array([0.9, 0.9, 0.9, 0.9, 0.1, 0.1, 0.1, 0.1])

    assert compute_binary_ece(y_true, y_perfect, n_bins=5) < 1e-6
    assert compute_binary_ece(y_true, y_bad, n_bins=5) > 0.80

    bins = compute_reliability_bins(y_true, y_perfect, n_bins=5)
    assert len(bins) == 5
    non_empty = [b for b in bins if b["count"] > 0]
    assert sum(b["count"] for b in non_empty) == len(y_true)
    assert all(b["gap"] == 0.0 for b in non_empty)

    dist = compute_probability_distribution(y_perfect, n_bins=5)
    assert dist["count"] == len(y_true)
    assert "p50" in dist["quantiles"]


def test_multiclass_ece_and_calibration_comparison():
    df, y = generate_synthetic_flows(n_per_class=30, seed=11)
    X = validate_feature_dataframe(df)
    split = int(0.7 * len(X))
    X_tr, X_va = X[:split], X[split:]
    y_bin_tr = (y[:split] != "NORMAL").astype(np.int64)
    y_bin_va = (y[split:] != "NORMAL").astype(np.int64)

    model, cal_res = evaluate_calibration_methods(
        estimator_builder=lambda: RandomForestClassifier(n_estimators=20, random_state=42),
        X_train=X_tr,
        y_train=y_bin_tr,
        X_val=X_va,
        y_val=y_bin_va,
        model_slot="rf_binary",
        methods=("none", "sigmoid"),
        cv=2,
        is_multiclass=False,
    )
    assert cal_res.selected_method in ("none", "sigmoid")
    assert "sigmoid" in cal_res.candidates
    probs = model.predict_proba(X_va)[:, 1]
    assert probs.shape == (len(X_va),)
    assert np.all((probs >= 0.0) & (probs <= 1.0))

    # Multiclass ECE sanity check
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_ids = np.array([class_to_id[lbl] for lbl in y[split:]])
    one_hot = np.eye(len(CANONICAL_CLASSES))[y_ids]
    assert compute_multiclass_ece(y_ids, one_hot, n_bins=10) < 1e-6

    # Verify fit_calibrated_classifier supports 'none' and 'sigmoid'
    uncal = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=10, random_state=1), X_tr, y_bin_tr, method="none"
    )
    assert uncal.predict_proba(X_va).shape == (len(X_va), 2)
