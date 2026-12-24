"""Unit tests for calibration metrics, reliability bins, and calibration method selection."""

from __future__ import annotations

import pytest
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier

from detection.model_manager import extract_tree_estimators
from detection.schema import CANONICAL_CLASSES, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.calibration import (
    compute_binary_ece,
    compute_multiclass_ece,
    compute_probability_distribution,
    compute_reliability_bins,
    compute_safe_cv_folds,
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



def test_balanced_and_imbalanced_safe_cv_calibration():
    """Verify balanced & imbalanced (>=2 minority) calibration preserves ModelManager & SHAP compatibility."""
    rng = np.random.default_rng(7)
    X_bal = rng.normal(size=(40, 28))
    y_bal = np.array([0] * 20 + [1] * 20)
    assert compute_safe_cv_folds(y_bal, requested_cv=3) == 3

    weights_bal = np.ones(40, dtype=np.float64)
    cal_bal = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=10, random_state=7),
        X_bal,
        y_bal,
        method="sigmoid",
        cv=3,
        sample_weight=weights_bal,
    )
    assert isinstance(cal_bal, CalibratedClassifierCV)
    assert cal_bal.netsentinel_calibration_info_["is_calibrated"] is True
    assert cal_bal.netsentinel_calibration_info_["fallback_used"] is False
    assert cal_bal.netsentinel_calibration_info_["cv_folds_used"] == 3
    assert len(extract_tree_estimators(cal_bal)) == 3

    # Imbalanced binary with 2 minority samples: CV clamps to 2 cleanly
    X_imb = rng.normal(size=(22, 28))
    y_imb = np.array([0] * 20 + [1] * 2)
    assert compute_safe_cv_folds(y_imb, requested_cv=5) == 2

    cal_imb = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=10, random_state=9),
        X_imb,
        y_imb,
        method="sigmoid",
        cv=5,
        sample_weight=np.ones(22, dtype=np.float64),
    )
    assert isinstance(cal_imb, CalibratedClassifierCV)
    assert cal_imb.netsentinel_calibration_info_["cv_folds_used"] == 2
    assert cal_imb.netsentinel_calibration_info_["is_calibrated"] is True


def test_single_sample_minority_class_uses_explicit_uncalibrated_fallback():
    """Never force cv=2 when min class support < 2; explicitly mark fallback uncalibrated."""
    rng = np.random.default_rng(13)
    X_tr = rng.normal(size=(31, 28))
    y_tr = np.array([0] * 30 + [1])  # 1 minority sample
    X_va = rng.normal(size=(16, 28))
    y_va = np.array([0] * 12 + [1] * 4)

    assert compute_safe_cv_folds(y_tr, requested_cv=3) == 1

    # Direct fit_calibrated_classifier fallback
    model = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=10, random_state=13),
        X_tr,
        y_tr,
        method="sigmoid",
        cv=3,
        sample_weight=np.linspace(0.5, 1.5, len(y_tr)),
    )
    assert not isinstance(model, CalibratedClassifierCV)
    assert isinstance(model, RandomForestClassifier)
    info = model.netsentinel_calibration_info_
    assert info["requested_method"] == "sigmoid"
    assert info["applied_method"] == "none"
    assert info["is_calibrated"] is False
    assert info["calibration_applied"] is False
    assert info["fallback_used"] is True
    assert info["min_class_support"] == 1
    assert "min_support=1" in (info["fallback_reason"] or "")
    # Compatible with extract_tree_estimators for SHAP
    assert extract_tree_estimators(model) == [model]

    # evaluate_calibration_methods must report uncalibrated fallback honestly
    best_model, cal_res = evaluate_calibration_methods(
        estimator_builder=lambda: RandomForestClassifier(n_estimators=10, random_state=13),
        X_train=X_tr,
        y_train=y_tr,
        X_val=X_va,
        y_val=y_va,
        model_slot="rf_binary",
        methods=("sigmoid",),
        cv=3,
        is_multiclass=False,
    )
    assert not isinstance(best_model, CalibratedClassifierCV)
    assert cal_res.selected_method == "none"
    assert cal_res.is_calibrated is False
    assert cal_res.calibration_applied is False
    assert cal_res.fallback_used is True
    assert cal_res.min_class_support == 1
    assert cal_res.cv_folds_used == 0
    assert cal_res.to_dict()["is_calibrated"] is False
    assert cal_res.to_dict()["fallback_used"] is True


def test_single_class_training_dataset_handling():
    """Detect single-class training set cleanly and avoid stratified CV failure."""
    rng = np.random.default_rng(21)
    X_single = rng.normal(size=(24, 28))
    y_single = np.zeros(24, dtype=np.int64)
    X_va = rng.normal(size=(10, 28))
    y_va = np.array([0] * 8 + [1] * 2)

    assert compute_safe_cv_folds(y_single, requested_cv=3) == 0

    model, cal_res = evaluate_calibration_methods(
        estimator_builder=lambda: RandomForestClassifier(n_estimators=10, random_state=21),
        X_train=X_single,
        y_train=y_single,
        X_val=X_va,
        y_val=y_va,
        model_slot="rf_binary",
        methods=("sigmoid", "none"),
        cv=3,
        is_multiclass=False,
    )
    assert not isinstance(model, CalibratedClassifierCV)
    assert cal_res.selected_method == "none"
    assert cal_res.is_calibrated is False
    assert cal_res.fallback_used is True
    assert "Single-class" in (cal_res.fallback_reason or "")


def test_invalid_calibration_inputs_and_unhidden_errors():
    """Reject empty/mismatched inputs explicitly and never mask unrelated estimator errors."""
    X_empty = np.empty((0, 28), dtype=np.float64)
    y_empty = np.empty((0,), dtype=np.int64)

    with pytest.raises(ValueError, match="non-empty"):
        compute_safe_cv_folds(y_empty)

    with pytest.raises(ValueError, match="must not be empty"):
        fit_calibrated_classifier(
            RandomForestClassifier(n_estimators=5, random_state=1),
            X_empty,
            y_empty,
            method="sigmoid",
        )

    with pytest.raises(ValueError, match="must not be empty"):
        evaluate_calibration_methods(
            estimator_builder=lambda: RandomForestClassifier(n_estimators=5, random_state=1),
            X_train=X_empty,
            y_train=y_empty,
            X_val=np.zeros((4, 28)),
            y_val=np.array([0, 1, 0, 1]),
            model_slot="rf_binary",
        )

    with pytest.raises(ValueError, match="does not match"):
        fit_calibrated_classifier(
            RandomForestClassifier(n_estimators=5, random_state=1),
            np.zeros((10, 28)),
            np.zeros(9, dtype=np.int64),
            method="sigmoid",
        )

    # Unrelated estimator exception must propagate unhidden
    class BrokenEstimator:
        def get_params(self, deep: bool = True):
            return {}

        def set_params(self, **params):
            return self

        def fit(self, X, y, **kwargs):
            raise RuntimeError("boom unrelated failure")

        def predict_proba(self, X):
            return np.zeros((len(X), 2), dtype=np.float64)

    with pytest.raises(RuntimeError, match="boom unrelated failure"):
        fit_calibrated_classifier(
            BrokenEstimator(),
            np.zeros((10, 28)),
            np.array([0] * 5 + [1] * 5),
            method="sigmoid",
            cv=2,
        )


def test_normal_sigmoid_and_isotonic_calibration_on_sufficient_dataset():
    """Verify both sigmoid and isotonic calibration succeed on datasets with train N >= 500."""
    df, y = generate_synthetic_flows(n_per_class=120, seed=99)  # 720 rows -> train = 540 >= 500
    X = validate_feature_dataframe(df)
    rng = np.random.default_rng(99)
    perm = rng.permutation(len(X))
    X, y = X[perm], y[perm]
    split = int(0.75 * len(X))
    X_tr, X_va = X[:split], X[split:]
    y_tr_bin = (y[:split] != "NORMAL").astype(np.int64)
    y_va_bin = (y[split:] != "NORMAL").astype(np.int64)

    sig_model = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=15, random_state=99),
        X_tr,
        y_tr_bin,
        method="sigmoid",
        cv=3,
    )
    iso_model = fit_calibrated_classifier(
        RandomForestClassifier(n_estimators=15, random_state=99),
        X_tr,
        y_tr_bin,
        method="isotonic",
        cv=3,
    )
    assert isinstance(sig_model, CalibratedClassifierCV)
    assert isinstance(iso_model, CalibratedClassifierCV)
    assert sig_model.netsentinel_calibration_info_["is_calibrated"] is True
    assert iso_model.netsentinel_calibration_info_["applied_method"] == "isotonic"

    best_model, cal_res = evaluate_calibration_methods(
        estimator_builder=lambda: RandomForestClassifier(n_estimators=15, random_state=99),
        X_train=X_tr,
        y_train=y_tr_bin,
        X_val=X_va,
        y_val=y_va_bin,
        model_slot="rf_binary",
        methods=("none", "sigmoid", "isotonic"),
        cv=3,
        is_multiclass=False,
    )
    assert set(cal_res.candidates.keys()) == {"none", "sigmoid", "isotonic"}
    assert cal_res.selected_method in ("none", "sigmoid", "isotonic")
    assert cal_res.is_calibrated is (cal_res.selected_method != "none")
    assert best_model.predict_proba(X_va).shape == (len(X_va), 2)
