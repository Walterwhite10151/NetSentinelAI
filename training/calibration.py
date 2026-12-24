"""Post-hoc probability calibration and reliability diagnostics for binary & multiclass models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import brier_score_loss

from detection.model_manager import (
    _align_multiclass_probs,
    _compute_binary_ece,
    _compute_multiclass_ece,
)
from detection.schema import CANONICAL_CLASSES


def compute_binary_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """Compute binary Expected Calibration Error (reuses detection.model_manager implementation)."""
    return _compute_binary_ece(y_true, y_prob, n_bins=n_bins)


def compute_multiclass_ece(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    """Compute top-label multiclass ECE (reuses detection.model_manager implementation)."""
    return _compute_multiclass_ece(y_true, probs, n_bins=n_bins)


def compute_reliability_bins(
    y_true_binary: np.ndarray,
    y_prob: np.ndarray,
    n_bins: int = 10,
) -> list[dict[str, Any]]:
    """Compute reliability diagram bin statistics suitable for JSON reports & plotting."""
    y_t = np.asarray(y_true_binary, dtype=np.float64)
    y_p = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    n = len(y_t)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    bins: list[dict[str, Any]] = []

    for i in range(n_bins):
        lo, hi = float(edges[i]), float(edges[i + 1])
        if i == n_bins - 1:
            mask = (y_p >= lo) & (y_p <= hi)
        else:
            mask = (y_p >= lo) & (y_p < hi)
        count = int(np.sum(mask))
        if count == 0:
            bins.append(
                {
                    "bin_index": i,
                    "lower": round(lo, 4),
                    "upper": round(hi, 4),
                    "count": 0,
                    "fraction": 0.0,
                    "mean_predicted_prob": None,
                    "empirical_positive_rate": None,
                    "gap": None,
                }
            )
        else:
            mean_p = float(np.mean(y_p[mask]))
            emp_rate = float(np.mean(y_t[mask]))
            bins.append(
                {
                    "bin_index": i,
                    "lower": round(lo, 4),
                    "upper": round(hi, 4),
                    "count": count,
                    "fraction": round(count / max(n, 1), 6),
                    "mean_predicted_prob": round(mean_p, 6),
                    "empirical_positive_rate": round(emp_rate, 6),
                    "gap": round(abs(emp_rate - mean_p), 6),
                }
            )
    return bins


def compute_probability_distribution(y_prob: np.ndarray, n_bins: int = 10) -> dict[str, Any]:
    """Summarize predicted probability distribution quantiles and histogram."""
    p = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    if p.size == 0:
        return {"count": 0, "quantiles": {}, "histogram": []}
    quantiles = {
        q_lbl: round(float(np.percentile(p, q_val)), 6)
        for q_lbl, q_val in (("p01", 1), ("p05", 5), ("p25", 25), ("p50", 50), ("p75", 75), ("p95", 95), ("p99", 99))
    }
    counts, edges = np.histogram(p, bins=n_bins, range=(0.0, 1.0))
    hist = [
        {
            "lower": round(float(edges[i]), 4),
            "upper": round(float(edges[i + 1]), 4),
            "count": int(counts[i]),
        }
        for i in range(n_bins)
    ]
    return {
        "count": int(p.size),
        "mean": round(float(np.mean(p)), 6),
        "std": round(float(np.std(p)), 6),
        "quantiles": quantiles,
        "histogram": hist,
    }


@dataclass(frozen=True)
class CalibrationResult:
    """Comparison outcome across calibration candidates for one model slot."""

    model_slot: str
    selected_method: str
    is_multiclass: bool
    candidates: dict[str, dict[str, Any]] = field(default_factory=dict)
    selection_rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_slot": self.model_slot,
            "selected_method": self.selected_method,
            "is_multiclass": self.is_multiclass,
            "candidates": self.candidates,
            "selection_rationale": self.selection_rationale,
        }


def compute_safe_cv_folds(y_encoded: np.ndarray, requested_cv: int = 3) -> int:
    """Determine a safe stratified CV fold count given the rarest class support."""
    _, counts = np.unique(y_encoded, return_counts=True)
    min_support = int(np.min(counts)) if counts.size > 0 else 2
    return max(2, min(requested_cv, min_support))


def fit_calibrated_classifier(
    base_estimator: Any,
    X_train: np.ndarray,
    y_train: np.ndarray,
    method: str = "sigmoid",
    cv: int = 3,
    sample_weight: np.ndarray | None = None,
) -> Any:
    """Fit a classifier with optional post-hoc CalibratedClassifierCV on training data only.

    Note: Using ``cv=int`` keeps ``cal_clf.estimator`` compatible with
    ``detection.model_manager.extract_tree_estimators`` and ``ShapExplainer``.
    """
    fit_kwargs: dict[str, Any] = {}
    if sample_weight is not None:
        fit_kwargs["sample_weight"] = sample_weight

    if method == "none":
        base_estimator.fit(X_train, y_train, **fit_kwargs)
        return base_estimator

    if method not in ("sigmoid", "isotonic"):
        raise ValueError(f"Unsupported calibration method: {method!r}. Use 'sigmoid', 'isotonic', or 'none'.")

    safe_cv = compute_safe_cv_folds(y_train, requested_cv=cv)
    calibrated = CalibratedClassifierCV(estimator=base_estimator, method=method, cv=safe_cv)
    calibrated.fit(X_train, y_train, **fit_kwargs)
    return calibrated


def _score_binary_calibration(
    model: Any,
    X_val: np.ndarray,
    y_val: np.ndarray,
    n_bins: int = 10,
) -> dict[str, Any]:
    probs = np.clip(np.asarray(model.predict_proba(X_val)[:, 1], dtype=np.float64), 0.0, 1.0)
    brier = float(brier_score_loss(y_val, probs))
    ece = compute_binary_ece(y_val, probs, n_bins=n_bins)
    return {
        "brier_score": round(brier, 6),
        "ece": round(ece, 6),
        "reliability_bins": compute_reliability_bins(y_val, probs, n_bins=n_bins),
        "probability_distribution": compute_probability_distribution(probs, n_bins=n_bins),
    }


def _score_multiclass_calibration(
    model: Any,
    X_val: np.ndarray,
    y_val_canonical_ids: np.ndarray,
    model_class_names: Sequence[str],
    n_bins: int = 10,
) -> dict[str, Any]:
    raw_probs = np.asarray(model.predict_proba(X_val), dtype=np.float64)
    aligned = _align_multiclass_probs(raw_probs, model_class_names, CANONICAL_CLASSES)
    one_hot = np.eye(len(CANONICAL_CLASSES), dtype=np.float64)[y_val_canonical_ids]
    brier_norm = min(1.0, float(np.mean(np.sum((aligned - one_hot) ** 2, axis=1))) / 2.0)
    ece = compute_multiclass_ece(y_val_canonical_ids, aligned, n_bins=n_bins)
    top_conf = np.max(aligned, axis=1)
    top_correct = (np.argmax(aligned, axis=1) == y_val_canonical_ids).astype(np.float64)
    return {
        "brier_score": round(brier_norm, 6),
        "ece": round(ece, 6),
        "reliability_bins": compute_reliability_bins(top_correct, top_conf, n_bins=n_bins),
        "probability_distribution": compute_probability_distribution(top_conf, n_bins=n_bins),
    }


def evaluate_calibration_methods(
    estimator_builder: Any,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    model_slot: str,
    methods: Sequence[str] = ("none", "sigmoid", "isotonic"),
    cv: int = 3,
    is_multiclass: bool = False,
    model_class_names: Sequence[str] | None = None,
    y_val_canonical_ids: np.ndarray | None = None,
    sample_weight: np.ndarray | None = None,
    n_bins: int = 10,
    prefer_calibrated: bool = True,
) -> tuple[Any, CalibrationResult]:
    """Fit and compare calibration methods on validation data (lowest Brier score, tie-break ECE)."""
    fitted_models: dict[str, Any] = {}
    metrics_by_method: dict[str, dict[str, Any]] = {}

    for method in methods:
        # Guard isotonic against tiny training sets where overfitting is severe.
        if method == "isotonic" and len(y_train) < 500:
            continue
        est = estimator_builder()
        model = fit_calibrated_classifier(
            est, X_train, y_train, method=method, cv=cv, sample_weight=sample_weight
        )
        fitted_models[method] = model
        if is_multiclass:
            assert model_class_names is not None and y_val_canonical_ids is not None
            metrics_by_method[method] = _score_multiclass_calibration(
                model, X_val, y_val_canonical_ids, model_class_names, n_bins=n_bins
            )
        else:
            metrics_by_method[method] = _score_binary_calibration(model, X_val, y_val, n_bins=n_bins)

    # Pick lowest Brier score (tie-break by ECE). If prefer_calibrated, only choose 'none' if significantly better.
    ranked = sorted(
        metrics_by_method.items(),
        key=lambda item: (item[1]["brier_score"], item[1]["ece"]),
    )
    best_method = ranked[0][0]
    if prefer_calibrated and best_method == "none":
        cal_only = [m for m, _ in ranked if m != "none"]
        if cal_only:
            best_cal = cal_only[0]
            delta = metrics_by_method[best_cal]["brier_score"] - metrics_by_method["none"]["brier_score"]
            if delta <= 0.005:
                best_method = best_cal

    rationale = (
        f"Selected '{best_method}' on validation split "
        f"(Brier={metrics_by_method[best_method]['brier_score']:.6f}, "
        f"ECE={metrics_by_method[best_method]['ece']:.6f})."
    )
    return fitted_models[best_method], CalibrationResult(
        model_slot=model_slot,
        selected_method=best_method,
        is_multiclass=is_multiclass,
        candidates=metrics_by_method,
        selection_rationale=rationale,
    )
