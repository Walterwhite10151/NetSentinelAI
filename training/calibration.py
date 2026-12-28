"""Post-hoc probability calibration and reliability diagnostics for binary & multiclass models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import brier_score_loss
from sklearn.model_selection import StratifiedKFold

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
    is_calibrated: bool = True
    calibration_applied: bool = True
    fallback_used: bool = False
    fallback_reason: str | None = None
    min_class_support: int = 0
    cv_folds_used: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_slot": self.model_slot,
            "selected_method": self.selected_method,
            "is_multiclass": self.is_multiclass,
            "is_calibrated": self.is_calibrated,
            "calibration_applied": self.calibration_applied,
            "fallback_used": self.fallback_used,
            "fallback_reason": self.fallback_reason,
            "min_class_support": self.min_class_support,
            "cv_folds_used": self.cv_folds_used,
            "candidates": self.candidates,
            "selection_rationale": self.selection_rationale,
        }


def _validate_calibration_inputs(
    X: np.ndarray,
    y: np.ndarray,
    *,
    sample_weight: np.ndarray | None = None,
    split_name: str = "train",
) -> tuple[np.ndarray, np.ndarray, np.ndarray | None]:
    """Validate 2D feature matrix, 1D target array, and optional 1D sample weights."""
    X_arr = np.asarray(X)
    y_arr = np.asarray(y)
    if X_arr.ndim != 2:
        raise ValueError(f"X_{split_name} must be a 2D array, got ndim={X_arr.ndim}.")
    if y_arr.ndim != 1:
        raise ValueError(f"y_{split_name} must be a 1D array, got ndim={y_arr.ndim}.")
    if X_arr.shape[0] == 0 or y_arr.shape[0] == 0:
        raise ValueError(f"{split_name} calibration inputs must not be empty.")
    if X_arr.shape[1] == 0:
        raise ValueError(f"X_{split_name} must have at least one feature column.")
    if X_arr.shape[0] != y_arr.shape[0]:
        raise ValueError(
            f"X_{split_name} row count ({X_arr.shape[0]}) does not match "
            f"y_{split_name} length ({y_arr.shape[0]})."
        )
    if np.issubdtype(X_arr.dtype, np.number) and not np.all(np.isfinite(X_arr)):
        raise ValueError(f"X_{split_name} contains non-finite (NaN/Inf) values.")

    sw_arr: np.ndarray | None = None
    if sample_weight is not None:
        sw_arr = np.asarray(sample_weight, dtype=np.float64)
        if sw_arr.ndim != 1 or sw_arr.shape[0] != y_arr.shape[0]:
            raise ValueError(
                f"sample_weight for {split_name} must be 1D of length {y_arr.shape[0]}."
            )
        if not np.all(np.isfinite(sw_arr)) or np.any(sw_arr < 0):
            raise ValueError(f"sample_weight for {split_name} must be finite and non-negative.")

    return X_arr, y_arr, sw_arr


def compute_safe_cv_folds(y_encoded: np.ndarray, requested_cv: int = 3) -> int:
    """Return a stratified CV fold count strictly <= min class support, or <2 if unsupported.

    Returns:
        - ``0`` when fewer than 2 distinct classes exist (stratified CV impossible).
        - ``1`` when at least 2 classes exist but the rarest class has only 1 sample.
        - ``min(requested_cv, min_support)`` (>= 2) when stratified calibration CV is supported.
    """
    y_arr = np.asarray(y_encoded)
    if y_arr.ndim != 1 or y_arr.size == 0:
        raise ValueError("y_encoded must be a non-empty 1D array.")
    if requested_cv < 2:
        raise ValueError(f"requested_cv must be >= 2, got {requested_cv}.")

    unique_classes, counts = np.unique(y_arr, return_counts=True)
    if unique_classes.size < 2:
        return 0
    min_support = int(np.min(counts))
    if min_support < 2:
        return min_support
    return min(int(requested_cv), min_support)


def _attach_calibration_metadata(
    estimator: Any,
    *,
    requested_method: str,
    applied_method: str,
    is_calibrated: bool,
    fallback_used: bool,
    fallback_reason: str | None,
    n_classes: int,
    min_class_support: int,
    cv_folds_used: int,
) -> None:
    """Attach explicit calibration provenance metadata to the fitted estimator."""
    estimator.netsentinel_calibration_info_ = {
        "requested_method": requested_method,
        "applied_method": applied_method,
        "is_calibrated": is_calibrated,
        "calibration_applied": is_calibrated,
        "fallback_used": fallback_used,
        "fallback_reason": fallback_reason,
        "n_classes": n_classes,
        "min_class_support": min_class_support,
        "cv_folds_used": cv_folds_used,
    }


def fit_calibrated_classifier(
    base_estimator: Any,
    X_train: np.ndarray,
    y_train: np.ndarray,
    method: str = "sigmoid",
    cv: int = 3,
    sample_weight: np.ndarray | None = None,
) -> Any:
    """Fit a classifier with optional post-hoc CalibratedClassifierCV on training data only.

    Explicitly falls back to fitting the uncalibrated ``base_estimator`` when
    fewer than 2 classes exist or any class has fewer than 2 samples (because
    stratified calibration CV cannot run with ``min_support < 2``). Whenever
    calibration is skipped or falls back, ``estimator.netsentinel_calibration_info_``
    records ``is_calibrated=False`` and ``calibration_applied=False``.

    Note: Using ``cv=int`` keeps ``cal_clf.estimator`` compatible with
    ``detection.model_manager.extract_tree_estimators`` and ``ShapExplainer``.
    """
    if method not in ("none", "sigmoid", "isotonic"):
        raise ValueError(
            f"Unsupported calibration method: {method!r}. Use 'sigmoid', 'isotonic', or 'none'."
        )

    X_arr, y_arr, sw_arr = _validate_calibration_inputs(
        X_train, y_train, sample_weight=sample_weight, split_name="train"
    )
    unique_classes, counts = np.unique(y_arr, return_counts=True)
    n_classes = int(unique_classes.size)
    min_support = int(np.min(counts))

    fit_kwargs: dict[str, Any] = {}
    if sw_arr is not None:
        fit_kwargs["sample_weight"] = sw_arr

    if method == "none":
        base_estimator.fit(X_arr, y_arr, **fit_kwargs)
        _attach_calibration_metadata(
            base_estimator,
            requested_method="none",
            applied_method="none",
            is_calibrated=False,
            fallback_used=False,
            fallback_reason=None,
            n_classes=n_classes,
            min_class_support=min_support,
            cv_folds_used=0,
        )
        return base_estimator

    safe_cv = compute_safe_cv_folds(y_arr, requested_cv=cv)
    if safe_cv < 2:
        if n_classes < 2:
            reason = (
                f"Single-class training set (n_classes={n_classes}, min_support={min_support}); "
                f"cannot fit '{method}' stratified calibration CV; returning uncalibrated base estimator."
            )
        else:
            reason = (
                f"Insufficient minority-class support (min_support={min_support} < 2 across {n_classes} classes); "
                f"cannot fit '{method}' stratified calibration CV; returning uncalibrated base estimator."
            )
        base_estimator.fit(X_arr, y_arr, **fit_kwargs)
        _attach_calibration_metadata(
            base_estimator,
            requested_method=method,
            applied_method="none",
            is_calibrated=False,
            fallback_used=True,
            fallback_reason=reason,
            n_classes=n_classes,
            min_class_support=min_support,
            cv_folds_used=0,
        )
        return base_estimator

    # Shuffle CV folds deterministically so chronologically ordered capture datasets
    # do not distort out-of-fold base class priors during Platt/isotonic calibration.
    cv_splitter = StratifiedKFold(n_splits=safe_cv, shuffle=True, random_state=42)
    calibrated = CalibratedClassifierCV(estimator=base_estimator, method=method, cv=cv_splitter)
    calibrated.fit(X_arr, y_arr, **fit_kwargs)
    _attach_calibration_metadata(
        calibrated,
        requested_method=method,
        applied_method=method,
        is_calibrated=True,
        fallback_used=False,
        fallback_reason=None,
        n_classes=n_classes,
        min_class_support=min_support,
        cv_folds_used=safe_cv,
    )
    return calibrated


def fit_prefit_calibrated_classifier(
    fitted_base_estimator: Any,
    X_cal: np.ndarray,
    y_cal: np.ndarray,
    method: str = "sigmoid",
) -> Any:
    """Calibrate an already-fitted base estimator on a disjoint validation slice without refitting base trees.

    Uses ``sklearn.frozen.FrozenEstimator`` so calibration weights fit cleanly on ``(X_cal, y_cal)``
    while keeping full-train trees untouched and strictly prohibiting test-set involvement.
    """
    if method not in ("sigmoid", "isotonic"):
        raise ValueError(f"Unsupported prefit calibration method: {method!r}. Use 'sigmoid' or 'isotonic'.")

    X_arr, y_arr, _ = _validate_calibration_inputs(X_cal, y_cal, split_name="val_cal")
    unique_classes, counts = np.unique(y_arr, return_counts=True)
    n_classes = int(unique_classes.size)
    min_support = int(np.min(counts))
    if n_classes < 2 or min_support < 2:
        raise ValueError(
            f"Held-out calibration slice must contain >= 2 classes with >= 2 samples each "
            f"(n_classes={n_classes}, min_support={min_support})."
        )

    calibrated = CalibratedClassifierCV(estimator=FrozenEstimator(fitted_base_estimator), method=method)
    calibrated.fit(X_arr, y_arr)
    _attach_calibration_metadata(
        calibrated,
        requested_method=f"prefit_{method}",
        applied_method=f"prefit_{method}",
        is_calibrated=True,
        fallback_used=False,
        fallback_reason=None,
        n_classes=n_classes,
        min_class_support=min_support,
        cv_folds_used=0,
    )
    return calibrated


def _extract_binary_positive_probs(model: Any, X_val: np.ndarray) -> np.ndarray:
    """Extract positive-class probability cleanly, including single-class base estimators."""
    probs_mat = np.asarray(model.predict_proba(X_val), dtype=np.float64)
    if probs_mat.ndim != 2 or probs_mat.shape[1] == 0:
        raise ValueError(f"Expected 2D predict_proba output, got shape {probs_mat.shape}.")
    if probs_mat.shape[1] == 1:
        classes = getattr(model, "classes_", None)
        only_cls = int(classes[0]) if classes is not None and len(classes) > 0 else 0
        raw_p = probs_mat[:, 0] if only_cls == 1 else (1.0 - probs_mat[:, 0])
        return np.clip(raw_p, 0.0, 1.0)
    classes = getattr(model, "classes_", None)
    pos_idx = 1
    if classes is not None:
        pos_matches = np.where(np.asarray(classes) == 1)[0]
        if pos_matches.size > 0:
            pos_idx = int(pos_matches[0])
    return np.clip(probs_mat[:, pos_idx], 0.0, 1.0)


def _score_binary_calibration(
    model: Any,
    X_val: np.ndarray,
    y_val: np.ndarray,
    n_bins: int = 10,
) -> dict[str, Any]:
    probs = _extract_binary_positive_probs(model, X_val)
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
    if not methods:
        raise ValueError("methods sequence must contain at least one calibration option.")

    X_tr, y_tr, sw_tr = _validate_calibration_inputs(
        X_train, y_train, sample_weight=sample_weight, split_name="train"
    )
    X_va, y_va, _ = _validate_calibration_inputs(X_val, y_val, split_name="val")

    _, counts = np.unique(y_tr, return_counts=True)
    min_support = int(np.min(counts))
    effective_cv = cv if cv >= 2 else compute_safe_cv_folds(y_tr, requested_cv=3)
    if effective_cv < 2:
        effective_cv = compute_safe_cv_folds(y_tr, requested_cv=3)
    can_calibrate = min_support >= 2 and np.unique(y_tr).size >= 2 and effective_cv >= 2

    fitted_models: dict[str, Any] = {}
    metrics_by_method: dict[str, dict[str, Any]] = {}
    ordered_methods = (
        [m for m in methods if m != "none"] + [m for m in methods if m == "none"]
        if not can_calibrate
        else list(methods)
    )

    for method in ordered_methods:
        # Guard isotonic against tiny training sets where overfitting is severe.
        if method == "isotonic" and len(y_tr) < 500:
            continue
        # When calibration cannot run, avoid redundant uncalibrated fits or overwriting fallback provenance.
        if not can_calibrate and "none" in fitted_models:
            continue

        est = estimator_builder()
        model = fit_calibrated_classifier(
            est,
            X_tr,
            y_tr,
            method=method,
            cv=max(2, effective_cv) if can_calibrate else 2,
            sample_weight=sw_tr,
        )
        cal_info = getattr(model, "netsentinel_calibration_info_", {})
        if is_multiclass:
            assert model_class_names is not None and y_val_canonical_ids is not None
            score_dict = _score_multiclass_calibration(
                model, X_va, y_val_canonical_ids, model_class_names, n_bins=n_bins
            )
        else:
            score_dict = _score_binary_calibration(model, X_va, y_va, n_bins=n_bins)

        score_dict["applied_method"] = cal_info.get("applied_method", method)
        score_dict["is_calibrated"] = bool(cal_info.get("is_calibrated", method != "none"))
        score_dict["fallback_used"] = bool(cal_info.get("fallback_used", False))
        if cal_info.get("fallback_reason"):
            score_dict["fallback_reason"] = cal_info["fallback_reason"]

        storage_key = "none" if cal_info.get("fallback_used", False) else method
        fitted_models[storage_key] = model
        metrics_by_method[storage_key] = score_dict

    if not fitted_models:
        est = estimator_builder()
        model = fit_calibrated_classifier(
            est, X_tr, y_tr, method="none", cv=2, sample_weight=sw_tr
        )
        score_dict = (
            _score_multiclass_calibration(
                model, X_va, y_val_canonical_ids, model_class_names, n_bins=n_bins
            )
            if is_multiclass and model_class_names is not None and y_val_canonical_ids is not None
            else _score_binary_calibration(model, X_va, y_va, n_bins=n_bins)
        )
        score_dict.update(getattr(model, "netsentinel_calibration_info_", {}))
        fitted_models["none"] = model
        metrics_by_method["none"] = score_dict

    # Pick lowest Brier score (tie-break by ECE). If prefer_calibrated, only choose 'none' if significantly better.
    ranked = sorted(
        metrics_by_method.items(),
        key=lambda item: (item[1]["brier_score"], item[1]["ece"]),
    )
    best_method = ranked[0][0]
    if prefer_calibrated and best_method == "none":
        cal_only = [m for m, info in ranked if m != "none" and info.get("is_calibrated", True)]
        if cal_only:
            best_cal = cal_only[0]
            delta = metrics_by_method[best_cal]["brier_score"] - metrics_by_method["none"]["brier_score"]
            if delta <= 0.005:
                best_method = best_cal

    selected_model = fitted_models[best_method]
    selected_info = getattr(selected_model, "netsentinel_calibration_info_", {})
    actual_method = str(selected_info.get("applied_method", best_method))
    is_calibrated = bool(selected_info.get("is_calibrated", actual_method != "none"))
    fallback_used = bool(selected_info.get("fallback_used", False))
    fallback_reason = selected_info.get("fallback_reason")
    cv_used = int(selected_info.get("cv_folds_used", 0))

    if fallback_used:
        rationale = (
            f"Calibration fallback to uncalibrated ('none') due to rare-class/single-class constraint: "
            f"{fallback_reason} (Brier={metrics_by_method[best_method]['brier_score']:.6f}, "
            f"ECE={metrics_by_method[best_method]['ece']:.6f})."
        )
    else:
        rationale = (
            f"Selected '{actual_method}' on validation split "
            f"(Brier={metrics_by_method[best_method]['brier_score']:.6f}, "
            f"ECE={metrics_by_method[best_method]['ece']:.6f})."
        )

    return selected_model, CalibrationResult(
        model_slot=model_slot,
        selected_method=actual_method,
        is_multiclass=is_multiclass,
        candidates=metrics_by_method,
        selection_rationale=rationale,
        is_calibrated=is_calibrated,
        calibration_applied=is_calibrated,
        fallback_used=fallback_used,
        fallback_reason=fallback_reason,
        min_class_support=min_support,
        cv_folds_used=cv_used,
    )
