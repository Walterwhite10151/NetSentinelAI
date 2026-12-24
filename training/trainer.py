"""Trainer for the 5-model NetSentinel AI 2.0 detection suite with bounded tuning & OOD stats."""

from __future__ import annotations

import time
import tracemalloc
from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, f1_score

from detection.contracts import DecisionPolicy, ModelValidationMetrics
from detection.model_manager import (
    IsolationForestDetector,
    ModelManager,
    OODReferenceStats,
    _align_multiclass_probs,
)
from detection.schema import AttackCategory, CANONICAL_CLASSES, validate_feature_matrix
from training.calibration import (
    CalibrationResult,
    compute_safe_cv_folds,
    evaluate_calibration_methods,
    fit_calibrated_classifier,
)
from training.config import ModelSearchConfig, ModelTrainingConfig
from training.model_factory import (
    build_bounded_search_space,
    build_isolation_forest,
    build_rf_classifier,
    build_xgb_binary_classifier,
    build_xgb_multiclass_classifier,
    compute_balanced_sample_weights,
    encode_multiclass_targets,
)


@dataclass(frozen=True)
class TrainedSuiteResult:
    """Outputs of training, bounded optimization, calibration, and OOD reference fitting."""

    model_manager: ModelManager
    training_time_seconds: float
    peak_python_memory_mb: float
    per_slot_times_seconds: dict[str, float]
    selected_hyperparameters: dict[str, dict[str, Any]]
    baseline_vs_optimized: dict[str, dict[str, Any]]
    calibration_results: dict[str, CalibrationResult]
    rf_multiclass_classes: tuple[str, ...]
    xgb_multiclass_classes: tuple[str, ...]
    ood_class_counts: dict[str, int]
    warnings: list[str] = field(default_factory=list)

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "training_time_seconds": round(self.training_time_seconds, 4),
            "peak_python_memory_mb": round(self.peak_python_memory_mb, 3),
            "per_slot_times_seconds": {k: round(v, 4) for k, v in self.per_slot_times_seconds.items()},
            "selected_hyperparameters": self.selected_hyperparameters,
            "baseline_vs_optimized": self.baseline_vs_optimized,
            "calibration_results": {k: v.to_dict() for k, v in self.calibration_results.items()},
            "rf_multiclass_classes": list(self.rf_multiclass_classes),
            "xgb_multiclass_classes": list(self.xgb_multiclass_classes),
            "ood_class_counts": dict(self.ood_class_counts),
            "warnings": list(self.warnings),
        }


class ModelSuiteTrainer:
    """Trains and calibrates all 5 model slots strictly on train data, tuned on val data ONLY."""

    def __init__(
        self,
        training_config: ModelTrainingConfig | None = None,
        search_config: ModelSearchConfig | None = None,
    ) -> None:
        self.cfg = training_config or ModelTrainingConfig()
        self.search_cfg = search_config or ModelSearchConfig()

    def _search_binary(
        self,
        family: str,
        X_train: np.ndarray,
        y_bin_train: np.ndarray,
        X_val: np.ndarray,
        y_bin_val: np.ndarray,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Bounded validation-only hyperparameter selection for binary RF/XGB."""
        def _score_candidate(overrides: dict[str, Any]) -> dict[str, float]:
            if family == "rf":
                est = build_rf_classifier(self.cfg, overrides=overrides, seed_offset=0)
            else:
                est = build_xgb_binary_classifier(self.cfg, y_bin_train, overrides=overrides, seed_offset=0)
            est.fit(X_train, y_bin_train)
            probs = np.clip(est.predict_proba(X_val)[:, 1], 0.0, 1.0)
            pr_auc = float(average_precision_score(y_bin_val, probs)) if np.any(y_bin_val == 1) else 0.0
            brier = float(brier_score_loss(y_bin_val, probs))
            preds = (probs >= 0.5).astype(np.int64)
            f1_val = float(f1_score(y_bin_val, preds, zero_division=0))
            return {
                "pr_auc": round(pr_auc, 6),
                "brier_score": round(brier, 6),
                "f1_at_0_5": round(f1_val, 6),
                "selection_score": round(pr_auc * (1.0 - brier), 6),
            }

        baseline_overrides: dict[str, Any] = {}
        baseline_metrics = _score_candidate(baseline_overrides)
        best_overrides = dict(baseline_overrides)
        best_metrics = dict(baseline_metrics)
        history: list[dict[str, Any]] = [{"params": "baseline", **baseline_metrics}]

        if self.search_cfg.enabled:
            candidates = build_bounded_search_space(
                self.search_cfg, family=family, seed=self.cfg.random_state
            )
            for cand in candidates:
                m = _score_candidate(cand)
                history.append({"params": cand, **m})
                if m["selection_score"] > best_metrics["selection_score"] + self.search_cfg.min_improvement_delta:
                    best_overrides = dict(cand)
                    best_metrics = dict(m)

        return best_overrides, {
            "baseline": baseline_metrics,
            "selected": best_metrics,
            "selected_overrides": best_overrides,
            "search_history": history,
        }

    def _search_multiclass(
        self,
        family: str,
        X_train: np.ndarray,
        y_multi_train_contig: np.ndarray,
        sample_weight: np.ndarray | None,
        X_val: np.ndarray,
        y_val_canonical_ids: np.ndarray,
        present_class_names: tuple[str, ...],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Bounded validation-only hyperparameter selection for multiclass RF/XGB."""
        n_present = len(present_class_names)

        def _score_candidate(overrides: dict[str, Any]) -> dict[str, float]:
            if family == "rf":
                est = build_rf_classifier(self.cfg, overrides=overrides, seed_offset=1)
                est.fit(X_train, y_multi_train_contig)
            else:
                est = build_xgb_multiclass_classifier(self.cfg, n_present, overrides=overrides, seed_offset=1)
                fit_kw = {"sample_weight": sample_weight} if sample_weight is not None else {}
                est.fit(X_train, y_multi_train_contig, **fit_kw)

            raw_probs = np.asarray(est.predict_proba(X_val), dtype=np.float64)
            aligned = _align_multiclass_probs(raw_probs, present_class_names, CANONICAL_CLASSES)
            preds = np.argmax(aligned, axis=1)
            macro_f1 = float(f1_score(y_val_canonical_ids, preds, average="macro", zero_division=0))
            weighted_f1 = float(f1_score(y_val_canonical_ids, preds, average="weighted", zero_division=0))
            one_hot = np.eye(len(CANONICAL_CLASSES), dtype=np.float64)[y_val_canonical_ids]
            brier_norm = min(1.0, float(np.mean(np.sum((aligned - one_hot) ** 2, axis=1))) / 2.0)
            return {
                "macro_f1": round(macro_f1, 6),
                "weighted_f1": round(weighted_f1, 6),
                "brier_score": round(brier_norm, 6),
                "selection_score": round(macro_f1 * (1.0 - 0.5 * brier_norm), 6),
            }

        baseline_overrides: dict[str, Any] = {}
        baseline_metrics = _score_candidate(baseline_overrides)
        best_overrides = dict(baseline_overrides)
        best_metrics = dict(baseline_metrics)
        history: list[dict[str, Any]] = [{"params": "baseline", **baseline_metrics}]

        if self.search_cfg.enabled:
            candidates = build_bounded_search_space(
                self.search_cfg, family=family, seed=self.cfg.random_state + 10
            )
            for cand in candidates:
                m = _score_candidate(cand)
                history.append({"params": cand, **m})
                if m["selection_score"] > best_metrics["selection_score"] + self.search_cfg.min_improvement_delta:
                    best_overrides = dict(cand)
                    best_metrics = dict(m)

        return best_overrides, {
            "baseline": baseline_metrics,
            "selected": best_metrics,
            "selected_overrides": best_overrides,
            "search_history": history,
        }

    def fit(
        self,
        X_train: np.ndarray,
        y_train_labels: Sequence[str],
        X_val: np.ndarray,
        y_val_labels: Sequence[str],
        bundle_version: str = "2.0.0-candidate-001",
        n_calibration_bins: int = 10,
    ) -> TrainedSuiteResult:
        """Train all 5 models strictly on train, tune & calibrate on val, and build ModelManager."""
        tracemalloc.start()
        t_start = time.perf_counter()
        warnings: list[str] = []

        X_tr = validate_feature_matrix(X_train, check_bounds=True)
        X_va = validate_feature_matrix(X_val, check_bounds=True)
        y_tr_str = np.asarray([str(lbl) for lbl in y_train_labels], dtype=str)
        y_va_str = np.asarray([str(lbl) for lbl in y_val_labels], dtype=str)

        class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
        y_tr_bin = (y_tr_str != AttackCategory.NORMAL.value).astype(np.int64)
        y_va_bin = (y_va_str != AttackCategory.NORMAL.value).astype(np.int64)
        y_va_canon_ids = np.asarray([class_to_id[lbl] for lbl in y_va_str], dtype=np.int64)

        if len(np.unique(y_tr_bin)) < 2:
            raise ValueError("Training split must contain both NORMAL and at least one attack class.")
        if not np.any(y_tr_bin == 0):
            raise ValueError("Training split must contain NORMAL flows for Isolation Forest and OOD fitting.")

        encoded_tr = encode_multiclass_targets(y_tr_str)
        present_names = encoded_tr.present_class_names
        y_tr_contig = encoded_tr.y_encoded
        missing_train_classes = [c for c in CANONICAL_CLASSES if c not in present_names]
        if missing_train_classes:
            warnings.append(
                f"Training split omits canonical class(es): {missing_train_classes}. "
                "Multiclass probability vectors will assign 0.0 mass to absent classes."
            )

        xgb_multi_sw = compute_balanced_sample_weights(y_tr_contig) if self.cfg.xgb_use_class_weight else None
        safe_cv_bin = compute_safe_cv_folds(y_tr_bin, requested_cv=self.cfg.calibration_cv)
        safe_cv_multi = compute_safe_cv_folds(y_tr_contig, requested_cv=self.cfg.calibration_cv)

        slot_times: dict[str, float] = {}
        selected_hp: dict[str, dict[str, Any]] = {}
        baseline_vs_opt: dict[str, dict[str, Any]] = {}
        cal_results: dict[str, CalibrationResult] = {}
        cal_methods = ("none", "sigmoid", "isotonic") if self.cfg.compare_calibration_methods else (self.cfg.calibration_method,)

        # 1. RF Binary
        t0 = time.perf_counter()
        rf_b_ovr, rf_b_hist = self._search_binary("rf", X_tr, y_tr_bin, X_va, y_va_bin)
        rf_binary, cal_rf_b = evaluate_calibration_methods(
            estimator_builder=lambda: build_rf_classifier(self.cfg, overrides=rf_b_ovr, seed_offset=0),
            X_train=X_tr,
            y_train=y_tr_bin,
            X_val=X_va,
            y_val=y_va_bin,
            model_slot="rf_binary",
            methods=cal_methods,
            cv=safe_cv_bin,
            is_multiclass=False,
            n_bins=n_calibration_bins,
        )
        slot_times["rf_binary"] = time.perf_counter() - t0
        selected_hp["rf_binary"] = {**build_rf_classifier(self.cfg, overrides=rf_b_ovr).get_params(), "calibration": cal_rf_b.selected_method}
        baseline_vs_opt["rf_binary"] = rf_b_hist
        cal_results["rf_binary"] = cal_rf_b

        # 2. XGBoost Binary
        t0 = time.perf_counter()
        xgb_b_ovr, xgb_b_hist = self._search_binary("xgb", X_tr, y_tr_bin, X_va, y_va_bin)
        xgb_binary, cal_xgb_b = evaluate_calibration_methods(
            estimator_builder=lambda: build_xgb_binary_classifier(self.cfg, y_tr_bin, overrides=xgb_b_ovr, seed_offset=0),
            X_train=X_tr,
            y_train=y_tr_bin,
            X_val=X_va,
            y_val=y_va_bin,
            model_slot="xgb_binary",
            methods=cal_methods,
            cv=safe_cv_bin,
            is_multiclass=False,
            n_bins=n_calibration_bins,
        )
        slot_times["xgb_binary"] = time.perf_counter() - t0
        selected_hp["xgb_binary"] = {
            **{k: v for k, v in build_xgb_binary_classifier(self.cfg, y_tr_bin, overrides=xgb_b_ovr).get_params().items() if v is not None},
            "calibration": cal_xgb_b.selected_method,
        }
        baseline_vs_opt["xgb_binary"] = xgb_b_hist
        cal_results["xgb_binary"] = cal_xgb_b

        # 3. RF Multiclass
        t0 = time.perf_counter()
        rf_m_ovr, rf_m_hist = self._search_multiclass(
            "rf", X_tr, y_tr_contig, None, X_va, y_va_canon_ids, present_names
        )
        rf_multiclass, cal_rf_m = evaluate_calibration_methods(
            estimator_builder=lambda: build_rf_classifier(self.cfg, overrides=rf_m_ovr, seed_offset=1),
            X_train=X_tr,
            y_train=y_tr_contig,
            X_val=X_va,
            y_val=y_va_canon_ids,
            model_slot="rf_multiclass",
            methods=cal_methods,
            cv=safe_cv_multi,
            is_multiclass=True,
            model_class_names=present_names,
            y_val_canonical_ids=y_va_canon_ids,
            n_bins=n_calibration_bins,
        )
        slot_times["rf_multiclass"] = time.perf_counter() - t0
        selected_hp["rf_multiclass"] = {**build_rf_classifier(self.cfg, overrides=rf_m_ovr).get_params(), "calibration": cal_rf_m.selected_method}
        baseline_vs_opt["rf_multiclass"] = rf_m_hist
        cal_results["rf_multiclass"] = cal_rf_m

        # 4. XGBoost Multiclass
        t0 = time.perf_counter()
        xgb_m_ovr, xgb_m_hist = self._search_multiclass(
            "xgb", X_tr, y_tr_contig, xgb_multi_sw, X_va, y_va_canon_ids, present_names
        )
        xgb_multiclass, cal_xgb_m = evaluate_calibration_methods(
            estimator_builder=lambda: build_xgb_multiclass_classifier(self.cfg, len(present_names), overrides=xgb_m_ovr, seed_offset=1),
            X_train=X_tr,
            y_train=y_tr_contig,
            X_val=X_va,
            y_val=y_va_canon_ids,
            model_slot="xgb_multiclass",
            methods=cal_methods,
            cv=safe_cv_multi,
            is_multiclass=True,
            model_class_names=present_names,
            y_val_canonical_ids=y_va_canon_ids,
            sample_weight=xgb_multi_sw,
            n_bins=n_calibration_bins,
        )
        slot_times["xgb_multiclass"] = time.perf_counter() - t0
        selected_hp["xgb_multiclass"] = {
            **{k: v for k, v in build_xgb_multiclass_classifier(self.cfg, len(present_names), overrides=xgb_m_ovr).get_params().items() if v is not None},
            "calibration": cal_xgb_m.selected_method,
        }
        baseline_vs_opt["xgb_multiclass"] = xgb_m_hist
        cal_results["xgb_multiclass"] = cal_xgb_m

        # 5. Isolation Forest — STRICTLY benign training flows only!
        t0 = time.perf_counter()
        X_benign_tr = X_tr[y_tr_bin == 0]
        iso_est = build_isolation_forest(self.cfg)
        iso_est.fit(X_benign_tr)
        raw_benign = -iso_est.decision_function(X_benign_tr)
        med = float(np.median(raw_benign))
        p95 = float(np.percentile(raw_benign, 95))
        q75 = float(np.percentile(raw_benign, 75))
        q25 = float(np.percentile(raw_benign, 25))
        iqr = max(q75 - q25, (p95 - med) / 1.645, 1e-4)
        isolation_forest = IsolationForestDetector(
            estimator=iso_est,
            benign_median_raw=med,
            benign_p95_raw=p95,
            benign_iqr_raw=iqr,
        )
        slot_times["isolation_forest"] = time.perf_counter() - t0
        selected_hp["isolation_forest"] = {
            "n_estimators": self.cfg.iso_n_estimators,
            "contamination": self.cfg.iso_contamination,
            "max_samples": self.cfg.iso_max_samples,
            "trained_on": "NORMAL_ONLY",
            "n_benign_train": int(len(X_benign_tr)),
        }

        # 6. OOD Reference Stats strictly from training split (class-conditional profiles)
        t0 = time.perf_counter()
        ood_stats = OODReferenceStats.fit(X_tr, labels=y_tr_str.tolist())
        ood_class_counts = {
            cls_name: int(np.sum(y_tr_str == cls_name))
            for cls_name in sorted(ood_stats.class_profiles.keys())
        }
        slot_times["ood_reference"] = time.perf_counter() - t0

        # 7. Populate validation metrics using ModelManager's own helper for exact contract parity
        val_metrics: dict[str, ModelValidationMetrics] = ModelManager._compute_validation_metrics(
            X_val=X_va,
            y_bin_val=y_va_bin,
            y_multi_val=y_va_canon_ids,
            rf_binary=rf_binary,
            xgb_binary=xgb_binary,
            rf_multiclass=rf_multiclass,
            xgb_multiclass=xgb_multiclass,
            rf_multiclass_classes=present_names,
            xgb_multiclass_classes=present_names,
        )

        # Initial performance-weighted DecisionPolicy (will be refined by ThresholdOptimizer on val)
        rf_b_s = max(val_metrics["rf_binary"].pr_auc * (1.0 - val_metrics["rf_binary"].brier_score), 0.01)
        xgb_b_s = max(val_metrics["xgb_binary"].pr_auc * (1.0 - val_metrics["xgb_binary"].brier_score), 0.01)
        rf_m_s = max(val_metrics["rf_multiclass"].f1_macro, 0.01)
        xgb_m_s = max(val_metrics["xgb_multiclass"].f1_macro, 0.01)
        initial_policy = DecisionPolicy(
            rf_binary_weight=round(rf_b_s / (rf_b_s + xgb_b_s), 4),
            xgb_binary_weight=round(xgb_b_s / (rf_b_s + xgb_b_s), 4),
            rf_multiclass_weight=round(rf_m_s / (rf_m_s + xgb_m_s), 4),
            xgb_multiclass_weight=round(xgb_m_s / (rf_m_s + xgb_m_s), 4),
        )

        manager = ModelManager(
            bundle_version=bundle_version,
            rf_binary=rf_binary,
            xgb_binary=xgb_binary,
            rf_multiclass=rf_multiclass,
            xgb_multiclass=xgb_multiclass,
            isolation_forest=isolation_forest,
            ood_stats=ood_stats,
            decision_policy=initial_policy,
            validation_metrics=val_metrics,
            classes=CANONICAL_CLASSES,
            rf_multiclass_classes=present_names,
            xgb_multiclass_classes=present_names,
        )

        total_elapsed = time.perf_counter() - t_start
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        return TrainedSuiteResult(
            model_manager=manager,
            training_time_seconds=total_elapsed,
            peak_python_memory_mb=peak_bytes / (1024.0 * 1024.0),
            per_slot_times_seconds=slot_times,
            selected_hyperparameters=selected_hp,
            baseline_vs_optimized=baseline_vs_opt,
            calibration_results=cal_results,
            rf_multiclass_classes=present_names,
            xgb_multiclass_classes=present_names,
            ood_class_counts=ood_class_counts,
            warnings=warnings,
        )
