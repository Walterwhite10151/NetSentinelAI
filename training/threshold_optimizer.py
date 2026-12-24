"""Validation-only DecisionPolicy optimizer implementing detection.contracts.EvaluatorProtocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, f1_score

from detection.contracts import DecisionPolicy, EvaluatorProtocol
from detection.model_manager import ModelManager, _align_multiclass_probs
from detection.schema import AttackCategory, CANONICAL_CLASSES, validate_feature_matrix
from training.config import ThresholdOptimizationConfig


@dataclass(frozen=True)
class PolicyOptimizationResult:
    """Optimized DecisionPolicy plus full validation threshold sweep audit trail."""

    policy: DecisionPolicy
    binary_weights: dict[str, float]
    multiclass_weights: dict[str, float]
    selected_attack_threshold: float
    selected_multiclass_attack_threshold: float
    selected_review_threshold: float
    selected_anomaly_threshold: float
    selected_ood_threshold: float
    selected_extreme_ood_threshold: float
    objective_name: str
    constraint_satisfied: bool
    achieved_val_metrics_at_threshold: dict[str, float]
    threshold_sweep: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy": self.policy.model_dump(mode="json"),
            "binary_weights": self.binary_weights,
            "multiclass_weights": self.multiclass_weights,
            "selected_attack_threshold": self.selected_attack_threshold,
            "selected_multiclass_attack_threshold": self.selected_multiclass_attack_threshold,
            "selected_review_threshold": self.selected_review_threshold,
            "selected_anomaly_threshold": self.selected_anomaly_threshold,
            "selected_ood_threshold": self.selected_ood_threshold,
            "selected_extreme_ood_threshold": self.selected_extreme_ood_threshold,
            "objective_name": self.objective_name,
            "constraint_satisfied": self.constraint_satisfied,
            "achieved_val_metrics_at_threshold": self.achieved_val_metrics_at_threshold,
            "threshold_sweep": self.threshold_sweep,
            "notes": list(self.notes),
        }


def _compute_threshold_row(y_bin: np.ndarray, probs: np.ndarray, thr: float) -> dict[str, float]:
    preds = (probs >= thr).astype(np.int64)
    tp = int(np.sum((preds == 1) & (y_bin == 1)))
    fp = int(np.sum((preds == 1) & (y_bin == 0)))
    fn = int(np.sum((preds == 0) & (y_bin == 1)))
    tn = int(np.sum((preds == 0) & (y_bin == 0)))
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    f1 = 2.0 * precision * recall / max(precision + recall, 1e-12)
    return {
        "threshold": round(float(thr), 4),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "fpr": round(float(fpr), 6),
        "fp_per_1k_benign": round(float(fpr * 1000.0), 4),
        "tp": float(tp),
        "fp": float(fp),
        "fn": float(fn),
        "tn": float(tn),
    }


def _select_threshold_from_sweep(
    y_bin: np.ndarray,
    probs: np.ndarray,
    cfg: ThresholdOptimizationConfig,
) -> tuple[float, dict[str, float], bool, list[dict[str, Any]]]:
    thresholds = np.arange(
        cfg.threshold_grid_min,
        cfg.threshold_grid_max + 1e-9,
        cfg.threshold_grid_step,
    )
    sweep = [_compute_threshold_row(y_bin, probs, float(t)) for t in thresholds]
    feasible = [row for row in sweep if row["fpr"] <= cfg.target_max_fpr]
    constraint_ok = len(feasible) > 0
    pool = feasible if constraint_ok else sweep

    if cfg.objective == "recall_with_max_fpr":
        best = max(pool, key=lambda r: (r["recall"], r["precision"], r["f1"], -r["fpr"]))
    elif cfg.objective == "f_beta_with_max_fpr":
        b2 = cfg.f_beta ** 2
        best = max(
            pool,
            key=lambda r: (
                (1.0 + b2) * r["precision"] * r["recall"] / max(b2 * r["precision"] + r["recall"], 1e-12),
                -r["fpr"],
            ),
        )
    else:  # f1_with_max_fpr
        best = max(pool, key=lambda r: (r["f1"], r["precision"], r["recall"], -r["fpr"]))

    return float(best["threshold"]), best, constraint_ok, sweep


def optimize_decision_policy(
    model_manager: ModelManager,
    X_val: np.ndarray,
    y_val_labels: Sequence[str],
    config: ThresholdOptimizationConfig | None = None,
) -> PolicyOptimizationResult:
    """Tune validated fusion weights, thresholds, and OOD/anomaly cutoffs on validation data ONLY."""
    cfg = config or ThresholdOptimizationConfig()
    X_v = validate_feature_matrix(X_val, check_bounds=False)
    y_str = np.asarray([str(lbl) for lbl in y_val_labels])
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_bin = (y_str != AttackCategory.NORMAL.value).astype(np.int64)
    y_multi_ids = np.asarray([class_to_id[lbl] for lbl in y_str], dtype=np.int64)

    raw = model_manager.predict_raw(X_v, check_bounds=False)
    notes: list[str] = []

    # 1. Validated performance-based fusion weights (never blind 50/50 unless validated equal)
    has_attack = int(np.sum(y_bin == 1)) > 0
    rf_b_pr = float(average_precision_score(y_bin, raw.rf_binary_prob)) if has_attack else 0.5
    xgb_b_pr = float(average_precision_score(y_bin, raw.xgb_binary_prob)) if has_attack else 0.5
    rf_b_brier = float(brier_score_loss(y_bin, raw.rf_binary_prob))
    xgb_b_brier = float(brier_score_loss(y_bin, raw.xgb_binary_prob))

    rf_b_skill = max(rf_b_pr * (1.0 - rf_b_brier), 0.01)
    xgb_b_skill = max(xgb_b_pr * (1.0 - xgb_b_brier), 0.01)
    w_rf_bin = round(rf_b_skill / (rf_b_skill + xgb_b_skill), 4)
    w_xgb_bin = round(1.0 - w_rf_bin, 4)

    rf_m_f1 = max(float(f1_score(y_multi_ids, np.argmax(raw.rf_multiclass_probs, axis=1), average="macro", zero_division=0)), 0.01)
    xgb_m_f1 = max(float(f1_score(y_multi_ids, np.argmax(raw.xgb_multiclass_probs, axis=1), average="macro", zero_division=0)), 0.01)
    w_rf_multi = round(rf_m_f1 / (rf_m_f1 + xgb_m_f1), 4)
    w_xgb_multi = round(1.0 - w_rf_multi, 4)

    ens_bin_prob = np.clip(w_rf_bin * raw.rf_binary_prob + w_xgb_bin * raw.xgb_binary_prob, 0.0, 1.0)
    ens_multi_prob = _align_multiclass_probs(
        w_rf_multi * raw.rf_multiclass_probs + w_xgb_multi * raw.xgb_multiclass_probs,
        CANONICAL_CLASSES,
        CANONICAL_CLASSES,
    )
    normal_idx = CANONICAL_CLASSES.index(AttackCategory.NORMAL.value)
    multi_atk_prob = np.clip(1.0 - ens_multi_prob[:, normal_idx], 0.0, 1.0)

    # 2. Binary and multiclass attack thresholds under FPR constraint
    atk_thr, best_row, bin_ok, sweep = _select_threshold_from_sweep(y_bin, ens_bin_prob, cfg)
    multi_thr, multi_row, multi_ok, _ = _select_threshold_from_sweep(y_bin, multi_atk_prob, cfg)

    if not bin_ok:
        notes.append(
            f"No binary threshold achieved target FPR <= {cfg.target_max_fpr:.2%} on validation data; "
            f"selected best unconstrained threshold={atk_thr:.4f} (FPR={best_row['fpr']:.4%})."
        )
    if not multi_ok:
        notes.append(
            f"No multiclass attack threshold achieved target FPR <= {cfg.target_max_fpr:.2%} on validation data; "
            f"selected best unconstrained threshold={multi_thr:.4f} (FPR={multi_row['fpr']:.4%})."
        )

    review_thr = max(
        cfg.min_review_threshold,
        min(atk_thr - 0.05, atk_thr - cfg.review_margin_below_attack),
    )
    review_thr = round(float(np.clip(review_thr, 0.05, atk_thr - 0.01)), 4)

    # 3. Unsupervised Isolation Forest & OOD thresholds calibrated from validation distributions
    benign_mask = y_bin == 0
    if np.any(benign_mask):
        iso_thr = float(np.percentile(raw.isolation_forest_score[benign_mask], cfg.anomaly_benign_quantile * 100.0))
        iso_thr = round(float(np.clip(iso_thr, 0.50, 0.99)), 4)
    else:
        iso_thr = 0.78
        notes.append("No benign flows in validation split; kept default anomaly_score_threshold=0.78.")

    if raw.ood_distance.size > 0:
        ood_thr = float(np.percentile(raw.ood_distance, cfg.ood_in_dist_quantile * 100.0))
        ood_thr = round(float(max(ood_thr, 4.5)), 4)
    else:
        ood_thr = 4.5
    ext_ood_thr = round(float(max(8.0, ood_thr * cfg.extreme_ood_multiplier)), 4)

    policy = DecisionPolicy(
        policy_version="2.0.0-val-optimized",
        rf_binary_weight=w_rf_bin,
        xgb_binary_weight=w_xgb_bin,
        rf_multiclass_weight=w_rf_multi,
        xgb_multiclass_weight=w_xgb_multi,
        attack_threshold=round(atk_thr, 4),
        multiclass_attack_threshold=round(multi_thr, 4),
        review_threshold=review_thr,
        category_min_confidence=cfg.min_category_confidence,
        max_binary_disagreement=cfg.max_binary_disagreement,
        max_multiclass_jsd=cfg.max_multiclass_jsd,
        max_multiclass_entropy=cfg.max_multiclass_entropy,
        min_multiclass_margin=cfg.min_multiclass_margin,
        anomaly_score_threshold=iso_thr,
        ood_distance_threshold=ood_thr,
        extreme_ood_override_threshold=ext_ood_thr,
    )

    notes.append(
        "Thresholds and weights were tuned EXCLUSIVELY on validation data using objective "
        f"'{cfg.objective}' with target FPR <= {cfg.target_max_fpr:.2%}."
    )
    return PolicyOptimizationResult(
        policy=policy,
        binary_weights={"rf_binary": w_rf_bin, "xgb_binary": w_xgb_bin},
        multiclass_weights={"rf_multiclass": w_rf_multi, "xgb_multiclass": w_xgb_multi},
        selected_attack_threshold=policy.attack_threshold,
        selected_multiclass_attack_threshold=policy.multiclass_attack_threshold,
        selected_review_threshold=policy.review_threshold,
        selected_anomaly_threshold=policy.anomaly_score_threshold,
        selected_ood_threshold=policy.ood_distance_threshold,
        selected_extreme_ood_threshold=policy.extreme_ood_override_threshold,
        objective_name=cfg.objective,
        constraint_satisfied=bool(bin_ok and multi_ok),
        achieved_val_metrics_at_threshold=best_row,
        threshold_sweep=sweep,
        notes=notes,
    )


class ThresholdOptimizer(EvaluatorProtocol):
    """Concrete EvaluatorProtocol implementation conforming to detection/contracts.py."""

    def __init__(self, config: ThresholdOptimizationConfig | None = None) -> None:
        self.config = config or ThresholdOptimizationConfig()

    def optimize_policy(self, bundle_dir: str, validation_dataset_path: str) -> DecisionPolicy:
        """Load bundle and validation .npz dataset, then return calibrated DecisionPolicy."""
        manager = ModelManager.load_bundle(bundle_dir, verify_checksums=True)
        val_path = Path(validation_dataset_path)
        if not val_path.is_file():
            raise FileNotFoundError(f"Validation dataset not found: {val_path}")

        if val_path.suffix.lower() == ".npz":
            with np.load(val_path, allow_pickle=False) as archive:
                X_val = np.asarray(archive["X"], dtype=np.float64)
                y_val = np.asarray([str(lbl) for lbl in archive["y_label"].tolist()], dtype=str)
        elif val_path.suffix.lower() == ".csv":
            import pandas as pd

            from detection.schema import CANONICAL_FEATURE_NAMES

            df = pd.read_csv(val_path)
            X_val = df.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
            label_col = "label" if "label" in df.columns else "normalized_label"
            y_val = df[label_col].astype(str).to_numpy()
        else:
            raise ValueError(f"Unsupported validation dataset format: {val_path.suffix}. Expected .npz or .csv.")

        result = optimize_decision_policy(manager, X_val, y_val, config=self.config)
        return result.policy
