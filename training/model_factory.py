"""Model construction, class-imbalance weighting, and bounded search spaces."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from xgboost import XGBClassifier

from detection.schema import CANONICAL_CLASSES
from training.config import ModelSearchConfig, ModelTrainingConfig


@dataclass(frozen=True)
class EncodedMulticlassTargets:
    """Contiguous class ID mapping allowing XGBoost/RF to train even when canonical classes are absent."""

    y_encoded: np.ndarray
    present_canonical_ids: tuple[int, ...]
    present_class_names: tuple[str, ...]
    canonical_to_contig: dict[int, int]


def encode_multiclass_targets(y_labels: Sequence[str]) -> EncodedMulticlassTargets:
    """Map canonical string labels to contiguous integers 0..K-1 for present classes only."""
    class_to_id = {name: idx for idx, name in enumerate(CANONICAL_CLASSES)}
    unknown = sorted({str(lbl) for lbl in y_labels if str(lbl) not in class_to_id})
    if unknown:
        raise ValueError(f"Non-canonical labels cannot be encoded: {unknown}")

    raw_ids = np.asarray([class_to_id[str(lbl)] for lbl in y_labels], dtype=np.int64)
    present_ids = tuple(sorted(int(c) for c in np.unique(raw_ids)))
    present_names = tuple(CANONICAL_CLASSES[c] for c in present_ids)
    canon_to_contig = {orig: contig for contig, orig in enumerate(present_ids)}
    y_contig = np.asarray([canon_to_contig[int(c)] for c in raw_ids], dtype=np.int64)

    return EncodedMulticlassTargets(
        y_encoded=y_contig,
        present_canonical_ids=present_ids,
        present_class_names=present_names,
        canonical_to_contig=canon_to_contig,
    )


def compute_balanced_sample_weights(y_encoded: np.ndarray) -> np.ndarray:
    """Compute inverse-frequency balanced sample weights normalized to mean 1.0."""
    y = np.asarray(y_encoded, dtype=np.int64)
    classes, counts = np.unique(y, return_counts=True)
    total = float(len(y))
    n_cls = float(len(classes))
    weight_map = {
        int(cls_val): total / (n_cls * float(cnt))
        for cls_val, cnt in zip(classes, counts)
    }
    weights = np.asarray([weight_map[int(v)] for v in y], dtype=np.float64)
    return weights


def compute_binary_scale_pos_weight(y_binary: np.ndarray) -> float:
    """Compute negative/positive ratio for XGBoost binary imbalance handling."""
    y = np.asarray(y_binary, dtype=np.int64)
    n_pos = int(np.sum(y == 1))
    n_neg = int(np.sum(y == 0))
    return float(n_neg / max(n_pos, 1))


def build_rf_classifier(
    cfg: ModelTrainingConfig,
    overrides: dict[str, Any] | None = None,
    seed_offset: int = 0,
) -> RandomForestClassifier:
    """Construct a reproducible, resource-conscious RandomForestClassifier."""
    params: dict[str, Any] = {
        "n_estimators": cfg.rf_n_estimators,
        "max_depth": cfg.rf_max_depth,
        "min_samples_leaf": cfg.rf_min_samples_leaf,
        "min_samples_split": cfg.rf_min_samples_split,
        "max_features": cfg.rf_max_features,
        "class_weight": cfg.rf_class_weight,
        "random_state": cfg.random_state + seed_offset,
        "n_jobs": cfg.n_jobs,
    }
    if overrides:
        params.update(overrides)
    return RandomForestClassifier(**params)


def build_xgb_binary_classifier(
    cfg: ModelTrainingConfig,
    y_binary_train: np.ndarray,
    overrides: dict[str, Any] | None = None,
    seed_offset: int = 0,
) -> XGBClassifier:
    """Construct a reproducible binary XGBClassifier with imbalance weighting."""
    scale_pos = compute_binary_scale_pos_weight(y_binary_train) if cfg.xgb_use_class_weight else 1.0
    params: dict[str, Any] = {
        "n_estimators": cfg.xgb_n_estimators,
        "max_depth": cfg.xgb_max_depth,
        "learning_rate": cfg.xgb_learning_rate,
        "subsample": cfg.xgb_subsample,
        "colsample_bytree": cfg.xgb_colsample_bytree,
        "min_child_weight": cfg.xgb_min_child_weight,
        "reg_alpha": cfg.xgb_reg_alpha,
        "reg_lambda": cfg.xgb_reg_lambda,
        "scale_pos_weight": scale_pos,
        "objective": "binary:logistic",
        "eval_metric": "logloss",
        "tree_method": "hist",
        "random_state": cfg.random_state + seed_offset,
        "n_jobs": cfg.n_jobs,
    }
    if overrides:
        params.update(overrides)
    return XGBClassifier(**params)


def build_xgb_multiclass_classifier(
    cfg: ModelTrainingConfig,
    n_present_classes: int,
    overrides: dict[str, Any] | None = None,
    seed_offset: int = 1,
) -> XGBClassifier:
    """Construct a reproducible multiclass XGBClassifier (falls back to binary:logistic if K==2)."""
    if n_present_classes < 2:
        raise ValueError(f"Multiclass XGBoost requires >= 2 distinct classes, got {n_present_classes}.")
    params: dict[str, Any] = {
        "n_estimators": cfg.xgb_n_estimators,
        "max_depth": cfg.xgb_max_depth,
        "learning_rate": cfg.xgb_learning_rate,
        "subsample": cfg.xgb_subsample,
        "colsample_bytree": cfg.xgb_colsample_bytree,
        "min_child_weight": cfg.xgb_min_child_weight,
        "reg_alpha": cfg.xgb_reg_alpha,
        "reg_lambda": cfg.xgb_reg_lambda,
        "objective": "multi:softprob" if n_present_classes > 2 else "binary:logistic",
        "num_class": n_present_classes if n_present_classes > 2 else None,
        "eval_metric": "mlogloss" if n_present_classes > 2 else "logloss",
        "tree_method": "hist",
        "random_state": cfg.random_state + seed_offset,
        "n_jobs": cfg.n_jobs,
    }
    if overrides:
        params.update(overrides)
    return XGBClassifier(**params)


def build_isolation_forest(cfg: ModelTrainingConfig) -> IsolationForest:
    """Construct a reproducible IsolationForest for benign-only novelty detection."""
    return IsolationForest(
        n_estimators=cfg.iso_n_estimators,
        contamination=cfg.iso_contamination,
        max_samples=cfg.iso_max_samples,
        random_state=cfg.random_state,
        n_jobs=cfg.n_jobs,
    )


def build_base_models(
    cfg: ModelTrainingConfig,
    y_binary_train: np.ndarray,
    n_present_classes: int,
) -> dict[str, Any]:
    """Instantiate all 5 uncalibrated base estimators."""
    return {
        "rf_binary": build_rf_classifier(cfg, seed_offset=0),
        "xgb_binary": build_xgb_binary_classifier(cfg, y_binary_train, seed_offset=0),
        "rf_multiclass": build_rf_classifier(cfg, seed_offset=1),
        "xgb_multiclass": build_xgb_multiclass_classifier(cfg, n_present_classes, seed_offset=1),
        "isolation_forest": build_isolation_forest(cfg),
    }


def build_bounded_search_space(
    search_cfg: ModelSearchConfig,
    family: str,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Build a bounded, deterministic list of candidate hyperparameter dicts (no exhaustive explosion)."""
    rng = np.random.default_rng(seed)
    candidates: list[dict[str, Any]] = []

    if family == "rf":
        full_grid = [
            {
                "n_estimators": n_est,
                "max_depth": depth,
                "min_samples_leaf": leaf,
            }
            for n_est in search_cfg.rf_n_estimators_options
            for depth in search_cfg.rf_max_depth_options
            for leaf in search_cfg.rf_min_samples_leaf_options
        ]
    elif family == "xgb":
        full_grid = [
            {
                "n_estimators": n_est,
                "max_depth": depth,
                "learning_rate": lr,
                "min_child_weight": mcw,
            }
            for n_est in search_cfg.xgb_n_estimators_options
            for depth in search_cfg.xgb_max_depth_options
            for lr in search_cfg.xgb_learning_rate_options
            for mcw in search_cfg.xgb_min_child_weight_options
        ]
    else:
        raise ValueError(f"Unsupported search family: {family!r}. Expected 'rf' or 'xgb'.")

    if len(full_grid) <= search_cfg.max_candidates_per_model:
        return full_grid

    selected_idx = np.sort(
        rng.choice(len(full_grid), size=search_cfg.max_candidates_per_model, replace=False)
    )
    for idx in selected_idx:
        candidates.append(full_grid[int(idx)])
    return candidates
