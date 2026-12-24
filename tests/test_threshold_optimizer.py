"""Unit tests for validation-only DecisionPolicy optimization and EvaluatorProtocol."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from detection.contracts import EvaluatorProtocol
from detection.model_manager import ModelManager
from detection.schema import CANONICAL_CLASSES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.config import ThresholdOptimizationConfig
from training.threshold_optimizer import ThresholdOptimizer, optimize_decision_policy


def test_optimize_decision_policy_validation_sweep(trained_model_manager: ModelManager):
    df_val, y_val = generate_synthetic_flows(n_per_class=20, seed=303)
    X_val = validate_feature_dataframe(df_val)

    cfg = ThresholdOptimizationConfig(
        objective="recall_with_max_fpr",
        target_max_fpr=0.05,
        threshold_grid_step=0.05,
    )
    res = optimize_decision_policy(trained_model_manager, X_val, y_val, config=cfg)
    assert 0.0 < res.policy.review_threshold < res.policy.attack_threshold < 1.0
    assert abs(res.policy.rf_binary_weight + res.policy.xgb_binary_weight - 1.0) < 1e-3
    assert len(res.threshold_sweep) > 5
    assert res.achieved_val_metrics_at_threshold["fpr"] <= 0.05 or not res.constraint_satisfied


def test_threshold_optimizer_implements_evaluator_protocol(
    trained_model_manager: ModelManager, tmp_path: Path
):
    bundle_dir = trained_model_manager.save_bundle(tmp_path / "bundle")
    df_val, y_val = generate_synthetic_flows(n_per_class=10, seed=404)
    X_val = validate_feature_dataframe(df_val)
    val_npz = tmp_path / "val.npz"
    np.savez_compressed(
        val_npz,
        X=X_val,
        y_label=np.asarray(y_val, dtype=str),
        y_id=np.array([CANONICAL_CLASSES.index(l) for l in y_val], dtype=np.int64),
        schema_version=np.array([SCHEMA_VERSION], dtype=str),
        schema_hash=np.array([CANONICAL_SCHEMA_HASH], dtype=str),
    )

    optimizer = ThresholdOptimizer()
    assert isinstance(optimizer, EvaluatorProtocol)
    policy = optimizer.optimize_policy(str(bundle_dir), str(val_npz))
    assert policy.policy_version == "2.0.0-val-optimized"
    assert policy.review_threshold < policy.attack_threshold
