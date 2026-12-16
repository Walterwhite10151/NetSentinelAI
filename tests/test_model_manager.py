"""Tests for ModelManager: 5-model calibration, OOD reference stats, and bundle integrity."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from detection.contracts import DecisionPolicy
from detection.model_manager import ModelIntegrityError, ModelManager, TrainingConfig
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, SchemaValidationError, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow


def test_model_manager_predictions_shapes_and_calibration(trained_model_manager: ModelManager):
    df_test, y_test = generate_synthetic_flows(n_per_class=12, seed=101)
    X_test = validate_feature_dataframe(df_test)

    raw = trained_model_manager.predict_raw(X_test)
    n = X_test.shape[0]
    assert raw.rf_binary_prob.shape == (n,)
    assert raw.xgb_binary_prob.shape == (n,)
    assert raw.rf_multiclass_probs.shape == (n, len(CANONICAL_CLASSES))
    assert raw.xgb_multiclass_probs.shape == (n, len(CANONICAL_CLASSES))
    assert raw.isolation_forest_score.shape == (n,)
    assert raw.ood_distance.shape == (n,)

    assert np.all((raw.rf_binary_prob >= 0.0) & (raw.rf_binary_prob <= 1.0))
    assert np.all((raw.xgb_binary_prob >= 0.0) & (raw.xgb_binary_prob <= 1.0))
    assert np.allclose(raw.rf_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)
    assert np.allclose(raw.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)

    # Validation metrics should be recorded for all 4 supervised models
    assert set(trained_model_manager.validation_metrics.keys()) == {
        "rf_binary",
        "xgb_binary",
        "rf_multiclass",
        "xgb_multiclass",
    }
    for m in trained_model_manager.validation_metrics.values():
        assert m.roc_auc > 0.90
        assert m.pr_auc > 0.85
        assert 0.0 <= m.expected_calibration_error <= 1.0

    # OOD stats should strongly separate extreme OOD from normal flows
    normal_X = X_test[y_test == "NORMAL"]
    ood_row = make_extreme_ood_flow().reshape(1, -1)
    normal_ood_dist, _ = trained_model_manager.ood_stats.score(normal_X)
    extreme_ood_dist, extreme_oor = trained_model_manager.ood_stats.score(ood_row)
    assert float(np.median(normal_ood_dist)) < 3.0
    assert float(extreme_ood_dist[0]) > 8.0
    assert float(extreme_oor[0]) > 0.2

    # OOD top deviating features should return meaningful canonical feature names
    top_dev = trained_model_manager.ood_stats.top_deviating_features(ood_row[0], top_k=5)
    assert len(top_dev) == 5
    assert all(name in CANONICAL_FEATURE_NAMES and z > 0.0 for name, z in top_dev)

    # Structural invariant check: impossible packet_len_min > packet_len_max raises OOD distance
    bad_struct = normal_X[0:1].copy()
    bad_struct[0, CANONICAL_FEATURE_NAMES.index("packet_len_min")] = 1400.0
    bad_struct[0, CANONICAL_FEATURE_NAMES.index("packet_len_max")] = 100.0
    base_d, _ = trained_model_manager.ood_stats.score(normal_X[0:1])
    bad_d, _ = trained_model_manager.ood_stats.score(bad_struct)
    assert float(bad_d[0]) >= float(base_d[0]) + 5.0


def test_bundle_save_load_and_tamper_detection(trained_model_manager: ModelManager, tmp_path: Path):
    bundle_dir = trained_model_manager.save_bundle(tmp_path / "bundle_v2")
    assert (bundle_dir / "manifest.json").is_file()

    reloaded = ModelManager.load_bundle(bundle_dir, verify_checksums=True)
    df_test, _ = generate_synthetic_flows(n_per_class=4, seed=77)
    X = validate_feature_dataframe(df_test)

    p1 = trained_model_manager.predict_raw(X)
    p2 = reloaded.predict_raw(X)
    assert np.allclose(p1.rf_binary_prob, p2.rf_binary_prob)
    assert np.allclose(p1.xgb_binary_prob, p2.xgb_binary_prob)
    assert np.allclose(p1.isolation_forest_score, p2.isolation_forest_score)

    # Tamper with ood_stats.json -> must fail checksum check
    ood_path = bundle_dir / "ood_stats.json"
    ood_path.write_text(ood_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ModelIntegrityError, match="SHA-256 verification failed"):
        ModelManager.load_bundle(bundle_dir, verify_checksums=True)

    # Tamper with schema_hash in manifest -> must fail schema check
    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["schema_hash"] = "bad-hash"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SchemaValidationError, match="Schema hash mismatch"):
        ModelManager.load_bundle(bundle_dir, verify_checksums=False)


def test_policy_update_hook_for_evaluator(trained_model_manager: ModelManager):
    custom_policy = DecisionPolicy(rf_binary_weight=0.2, xgb_binary_weight=0.8, attack_threshold=0.70)
    original_policy = trained_model_manager.decision_policy
    try:
        trained_model_manager.update_decision_policy(custom_policy)
        assert trained_model_manager.decision_policy.attack_threshold == 0.70
        assert trained_model_manager.decision_policy.normalized_binary_weights == (0.2, 0.8)
    finally:
        trained_model_manager.update_decision_policy(original_policy)


def test_missing_class_training_and_bundle_roundtrip(tmp_path: Path):
    """Training with a non-contiguous subset of canonical classes must succeed cleanly."""
    df, labels = generate_synthetic_flows(n_per_class=35, seed=88)
    # Keep NORMAL (0), DOS_DDOS (1), WEB_ATTACK (5) — deliberately skipping 2, 3, 4
    subset_mask = np.isin(labels, ["NORMAL", "DOS_DDOS", "WEB_ATTACK"])
    X_sub = validate_feature_dataframe(df.loc[subset_mask].reset_index(drop=True))
    y_sub = labels[subset_mask]

    manager = ModelManager.fit_from_canonical(
        X_sub,
        y_sub,
        bundle_version="2.0.0-partial-classes",
        config=TrainingConfig(n_estimators_rf=20, n_estimators_xgb=20, calibration_cv=2),
    )
    preds = manager.predict_raw(X_sub[:10])
    assert preds.rf_multiclass_probs.shape == (10, len(CANONICAL_CLASSES))
    assert preds.xgb_multiclass_probs.shape == (10, len(CANONICAL_CLASSES))
    assert np.allclose(preds.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)
    # Absent classes (PORT_SCAN, BRUTE_FORCE, BOTNET) must have zero probability mass
    for absent in ("PORT_SCAN", "BRUTE_FORCE", "BOTNET"):
        c_idx = CANONICAL_CLASSES.index(absent)
        assert np.allclose(preds.xgb_multiclass_probs[:, c_idx], 0.0)

    bundle_dir = manager.save_bundle(tmp_path / "partial_bundle")
    reloaded = ModelManager.load_bundle(bundle_dir, verify_checksums=True)
    preds2 = reloaded.predict_raw(X_sub[:10])
    assert np.allclose(preds.xgb_multiclass_probs, preds2.xgb_multiclass_probs)


def test_bundle_integrity_missing_and_corrupted_artifacts(
    trained_model_manager: ModelManager, tmp_path: Path
):
    # Missing manifest.json
    empty_dir = tmp_path / "empty_bundle"
    empty_dir.mkdir()
    with pytest.raises(ModelIntegrityError, match="Missing manifest.json"):
        ModelManager.load_bundle(empty_dir)

    # Missing artifact file
    bundle_dir = trained_model_manager.save_bundle(tmp_path / "broken_bundle")
    (bundle_dir / "rf_binary.joblib").unlink()
    with pytest.raises(ModelIntegrityError, match="Missing artifact"):
        ModelManager.load_bundle(bundle_dir, verify_checksums=False)

    # Corrupted joblib payload (even when verify_checksums=False)
    (bundle_dir / "rf_binary.joblib").write_bytes(b"not-a-valid-joblib-pickle")
    with pytest.raises(ModelIntegrityError, match="Failed to deserialize"):
        ModelManager.load_bundle(bundle_dir, verify_checksums=False)
