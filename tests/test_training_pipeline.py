"""Unit tests for dataset preparation checks, leakage auditing, and full training pipeline."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION, SchemaValidationError, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_loader import (
    audit_dataframe_leakage,
    audit_feature_matrix,
    load_prepared_splits,
)
from training.split_manager import audit_cross_split_leakage
from training.trainer import ModelSuiteTrainer
from training.training_pipeline import TrainingPipeline


def _save_synthetic_prepared_dir(root: Path, n_per_class: int = 30, seed: int = 17) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    df, y = generate_synthetic_flows(n_per_class=n_per_class, seed=seed)
    X = validate_feature_dataframe(df)
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_ids = np.array([class_to_id[lbl] for lbl in y], dtype=np.int64)

    n = len(X)
    n_tr = int(0.70 * n)
    n_va = int(0.85 * n)
    for name, sl in (("train", slice(0, n_tr)), ("val", slice(n_tr, n_va)), ("test", slice(n_va, n))):
        np.savez_compressed(
            root / f"{name}.npz",
            X=X[sl],
            y_label=np.asarray(y[sl], dtype=str),
            y_id=y_ids[sl],
            feature_names=np.asarray(CANONICAL_FEATURE_NAMES, dtype=str),
            schema_version=np.array([SCHEMA_VERSION], dtype=str),
            schema_hash=np.array([CANONICAL_SCHEMA_HASH], dtype=str),
        )
    import json

    (root / "dataset_manifest.json").write_text(
        json.dumps(
            {
                "dataset_source": "synthetic_unit_test_fixture",
                "byte_semantics": "l3_ip_total",
                "schema_version": SCHEMA_VERSION,
                "schema_hash": CANONICAL_SCHEMA_HASH,
            }
        ),
        encoding="utf-8",
    )
    return root


def test_dataset_audit_and_leakage_detection():
    df, y = generate_synthetic_flows(n_per_class=8, seed=12)
    X = validate_feature_dataframe(df)
    # Inject exact duplicate with contradictory label
    X_dup = np.vstack([X, X[0:1]])
    y_dup = np.append(y, "WEB_ATTACK" if y[0] != "WEB_ATTACK" else "NORMAL")
    rep = audit_feature_matrix(X_dup, y_dup, split_name="dup_check")
    assert rep.exact_duplicate_rows == 1
    assert rep.contradictory_duplicate_groups == 1

    flagged = audit_dataframe_leakage(["flow_duration_ms", "src_ip", "Label", "timestamp_utc"])
    assert set(flagged) == {"src_ip", "Label", "timestamp_utc"}

    lk = audit_cross_split_leakage(X[:20], X[19:30], X[30:], train_indices=range(20), val_indices=range(19, 30), test_indices=range(30, len(X)))
    assert lk.is_index_disjoint is False
    assert lk.train_val_index_overlap == 1
    assert lk.train_val_feature_duplicates >= 1


def test_loader_rejects_non_canonical_labels(tmp_path: Path):
    prep = _save_synthetic_prepared_dir(tmp_path / "bad_labels", n_per_class=10)
    with np.load(prep / "train.npz", allow_pickle=False) as arc:
        data = {k: arc[k] for k in arc.files}
    y_bad = data["y_label"].copy()
    y_bad[0] = "UNKNOWN"
    data["y_label"] = y_bad
    np.savez_compressed(prep / "train.npz", **data)
    with pytest.raises(SchemaValidationError, match="Non-canonical labels"):
        load_prepared_splits(prep)


def test_end_to_end_training_pipeline_and_missing_class_support(tmp_path: Path):
    prep = _save_synthetic_prepared_dir(tmp_path / "prep", n_per_class=28, seed=23)
    cfg = TrainingPipelineConfig(
        model_training=ModelTrainingConfig(
            random_state=42,
            n_jobs=1,
            rf_n_estimators=20,
            rf_max_depth=10,
            xgb_n_estimators=20,
            xgb_max_depth=4,
            calibration_cv=2,
            compare_calibration_methods=True,
        ),
        search=ModelSearchConfig(enabled=True, max_candidates_per_model=2),
        threshold=ThresholdOptimizationConfig(threshold_grid_step=0.05),
        evaluation=EvaluationConfig(run_decision_engine_eval=True, max_decision_engine_eval_rows=200),
        export=ArtifactExportConfig(
            output_root=str(tmp_path / "models" / "v2"),
            candidate_name="unit_cand_001",
            bundle_version="2.0.0-unit-cand",
            verify_reload=True,
        ),
    )
    summary = TrainingPipeline(config=cfg).run_from_prepared_dir(prep)
    assert summary.bundle_export.reload_verified is True
    assert summary.leakage_audit.train_test_feature_duplicates == 0
    assert (Path(summary.bundle_export.bundle_dir) / "training_metadata.json").is_file()
    assert (Path(summary.bundle_export.bundle_dir) / "run_summary.json").is_file()
    assert summary.trained_metadata["selected_hyperparameters"]["isolation_forest"]["trained_on"] == "NORMAL_ONLY"

    # Also test trainer with a subset of canonical classes (missing PORT_SCAN, BRUTE_FORCE, BOTNET)
    df, y = generate_synthetic_flows(n_per_class=25, seed=31)
    mask = np.isin(y, ["NORMAL", "DOS_DDOS", "WEB_ATTACK"])
    X_sub = validate_feature_dataframe(df.loc[mask].reset_index(drop=True))
    y_sub = y[mask]
    split = int(0.75 * len(X_sub))
    trainer = ModelSuiteTrainer(
        training_config=ModelTrainingConfig(rf_n_estimators=15, xgb_n_estimators=15, calibration_cv=2, n_jobs=1, compare_calibration_methods=False),
        search_config=ModelSearchConfig(enabled=False),
    )
    res = trainer.fit(X_sub[:split], y_sub[:split], X_sub[split:], y_sub[split:], bundle_version="2.0.0-partial")
    preds = res.model_manager.predict_raw(X_sub[split:])
    for absent in ("PORT_SCAN", "BRUTE_FORCE", "BOTNET"):
        assert np.allclose(preds.xgb_multiclass_probs[:, CANONICAL_CLASSES.index(absent)], 0.0)
    assert np.allclose(preds.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)


def test_detect_encoding_handles_mid_file_cp1252_byte(tmp_path: Path):
    """Regression test for CIC-IDS2017 WebAttacks CSV containing 0x96 past the first 64 KB."""
    from data_pipeline.ingestion import _detect_encoding

    csv_path = tmp_path / "web_attacks_encoding.csv"
    ascii_padding = b"a,b,BENIGN\n" * 8000  # > 80 KB of pure ASCII
    cp1252_row = b"a,b,Web Attack \x96 Brute Force\n"
    csv_path.write_bytes(ascii_padding + cp1252_row)

    detected = _detect_encoding(csv_path, ("utf-8-sig", "utf-8", "cp1252", "latin-1"))
    assert detected == "cp1252"
