"""Tests for ModelManager bundle export, overwrite protection, checksums, and reload parity."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from detection.model_manager import ModelIntegrityError, ModelManager
from detection.schema import CANONICAL_CLASSES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.artifact_exporter import export_model_bundle, verify_exported_bundle
from training.config import ArtifactExportConfig


def test_export_bundle_roundtrip_and_overwrite_protection(
    trained_model_manager: ModelManager, tmp_path: Path
):
    df, _ = generate_synthetic_flows(n_per_class=5, seed=91)
    X_sample = validate_feature_dataframe(df)

    cfg = ArtifactExportConfig(
        output_root=str(tmp_path / "models" / "v2"),
        candidate_name="candidate_001",
        bundle_version="2.0.0-export-test",
        allow_overwrite=False,
        verify_reload=True,
    )
    res = export_model_bundle(
        model_manager=trained_model_manager,
        config=cfg,
        companion_reports={"evaluation_report.json": {"status": "unit_test"}},
        X_verify_sample=X_sample,
    )
    bundle_dir = Path(res.bundle_dir)
    assert res.reload_verified is True
    assert res.schema_version == SCHEMA_VERSION
    assert res.schema_hash == CANONICAL_SCHEMA_HASH
    assert (bundle_dir / "evaluation_report.json").is_file()
    for fname in ModelManager.ARTIFACT_FILES:
        assert fname in res.sha256_checksums
        assert (bundle_dir / fname).is_file()

    # Overwrite protection refuses to clobber existing candidate bundle
    with pytest.raises(FileExistsError, match="already exists"):
        export_model_bundle(model_manager=trained_model_manager, config=cfg)

    # Tampered model artifact fails SHA-256 verification on reload
    (bundle_dir / "xgb_binary.joblib").write_bytes(b"corrupted")
    with pytest.raises(ModelIntegrityError, match="SHA-256 verification failed"):
        verify_exported_bundle(bundle_dir, verify_checksums=True)


def test_manifest_contains_expected_slots_and_class_mappings(
    trained_model_manager: ModelManager, tmp_path: Path
):
    cfg = ArtifactExportConfig(
        output_root=str(tmp_path),
        candidate_name="cand_meta",
        bundle_version="2.0.0-meta",
    )
    res = export_model_bundle(trained_model_manager, config=cfg)
    manifest = json.loads(Path(res.manifest_path).read_text(encoding="utf-8"))
    assert manifest["schema_version"] == SCHEMA_VERSION
    assert manifest["schema_hash"] == CANONICAL_SCHEMA_HASH
    assert manifest["classes"] == list(CANONICAL_CLASSES)
    assert set(manifest["validation_metrics"].keys()) == {
        "rf_binary",
        "xgb_binary",
        "rf_multiclass",
        "xgb_multiclass",
    }
    assert "decision_policy" in manifest
    assert "byte_semantics" in manifest
    assert "feature_definition" in manifest


def test_export_bundle_rejects_mismatched_byte_semantics_when_strict(
    trained_model_manager: ModelManager, tmp_path: Path
):
    from detection.schema import FeatureCompatibilityError, build_canonical_feature_definition

    trained_model_manager.byte_semantics = "l4_payload_only"
    trained_model_manager.feature_definition = build_canonical_feature_definition(
        byte_semantics="l4_payload_only",
        feature_source="training:cic_ids2017_ml_csv",
    )
    cfg = ArtifactExportConfig(
        output_root=str(tmp_path),
        candidate_name="cand_l4",
        bundle_version="2.0.0-l4",
    )
    res = export_model_bundle(trained_model_manager, config=cfg)

    with pytest.raises(FeatureCompatibilityError, match="l3_ip_total"):
        ModelManager.load_bundle(res.bundle_dir, strict_feature_parity=True)

    with pytest.raises(FeatureCompatibilityError, match="l4_payload_only"):
        ModelManager.load_bundle(res.bundle_dir, expected_byte_semantics="l3_ip_total")

    loaded_relaxed = ModelManager.load_bundle(res.bundle_dir, strict_feature_parity=False)
    meta = loaded_relaxed.get_bundle_metadata()
    assert meta.byte_semantics == "l4_payload_only"
    assert meta.feature_definition.get("byte_semantics") == "l4_payload_only"
