"""Versioned ModelManager bundle export and reload integrity verification."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from detection.model_manager import ModelManager, _sha256_file
from detection.schema import CANONICAL_CLASSES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION
from training.config import ArtifactExportConfig


@dataclass(frozen=True)
class BundleExportResult:
    """Summary of an exported and reload-verified ModelManager bundle."""

    bundle_dir: str
    bundle_version: str
    schema_version: str
    schema_hash: str
    manifest_path: str
    artifact_sizes_bytes: dict[str, int]
    total_size_mb: float
    sha256_checksums: dict[str, str]
    reload_verified: bool
    companion_files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_dir": self.bundle_dir,
            "bundle_version": self.bundle_version,
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "manifest_path": self.manifest_path,
            "artifact_sizes_bytes": dict(self.artifact_sizes_bytes),
            "total_size_mb": round(self.total_size_mb, 4),
            "sha256_checksums": dict(self.sha256_checksums),
            "reload_verified": self.reload_verified,
            "companion_files": list(self.companion_files),
        }


def verify_exported_bundle(
    bundle_dir: str | Path,
    X_sample: np.ndarray | None = None,
    reference_manager: ModelManager | None = None,
    verify_checksums: bool = True,
) -> ModelManager:
    """Load bundle through the actual ModelManager and validate shapes, probabilities, and parity."""
    reloaded = ModelManager.load_bundle(bundle_dir, verify_checksums=verify_checksums)
    reloaded_meta = reloaded.get_bundle_metadata()
    assert reloaded_meta.schema_version == SCHEMA_VERSION, (
        f"Schema version mismatch on reload: {reloaded_meta.schema_version!r} != {SCHEMA_VERSION!r}"
    )
    assert reloaded_meta.schema_hash == CANONICAL_SCHEMA_HASH, (
        f"Schema hash mismatch on reload: {reloaded_meta.schema_hash!r} != {CANONICAL_SCHEMA_HASH!r}"
    )
    assert tuple(reloaded_meta.classes) == CANONICAL_CLASSES, (
        f"Class mapping mismatch on reload: {reloaded_meta.classes!r} != {CANONICAL_CLASSES!r}"
    )
    if reference_manager is not None:
        assert reloaded.byte_semantics == reference_manager.byte_semantics, (
            f"byte_semantics mismatch on reload: {reloaded.byte_semantics!r} != {reference_manager.byte_semantics!r}"
        )
        assert reloaded.feature_definition.get("byte_semantics") == reloaded.byte_semantics, (
            "Reloaded feature_definition.byte_semantics does not match bundle byte_semantics."
        )
    if X_sample is not None and X_sample.shape[0] > 0:
        preds = reloaded.predict_raw(X_sample, check_bounds=False)
        n = X_sample.shape[0]
        k = len(CANONICAL_CLASSES)
        assert preds.rf_binary_prob.shape == (n,), f"Bad rf_binary shape: {preds.rf_binary_prob.shape}"
        assert preds.xgb_binary_prob.shape == (n,), f"Bad xgb_binary shape: {preds.xgb_binary_prob.shape}"
        assert preds.rf_multiclass_probs.shape == (n, k), f"Bad rf_multi shape: {preds.rf_multiclass_probs.shape}"
        assert preds.xgb_multiclass_probs.shape == (n, k), f"Bad xgb_multi shape: {preds.xgb_multiclass_probs.shape}"
        assert preds.isolation_forest_score.shape == (n,), f"Bad iso shape: {preds.isolation_forest_score.shape}"
        assert np.all(np.isfinite(preds.rf_binary_prob)) and np.all((preds.rf_binary_prob >= 0.0) & (preds.rf_binary_prob <= 1.0))
        assert np.all(np.isfinite(preds.xgb_binary_prob)) and np.all((preds.xgb_binary_prob >= 0.0) & (preds.xgb_binary_prob <= 1.0))
        assert np.allclose(preds.rf_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)
        assert np.allclose(preds.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)
        assert np.all(np.isfinite(preds.isolation_forest_score))

        if reference_manager is not None:
            ref_preds = reference_manager.predict_raw(X_sample, check_bounds=False)
            assert np.allclose(preds.rf_binary_prob, ref_preds.rf_binary_prob, atol=1e-6)
            assert np.allclose(preds.xgb_binary_prob, ref_preds.xgb_binary_prob, atol=1e-6)
            assert np.allclose(preds.rf_multiclass_probs, ref_preds.rf_multiclass_probs, atol=1e-6)
            assert np.allclose(preds.xgb_multiclass_probs, ref_preds.xgb_multiclass_probs, atol=1e-6)
            assert np.allclose(preds.isolation_forest_score, ref_preds.isolation_forest_score, atol=1e-6)

    return reloaded


def export_model_bundle(
    model_manager: ModelManager,
    config: ArtifactExportConfig | None = None,
    companion_reports: dict[str, dict[str, Any]] | None = None,
    preprocessing_bundle_path: str | Path | None = None,
    X_verify_sample: np.ndarray | None = None,
    overwrite_dir: Path | None = None,
) -> BundleExportResult:
    """Export a ModelManager bundle using save_bundle(), write companion metadata, and verify reload."""
    cfg = config or ArtifactExportConfig()
    target_dir = overwrite_dir if overwrite_dir is not None else (Path(cfg.output_root) / cfg.candidate_name)

    if target_dir.exists() and any(target_dir.iterdir()) and not cfg.allow_overwrite:
        raise FileExistsError(
            f"Bundle directory '{target_dir}' already exists and is non-empty. "
            "Use a new candidate_name or explicitly set allow_overwrite=True to protect validated artifacts."
        )

    model_manager.bundle_version = cfg.bundle_version
    bundle_path = model_manager.save_bundle(target_dir)

    companion_written: list[str] = []
    if companion_reports:
        for filename, payload in companion_reports.items():
            out_path = bundle_path / filename
            out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            companion_written.append(filename)

    if preprocessing_bundle_path is not None and Path(preprocessing_bundle_path).is_file():
        dst = bundle_path / "preprocessing_metadata.json"
        shutil.copy2(preprocessing_bundle_path, dst)
        companion_written.append("preprocessing_metadata.json")

    manifest_path = bundle_path / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checksums = dict(manifest.get("sha256_checksums", {}))
    checksums["manifest.json"] = _sha256_file(manifest_path)

    artifact_sizes: dict[str, int] = {}
    for fname in list(ModelManager.ARTIFACT_FILES) + ["manifest.json"] + companion_written:
        fpath = bundle_path / fname
        if fpath.is_file():
            artifact_sizes[fname] = int(fpath.stat().st_size)

    total_bytes = sum(artifact_sizes.values())
    reload_ok = False
    if cfg.verify_reload:
        verify_exported_bundle(
            bundle_dir=bundle_path,
            X_sample=X_verify_sample,
            reference_manager=model_manager,
            verify_checksums=cfg.verify_checksums,
        )
        reload_ok = True

    return BundleExportResult(
        bundle_dir=str(bundle_path),
        bundle_version=cfg.bundle_version,
        schema_version=SCHEMA_VERSION,
        schema_hash=CANONICAL_SCHEMA_HASH,
        manifest_path=str(manifest_path),
        artifact_sizes_bytes=artifact_sizes,
        total_size_mb=total_bytes / (1024.0 * 1024.0),
        sha256_checksums=checksums,
        reload_verified=reload_ok,
        companion_files=companion_written,
    )
