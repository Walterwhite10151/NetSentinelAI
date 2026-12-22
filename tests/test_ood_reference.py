"""Unit tests for versioned OOD reference stats compatibility with Martin's OODReferenceStats."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from data_pipeline._schema_bridge import CANONICAL_FEATURE_INDEX, CANONICAL_FEATURE_NAMES
from data_pipeline.config import OODConfig
from data_pipeline.ood_reference import OOD_NON_ATTACK_DISCLAIMER, OODReferenceArtifact, build_ood_reference

try:
    from detection.model_manager import OODReferenceStats as _MartinOODReferenceStats
except ModuleNotFoundError:
    _MartinOODReferenceStats = None


def _synthetic_class_data(seed: int = 12) -> tuple[np.ndarray, list[str]]:
    rng = np.random.default_rng(seed)
    n_per = 40
    X_list = []
    labels = []
    for cls_name, dur_lo, dur_hi, ports_hi in (
        ("NORMAL", 100.0, 2000.0, 4),
        ("PORT_SCAN", 1.0, 30.0, 300),
    ):
        X = np.zeros((n_per, len(CANONICAL_FEATURE_NAMES)), dtype=np.float64)
        idx = CANONICAL_FEATURE_INDEX
        X[:, idx["flow_duration_ms"]] = rng.uniform(dur_lo, dur_hi, n_per)
        X[:, idx["total_fwd_packets"]] = rng.integers(2, 20, n_per)
        X[:, idx["total_bwd_packets"]] = rng.integers(1, 15, n_per)
        X[:, idx["total_fwd_bytes"]] = X[:, idx["total_fwd_packets"]] * 100.0
        X[:, idx["total_bwd_bytes"]] = X[:, idx["total_bwd_packets"]] * 150.0
        X[:, idx["is_tcp"]] = 1.0
        X[:, idx["src_unique_dst_ports_window"]] = rng.integers(1, ports_hi, n_per)
        X_list.append(X)
        labels.extend([cls_name] * n_per)
    return np.vstack(X_list), labels


def test_ood_reference_roundtrip_and_martin_compatibility(tmp_path: Path):
    X, labels = _synthetic_class_data()
    artifact = build_ood_reference(
        X,
        labels_train=labels,
        config=OODConfig(bundle_version="2.0.0-test-ood"),
        dataset_source="synthetic_fixture",
        byte_semantics="l3_ip_total",
    )
    assert artifact.disclaimer == OOD_NON_ATTACK_DISCLAIMER
    ood_path, meta_path = artifact.save(tmp_path / "ood")
    assert ood_path.is_file() and meta_path.is_file()

    # Load back via our artifact loader (with SHA-256 verification)
    loaded = OODReferenceArtifact.load(tmp_path / "ood", verify_checksum=True)
    assert set(loaded.class_profiles.keys()) == {"NORMAL", "PORT_SCAN"}

    # Directly load into Martin's detection.model_manager.OODReferenceStats when full ML deps are installed!
    raw_dict = json.loads(ood_path.read_text(encoding="utf-8"))
    if _MartinOODReferenceStats is not None:
        martin_ood = _MartinOODReferenceStats.from_dict(raw_dict)
        dists, _ = martin_ood.score(X[:5])
        assert dists.shape == (5,)
        assert float(np.median(dists)) < 3.0
    else:
        assert "class_profiles" in raw_dict
        for cls_name, prof in raw_dict["class_profiles"].items():
            assert set(prof.keys()) == {"medians", "iqr_scales", "lower_bounds", "upper_bounds"}
            for arr in prof.values():
                assert len(arr) == len(CANONICAL_FEATURE_NAMES)

    # Extreme outlier triggers high deviation and identifies deviating feature
    outlier = X[0].copy()
    outlier[CANONICAL_FEATURE_INDEX["total_fwd_bytes"]] = 1e9
    closest_cls, dist, top_feats = loaded.top_deviating_features(outlier, top_k=3)
    assert closest_cls in ("NORMAL", "PORT_SCAN")
    assert dist > 5.0
    assert top_feats[0][0] == "total_fwd_bytes"

    # Tamper detection
    ood_path.write_text(ood_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        OODReferenceArtifact.load(tmp_path / "ood", verify_checksum=True)
