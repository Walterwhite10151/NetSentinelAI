"""Unit tests for FlowPreprocessor: train-only fitting, leakage prevention, serialization."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from data_pipeline.config import PreprocessingConfig
from data_pipeline.preprocessing import FlowPreprocessor
from data_pipeline._schema_bridge import CANONICAL_FEATURE_INDEX, CANONICAL_FEATURE_NAMES, validate_feature_matrix


def _synthetic_canonical_matrix(n: int = 40, seed: int = 7) -> np.ndarray:
    rng = np.random.default_rng(seed)
    X = np.zeros((n, len(CANONICAL_FEATURE_NAMES)), dtype=np.float64)
    idx = CANONICAL_FEATURE_INDEX
    X[:, idx["flow_duration_ms"]] = rng.uniform(50.0, 2000.0, n)
    X[:, idx["total_fwd_packets"]] = rng.integers(2, 30, n)
    X[:, idx["total_bwd_packets"]] = rng.integers(1, 25, n)
    X[:, idx["total_fwd_bytes"]] = X[:, idx["total_fwd_packets"]] * 120.0
    X[:, idx["total_bwd_bytes"]] = X[:, idx["total_bwd_packets"]] * 250.0
    X[:, idx["flow_bytes_per_sec"]] = (X[:, idx["total_fwd_bytes"]] + X[:, idx["total_bwd_bytes"]]) / (X[:, idx["flow_duration_ms"]] / 1000.0)
    X[:, idx["flow_packets_per_sec"]] = (X[:, idx["total_fwd_packets"]] + X[:, idx["total_bwd_packets"]]) / (X[:, idx["flow_duration_ms"]] / 1000.0)
    X[:, idx["fwd_packet_len_mean"]] = 120.0
    X[:, idx["bwd_packet_len_mean"]] = 250.0
    X[:, idx["packet_len_min"]] = 60.0
    X[:, idx["packet_len_max"]] = 1400.0
    X[:, idx["down_up_ratio"]] = np.clip(X[:, idx["total_bwd_bytes"]] / np.maximum(X[:, idx["total_fwd_bytes"]], 1.0), 0.0, 1000.0)
    X[:, idx["dst_port_bucket"]] = 0.0
    X[:, idx["is_tcp"]] = 1.0
    X[:, idx["src_unique_dst_ports_window"]] = rng.integers(1, 4, n)
    return X


def test_train_only_fitting_prevents_leakage():
    X_train = _synthetic_canonical_matrix(30, seed=1)
    X_test = _synthetic_canonical_matrix(10, seed=2)
    # Inject extreme values in X_test and NaN to prove imputer/scaler never peek at test data
    dur_idx = CANONICAL_FEATURE_INDEX["flow_duration_ms"]
    expected_train_median = float(np.median(X_train[:, dur_idx]))
    X_test[0, dur_idx] = np.nan
    X_test[1, dur_idx] = 500_000.0

    prep = FlowPreprocessor(
        PreprocessingConfig(
            missing_policy="impute_median",
            inf_policy="to_nan_then_handle",
            scaling_strategy="none",
        )
    )
    with pytest.raises(RuntimeError, match="must be fitted on training data"):
        prep.transform_matrix(X_test)

    prep.fit(X_train)
    X_test_out, kept, report = prep.transform_matrix(X_test)
    assert len(kept) == 10
    assert report.imputed_values_count == 1
    assert X_test_out[0, dur_idx] == pytest.approx(expected_train_median)
    # Refit check: training median unchanged
    assert X_test_out[1, dur_idx] == pytest.approx(500_000.0)


def test_missing_inf_and_invalid_row_policies():
    X = _synthetic_canonical_matrix(6, seed=3)
    X[0, CANONICAL_FEATURE_INDEX["flow_bytes_per_sec"]] = np.inf
    X[1, CANONICAL_FEATURE_INDEX["syn_flag_ratio"]] = np.nan
    X[2, CANONICAL_FEATURE_INDEX["syn_flag_ratio"]] = 1.8  # bound violation

    prep_reject = FlowPreprocessor(
        PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="reject",
        )
    )
    out, kept, report = prep_reject.transform_matrix(X)
    assert out.shape == (3, 28)
    assert kept.tolist() == [3, 4, 5]
    assert report.rejected_rows == 3
    validate_feature_matrix(out, check_bounds=True)

    # Clip bounds policy keeps row 2 clipped to 1.0
    prep_clip = FlowPreprocessor(
        PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="clip",
        )
    )
    out_c, kept_c, report_c = prep_clip.transform_matrix(X)
    assert out_c.shape == (4, 28)
    assert kept_c.tolist() == [2, 3, 4, 5]
    assert out_c[0, CANONICAL_FEATURE_INDEX["syn_flag_ratio"]] == pytest.approx(1.0)
    assert report_c.clipped_values_count == 1
    validate_feature_matrix(out_c, check_bounds=True)


def test_bundle_serialization_roundtrip_and_checksum(tmp_path: Path):
    X_train = _synthetic_canonical_matrix(25, seed=9)
    prep = FlowPreprocessor(
        PreprocessingConfig(
            missing_policy="impute_median",
            scaling_strategy="robust",
            log1p_features=("flow_bytes_per_sec",),
        )
    )
    X_tr_out, _, _ = prep.fit_transform(X_train)
    bundle_path = prep.save(tmp_path / "preprocessor_bundle.json")

    loaded = FlowPreprocessor.load(bundle_path, verify_checksum=True)
    X_tr_loaded, _, _ = loaded.transform_matrix(X_train)
    assert np.allclose(X_tr_out, X_tr_loaded)

    # Tamper detection
    bundle_path.write_text(bundle_path.read_text(encoding="utf-8").replace("robust", "standard"), encoding="utf-8")
    with pytest.raises(ValueError, match="checksum mismatch"):
        FlowPreprocessor.load(bundle_path, verify_checksum=True)
