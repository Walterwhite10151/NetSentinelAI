"""Unit tests for lightweight DataQualityMonitor and ReferenceDistribution."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from data_pipeline.distribution_monitor import (
    SHIFT_NON_ATTACK_DISCLAIMER,
    DataQualityMonitor,
    ReferenceDistribution,
)
from data_pipeline._schema_bridge import CANONICAL_FEATURE_INDEX, CANONICAL_FEATURE_NAMES


def _make_matrix(n: int = 100, seed: int = 11, dur_scale: float = 1.0) -> np.ndarray:
    rng = np.random.default_rng(seed)
    X = np.zeros((n, len(CANONICAL_FEATURE_NAMES)), dtype=np.float64)
    idx = CANONICAL_FEATURE_INDEX
    X[:, idx["flow_duration_ms"]] = rng.uniform(100.0, 1000.0, n) * dur_scale
    X[:, idx["total_fwd_packets"]] = rng.integers(5, 25, n)
    X[:, idx["total_bwd_packets"]] = rng.integers(5, 25, n)
    X[:, idx["total_fwd_bytes"]] = X[:, idx["total_fwd_packets"]] * 120.0
    X[:, idx["total_bwd_bytes"]] = X[:, idx["total_bwd_packets"]] * 200.0
    X[:, idx["flow_bytes_per_sec"]] = (X[:, idx["total_fwd_bytes"]] + X[:, idx["total_bwd_bytes"]]) / (X[:, idx["flow_duration_ms"]] / 1000.0)
    X[:, idx["flow_packets_per_sec"]] = (X[:, idx["total_fwd_packets"]] + X[:, idx["total_bwd_packets"]]) / (X[:, idx["flow_duration_ms"]] / 1000.0)
    X[:, idx["fwd_packet_len_mean"]] = 120.0
    X[:, idx["bwd_packet_len_mean"]] = 200.0
    X[:, idx["packet_len_min"]] = 60.0
    X[:, idx["packet_len_max"]] = 1400.0
    X[:, idx["down_up_ratio"]] = X[:, idx["total_bwd_bytes"]] / np.maximum(X[:, idx["total_fwd_bytes"]], 1.0)
    X[:, idx["is_tcp"]] = 1.0
    X[:, idx["src_unique_dst_ports_window"]] = rng.integers(1, 5, n)
    return X


def test_detects_shift_unseen_protocol_and_serialization(tmp_path: Path):
    X_ref = _make_matrix(n=1000, seed=1, dur_scale=1.0)
    X_same = _make_matrix(n=1000, seed=2, dur_scale=1.0)
    X_shifted = _make_matrix(n=400, seed=3, dur_scale=25.0)

    mon = DataQualityMonitor()
    ref = mon.fit_reference(X_ref, protocols=["TCP"] * 1000, dataset_source="synthetic")
    ref_path = ref.save(tmp_path / "ref.json")
    ref_loaded = ReferenceDistribution.load(ref_path)

    ok_report = mon.evaluate(X_same, ref_loaded, protocols=["TCP"] * 1000)
    assert ok_report.overall_status == "OK"
    assert ok_report.disclaimer == SHIFT_NON_ATTACK_DISCLAIMER

    shift_report = mon.evaluate(X_shifted, ref_loaded, protocols=["QUIC_CUSTOM"] * 400)
    assert shift_report.overall_status == "SHIFT_DETECTED"
    assert "flow_duration_ms" in shift_report.shifted_features
    assert "QUIC_CUSTOM" in shift_report.unseen_protocols
    assert shift_report.feature_diagnostics["flow_duration_ms"].psi >= 0.25


def test_detects_missing_feature_and_out_of_range_values():
    X_ref = _make_matrix(n=100, seed=4)
    mon = DataQualityMonitor()
    ref = mon.fit_reference(X_ref)

    df_bad = pd.DataFrame(X_ref[:20].copy(), columns=list(CANONICAL_FEATURE_NAMES))
    df_bad = df_bad.drop(columns=["psh_flag_ratio"])
    df_bad["unexpected_col"] = 1.0
    df_bad.loc[0, "syn_flag_ratio"] = 2.5

    report = mon.evaluate(df_bad, ref)
    assert report.overall_status == "SCHEMA_ERROR"
    assert "psh_flag_ratio" in report.missing_features
    assert "unexpected_col" in report.unexpected_features
    assert report.feature_diagnostics["syn_flag_ratio"].out_of_range_count == 1
