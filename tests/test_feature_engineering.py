"""Unit tests for deterministic FeatureEngineer and RollingDstPortWindow."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from data_pipeline.config import FeatureEngineeringConfig
from data_pipeline.dataset_registry import resolve_dataset_spec
from data_pipeline.feature_engineering import (
    FeatureEngineer,
    RollingDstPortWindow,
    compute_down_up_byte_ratio,
    dst_port_to_bucket,
    protocol_to_flags,
    timestamps_to_epoch_seconds,
)
from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_INDEX,
    CANONICAL_FEATURE_NAMES,
    RawNetworkFlow,
)


def _make_raw_flow(**overrides) -> RawNetworkFlow:
    base = dict(
        flow_id="f-100",
        src_ip="192.168.1.5",
        dst_ip="93.184.216.34",
        src_port=55000,
        dst_port=443,
        protocol="TCP",
        interface_name="eth0",
        flow_duration_ms=500.0,
        total_fwd_packets=10,
        total_bwd_packets=5,
        total_fwd_bytes=1000,
        total_bwd_bytes=3000,
        fwd_pkt_len_mean=100.0,
        fwd_pkt_len_std=20.0,
        bwd_pkt_len_mean=600.0,
        bwd_pkt_len_std=100.0,
        pkt_len_min=60.0,
        pkt_len_max=1400.0,
        flow_iat_mean_ms=35.0,
        flow_iat_std_ms=10.0,
        fwd_iat_mean_ms=55.0,
        bwd_iat_mean_ms=125.0,
        syn_count=2,
        ack_count=12,
        fin_count=1,
        rst_count=0,
        psh_count=4,
        src_unique_dst_ports_window=7,
    )
    base.update(overrides)
    return RawNetworkFlow(**base)


def test_raw_flow_conversion_ordering_and_determinism():
    eng = FeatureEngineer()
    f = _make_raw_flow()
    X1, meta1, rep1 = eng.transform_raw_flows([f])
    X2, _, _ = eng.transform_raw_flows([f])

    assert X1.shape == (1, len(CANONICAL_FEATURE_NAMES))
    assert np.array_equal(X1, X2)
    assert rep1.byte_semantics == "l3_ip_total"
    assert meta1[0].host_scope == "eth0"

    idx = CANONICAL_FEATURE_INDEX
    # Byte ratio = 3000 / 1000 = 3.0 (NOT packet ratio 5/10 = 0.5!)
    assert X1[0, idx["down_up_ratio"]] == pytest.approx(3.0)
    # Throughput = (1000 + 3000) / 0.5s = 8000 B/s
    assert X1[0, idx["flow_bytes_per_sec"]] == pytest.approx(8000.0)
    assert X1[0, idx["flow_packets_per_sec"]] == pytest.approx(30.0)
    # Flag ratio = 2 / 15
    assert X1[0, idx["syn_flag_ratio"]] == pytest.approx(2.0 / 15.0)
    assert X1[0, idx["dst_port_bucket"]] == 0.0
    assert (X1[0, idx["is_tcp"]], X1[0, idx["is_udp"]], X1[0, idx["is_icmp"]]) == (1.0, 0.0, 0.0)
    assert X1[0, idx["src_unique_dst_ports_window"]] == 7.0

    # Zero-duration flow must use 1ms floor instead of infinity
    f_zero = _make_raw_flow(flow_duration_ms=0.0)
    Xz, _, _ = eng.transform_raw_flows([f_zero])
    assert Xz[0, idx["flow_bytes_per_sec"]] == pytest.approx(4_000_000.0)
    assert np.all(np.isfinite(Xz))


def test_cic_dataset_conversion_recomputes_ratio_and_window():
    spec = resolve_dataset_spec("cic_ids2017_traffic_labelling")
    df = pd.DataFrame(
        {
            "src_ip": ["10.0.0.5", "10.0.0.5", "10.0.0.5", "10.0.0.5"],
            "dst_port": [22, 80, 443, 8080],
            "protocol": ["6", "6", "6", "6"],
            "timestamp_utc": pd.to_datetime(
                ["2017-07-03T09:00:00Z", "2017-07-03T09:00:10Z", "2017-07-03T09:00:30Z", "2017-07-03T09:01:05Z"]
            ),
            "flow_duration": [500_000.0, 100_000.0, 200_000.0, 50_000.0],  # microseconds
            "total_fwd_packets": [4.0, 2.0, 2.0, 2.0],
            "total_bwd_packets": [2.0, 1.0, 1.0, 1.0],
            "total_fwd_bytes": [100.0, 200.0, 100.0, 100.0],
            "total_bwd_bytes": [500.0, 50.0, 100.0, 0.0],
            "fwd_packet_len_mean": [25.0, 100.0, 50.0, 50.0],
            "fwd_packet_len_std": [5.0, 0.0, 0.0, 0.0],
            "bwd_packet_len_mean": [250.0, 50.0, 100.0, 0.0],
            "bwd_packet_len_std": [10.0, 0.0, 0.0, 0.0],
            "packet_len_min": [20.0, 50.0, 50.0, 50.0],
            "packet_len_max": [300.0, 100.0, 100.0, 50.0],
            "flow_iat_mean": [10_000.0, 5_000.0, 5_000.0, 5_000.0],  # microseconds
            "flow_iat_std": [2_000.0, 1_000.0, 1_000.0, 1_000.0],
            "fwd_iat_mean": [15_000.0, 10_000.0, 10_000.0, 10_000.0],
            "bwd_iat_mean": [20_000.0, 0.0, 0.0, 0.0],
            "syn_flag_count": [1.0, 1.0, 1.0, 1.0],
            "ack_flag_count": [5.0, 2.0, 2.0, 1.0],
            "fin_flag_count": [1.0, 0.0, 0.0, 0.0],
            "rst_flag_count": [0.0, 0.0, 0.0, 1.0],
            "psh_flag_count": [1.0, 0.0, 0.0, 0.0],
        }
    )

    eng = FeatureEngineer()
    out_df, rep = eng.transform_dataset_frame(df, spec)

    assert list(out_df.columns[: len(CANONICAL_FEATURE_NAMES)]) == list(CANONICAL_FEATURE_NAMES)
    assert rep.window_feature_status == "reconstructed_from_timestamped_flows"
    assert "down_up_ratio" in rep.recomputed_features
    # µs -> ms conversion
    assert out_df.loc[0, "flow_duration_ms"] == pytest.approx(500.0)
    assert out_df.loc[0, "flow_iat_mean_ms"] == pytest.approx(10.0)
    # Byte ratio (500 / 100 = 5.0), NOT packet ratio (2 / 4 = 0.5)
    assert out_df.loc[0, "down_up_ratio"] == pytest.approx(5.0)
    # 60s rolling dst_port count: t=0 -> 1, t=10 -> 2, t=30 -> 3, t=65 -> port 22 expired -> 3
    assert out_df["src_unique_dst_ports_window"].tolist() == [1.0, 2.0, 3.0, 3.0]


def test_unsupported_window_never_fabricated_by_default():
    spec = resolve_dataset_spec("cic_ids2017_ml_csv")
    df = pd.DataFrame(
        {
            "dst_port": [443],
            "protocol": ["6"],
            "flow_duration": [100_000.0],
            "total_fwd_packets": [2.0],
            "total_bwd_packets": [2.0],
            "total_fwd_bytes": [200.0],
            "total_bwd_bytes": [400.0],
        }
    )
    eng = FeatureEngineer(FeatureEngineeringConfig(unsupported_window_policy="mark_unsupported"))
    out_df, rep = eng.transform_dataset_frame(df, spec)
    assert "src_unique_dst_ports_window" in rep.unsupported_features
    assert np.isnan(out_df.loc[0, "src_unique_dst_ports_window"])

    eng_strict = FeatureEngineer(FeatureEngineeringConfig(unsupported_window_policy="reject"))
    with pytest.raises(ValueError, match="src_unique_dst_ports_window"):
        eng_strict.transform_dataset_frame(df, spec)

    # Column present but all src_ip/timestamp values missing -> must still treat as unsupported (never fabricate)
    df_empty_vals = pd.DataFrame(
        {
            "src_ip": ["", None],
            "dst_port": [443, 80],
            "timestamp_utc": [pd.NaT, pd.NaT],
            "protocol": ["6", "6"],
            "flow_duration": [100_000.0, 200_000.0],
            "total_fwd_packets": [2.0, 2.0],
            "total_bwd_packets": [2.0, 2.0],
            "total_fwd_bytes": [200.0, 200.0],
            "total_bwd_bytes": [400.0, 400.0],
        }
    )
    out_empty, rep_empty = eng.transform_dataset_frame(df_empty_vals, resolve_dataset_spec("cic_ids2017_traffic_labelling"))
    assert "src_unique_dst_ports_window" in rep_empty.unsupported_features
    assert rep_empty.window_feature_status == "unsupported_missing_ip_or_timestamp"
    assert np.all(np.isnan(out_empty["src_unique_dst_ports_window"]))

    # Mixed rows: valid row gets window count; missing-input row stays NaN (never fabricated)
    df_partial = pd.DataFrame(
        {
            "src_ip": ["10.0.0.5", ""],
            "dst_port": [443, 80],
            "timestamp": ["2026-12-24T12:00:00Z", "2026-12-24T12:00:05Z"],
            "protocol": ["6", "6"],
            "flow_duration": [100_000.0, 200_000.0],
            "total_fwd_packets": [2.0, 2.0],
            "total_bwd_packets": [2.0, 2.0],
            "total_fwd_bytes": [200.0, 200.0],
            "total_bwd_bytes": [400.0, 400.0],
        }
    )
    out_part, rep_part = eng.transform_dataset_frame(df_partial, resolve_dataset_spec("cic_ids2017_traffic_labelling"))
    assert out_part.loc[0, "src_unique_dst_ports_window"] == 1.0
    assert np.isnan(out_part.loc[1, "src_unique_dst_ports_window"])
    assert any("left as NaN" in w for w in rep_part.warnings)


def test_helpers_bounds_and_protocol_flags():
    assert dst_port_to_bucket(80) == 0.0
    assert dst_port_to_bucket(8080) == 1.0
    assert dst_port_to_bucket(55000) == 2.0
    assert protocol_to_flags("TCP") == (1.0, 0.0, 0.0)
    assert protocol_to_flags(17) == (0.0, 1.0, 0.0)
    assert protocol_to_flags("ICMPv6") == (0.0, 0.0, 1.0)
    assert protocol_to_flags("GRE") == (0.0, 0.0, 0.0)
    assert compute_down_up_byte_ratio(0.0, 5000.0, cap=1000.0) == 1000.0

    win = RollingDstPortWindow(window_seconds=10.0)
    assert win.record_and_count("1.1.1.1", 80, 100.0, "ICMP") == 1  # ICMP does not record port
    assert win.record_and_count("1.1.1.1", 80, 101.0, "TCP") == 1
    assert win.record_and_count("1.1.1.1", 443, 105.0, "UDP") == 2
    assert win.record_and_count("1.1.1.1", 22, 112.0, "TCP") == 2  # port 80 expired at 101 < 102


def test_timestamps_to_epoch_seconds_all_pandas_units_and_nat():
    raw = ["2017-07-03T09:00:00Z", "2017-07-03T09:00:10Z", None, "not-a-timestamp"]
    expected_0 = 1499072400.0
    for unit in ("s", "ms", "us", "ns"):
        s = pd.to_datetime(pd.Series(raw, dtype=object), utc=True, errors="coerce").dt.as_unit(unit)
        sec = timestamps_to_epoch_seconds(s)
        assert sec.dtype == np.float64
        assert sec.flags.writeable
        assert sec[0] == pytest.approx(expected_0)
        assert sec[1] - sec[0] == pytest.approx(10.0)
        assert np.isnan(sec[2])
        assert np.isnan(sec[3])

    assert timestamps_to_epoch_seconds([]).size == 0
