"""Reproducible synthetic network flow generator conforming to FEATURE_SCHEMA.md.

Used strictly for unit/integration testing and development validation while
Vivek's collector and Divy's preprocessing modules are developed independently.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from detection.schema import CANONICAL_FEATURE_NAMES, CANONICAL_FEATURE_SPEC_MAP


def _clip_to_schema(df: pd.DataFrame) -> pd.DataFrame:
    for col in CANONICAL_FEATURE_NAMES:
        spec = CANONICAL_FEATURE_SPEC_MAP[col]
        df[col] = df[col].clip(lower=spec.min_value, upper=spec.max_value)
    return df


def _make_base_rows(n: int, rng: np.random.Generator) -> dict[str, np.ndarray]:
    return {name: np.zeros(n, dtype=np.float64) for name in CANONICAL_FEATURE_NAMES}


def generate_synthetic_flows(
    n_per_class: int = 80,
    seed: int = 42,
) -> tuple[pd.DataFrame, np.ndarray]:
    """Generate a balanced 6-class synthetic DataFrame conforming to CANONICAL_FEATURE_NAMES."""
    rng = np.random.default_rng(seed)
    frames: list[pd.DataFrame] = []
    labels: list[str] = []

    # 1. NORMAL: balanced HTTPS/DNS/SSH-like traffic
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(120.0, 4500.0, n_per_class)
    fwd_p = rng.integers(5, 35, n_per_class).astype(float)
    bwd_p = rng.integers(4, 40, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(90.0, 420.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(140.0, 900.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["fwd_packet_len_std"] = rng.uniform(15.0, 110.0, n_per_class)
    d["bwd_packet_len_mean"] = bwd_b / bwd_p
    d["bwd_packet_len_std"] = rng.uniform(25.0, 220.0, n_per_class)
    d["packet_len_min"] = rng.uniform(54.0, 90.0, n_per_class)
    d["packet_len_max"] = rng.uniform(450.0, 1460.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / (fwd_p + bwd_p)
    d["flow_iat_std_ms"] = d["flow_iat_mean_ms"] * rng.uniform(0.2, 0.8, n_per_class)
    d["fwd_iat_mean_ms"] = dur / np.maximum(fwd_p, 1.0)
    d["bwd_iat_mean_ms"] = dur / np.maximum(bwd_p, 1.0)
    d["syn_flag_ratio"] = rng.uniform(0.02, 0.12, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.75, 0.96, n_per_class)
    d["fin_flag_ratio"] = rng.uniform(0.02, 0.10, n_per_class)
    d["rst_flag_ratio"] = rng.uniform(0.0, 0.03, n_per_class)
    d["psh_flag_ratio"] = rng.uniform(0.15, 0.45, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = rng.choice([0.0, 1.0], size=n_per_class, p=[0.8, 0.2])
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = rng.integers(1, 5, n_per_class).astype(float)
    frames.append(pd.DataFrame(d))
    labels.extend(["NORMAL"] * n_per_class)

    # 2. DOS_DDOS: high packet rate, high SYN ratio, minimal backward reply
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(15.0, 250.0, n_per_class)
    fwd_p = rng.integers(150, 900, n_per_class).astype(float)
    bwd_p = rng.integers(0, 6, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(54.0, 180.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(54.0, 80.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["fwd_packet_len_std"] = rng.uniform(0.0, 12.0, n_per_class)
    d["bwd_packet_len_mean"] = np.where(bwd_p > 0, bwd_b / np.maximum(bwd_p, 1.0), 0.0)
    d["bwd_packet_len_std"] = rng.uniform(0.0, 5.0, n_per_class)
    d["packet_len_min"] = rng.uniform(40.0, 64.0, n_per_class)
    d["packet_len_max"] = rng.uniform(64.0, 220.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / (fwd_p + bwd_p)
    d["flow_iat_std_ms"] = rng.uniform(0.01, 0.5, n_per_class)
    d["fwd_iat_mean_ms"] = dur / fwd_p
    d["bwd_iat_mean_ms"] = rng.uniform(0.0, 5.0, n_per_class)
    d["syn_flag_ratio"] = rng.uniform(0.75, 0.99, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.01, 0.15, n_per_class)
    d["rst_flag_ratio"] = rng.uniform(0.0, 0.10, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = np.zeros(n_per_class)
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = rng.integers(1, 3, n_per_class).astype(float)
    frames.append(pd.DataFrame(d))
    labels.extend(["DOS_DDOS"] * n_per_class)

    # 3. PORT_SCAN: tiny short probes across many unique destination ports + high RST
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(1.0, 40.0, n_per_class)
    fwd_p = rng.integers(1, 4, n_per_class).astype(float)
    bwd_p = rng.integers(0, 2, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(40.0, 68.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(40.0, 60.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["packet_len_min"] = rng.uniform(40.0, 58.0, n_per_class)
    d["packet_len_max"] = rng.uniform(54.0, 74.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / np.maximum(fwd_p + bwd_p, 1.0)
    d["syn_flag_ratio"] = rng.uniform(0.45, 0.90, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.0, 0.25, n_per_class)
    d["rst_flag_ratio"] = rng.uniform(0.35, 0.85, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = rng.choice([0.0, 1.0, 2.0], size=n_per_class)
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = rng.integers(35, 450, n_per_class).astype(float)
    frames.append(pd.DataFrame(d))
    labels.extend(["PORT_SCAN"] * n_per_class)

    # 4. BRUTE_FORCE: repetitive medium-short TCP auth bursts with PSH+ACK+FIN/RST
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(180.0, 900.0, n_per_class)
    fwd_p = rng.integers(10, 24, n_per_class).astype(float)
    bwd_p = rng.integers(8, 20, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(110.0, 190.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(90.0, 160.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["fwd_packet_len_std"] = rng.uniform(15.0, 35.0, n_per_class)
    d["bwd_packet_len_mean"] = bwd_b / bwd_p
    d["bwd_packet_len_std"] = rng.uniform(10.0, 30.0, n_per_class)
    d["packet_len_min"] = rng.uniform(54.0, 74.0, n_per_class)
    d["packet_len_max"] = rng.uniform(190.0, 340.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / (fwd_p + bwd_p)
    d["flow_iat_std_ms"] = rng.uniform(2.0, 12.0, n_per_class)
    d["fwd_iat_mean_ms"] = dur / fwd_p
    d["bwd_iat_mean_ms"] = dur / bwd_p
    d["syn_flag_ratio"] = rng.uniform(0.05, 0.15, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.55, 0.80, n_per_class)
    d["fin_flag_ratio"] = rng.uniform(0.10, 0.25, n_per_class)
    d["rst_flag_ratio"] = rng.uniform(0.10, 0.30, n_per_class)
    d["psh_flag_ratio"] = rng.uniform(0.45, 0.75, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = np.zeros(n_per_class)
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = np.ones(n_per_class)
    frames.append(pd.DataFrame(d))
    labels.extend(["BRUTE_FORCE"] * n_per_class)

    # 5. BOTNET: long-duration periodic low-jitter C2 beaconing on registered/ephemeral ports
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(15000.0, 60000.0, n_per_class)
    fwd_p = rng.integers(12, 30, n_per_class).astype(float)
    bwd_p = rng.integers(12, 30, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(75.0, 125.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(75.0, 125.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["fwd_packet_len_std"] = rng.uniform(0.5, 6.0, n_per_class)
    d["bwd_packet_len_mean"] = bwd_b / bwd_p
    d["bwd_packet_len_std"] = rng.uniform(0.5, 6.0, n_per_class)
    d["packet_len_min"] = rng.uniform(66.0, 82.0, n_per_class)
    d["packet_len_max"] = rng.uniform(110.0, 150.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / (fwd_p + bwd_p)
    d["flow_iat_std_ms"] = rng.uniform(0.1, 4.0, n_per_class)
    d["fwd_iat_mean_ms"] = dur / fwd_p
    d["bwd_iat_mean_ms"] = dur / bwd_p
    d["syn_flag_ratio"] = rng.uniform(0.02, 0.06, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.80, 0.96, n_per_class)
    d["psh_flag_ratio"] = rng.uniform(0.65, 0.90, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = np.ones(n_per_class)
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = np.ones(n_per_class)
    frames.append(pd.DataFrame(d))
    labels.extend(["BOTNET"] * n_per_class)

    # 6. WEB_ATTACK: asymmetric large forward HTTP payloads + high PSH
    d = _make_base_rows(n_per_class, rng)
    dur = rng.uniform(200.0, 1800.0, n_per_class)
    fwd_p = rng.integers(8, 25, n_per_class).astype(float)
    bwd_p = rng.integers(4, 12, n_per_class).astype(float)
    fwd_b = fwd_p * rng.uniform(650.0, 1200.0, n_per_class)
    bwd_b = bwd_p * rng.uniform(120.0, 260.0, n_per_class)
    d["flow_duration_ms"] = dur
    d["total_fwd_packets"] = fwd_p
    d["total_bwd_packets"] = bwd_p
    d["total_fwd_bytes"] = fwd_b
    d["total_bwd_bytes"] = bwd_b
    d["flow_bytes_per_sec"] = (fwd_b + bwd_b) / (dur / 1000.0)
    d["flow_packets_per_sec"] = (fwd_p + bwd_p) / (dur / 1000.0)
    d["fwd_packet_len_mean"] = fwd_b / fwd_p
    d["fwd_packet_len_std"] = rng.uniform(150.0, 380.0, n_per_class)
    d["bwd_packet_len_mean"] = bwd_b / bwd_p
    d["bwd_packet_len_std"] = rng.uniform(30.0, 90.0, n_per_class)
    d["packet_len_min"] = rng.uniform(60.0, 110.0, n_per_class)
    d["packet_len_max"] = rng.uniform(1200.0, 1500.0, n_per_class)
    d["flow_iat_mean_ms"] = dur / (fwd_p + bwd_p)
    d["flow_iat_std_ms"] = rng.uniform(15.0, 80.0, n_per_class)
    d["fwd_iat_mean_ms"] = dur / fwd_p
    d["bwd_iat_mean_ms"] = dur / bwd_p
    d["syn_flag_ratio"] = rng.uniform(0.05, 0.14, n_per_class)
    d["ack_flag_ratio"] = rng.uniform(0.75, 0.92, n_per_class)
    d["psh_flag_ratio"] = rng.uniform(0.55, 0.85, n_per_class)
    d["down_up_ratio"] = bwd_b / np.maximum(fwd_b, 1.0)
    d["dst_port_bucket"] = np.zeros(n_per_class)
    d["is_tcp"] = np.ones(n_per_class)
    d["src_unique_dst_ports_window"] = np.ones(n_per_class)
    frames.append(pd.DataFrame(d))
    labels.extend(["WEB_ATTACK"] * n_per_class)

    df = pd.concat(frames, ignore_index=True)
    df = _clip_to_schema(df)
    y = np.asarray(labels)
    perm = rng.permutation(len(df))
    return df.iloc[perm].reset_index(drop=True), y[perm]


def make_extreme_ood_flow() -> np.ndarray:
    """Create a valid-bounds but strongly out-of-distribution flow vector."""
    row = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
    row[CANONICAL_FEATURE_NAMES.index("flow_duration_ms")] = 5_000_000.0
    row[CANONICAL_FEATURE_NAMES.index("total_fwd_packets")] = 900_000.0
    row[CANONICAL_FEATURE_NAMES.index("total_bwd_packets")] = 850_000.0
    row[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] = 5e8
    row[CANONICAL_FEATURE_NAMES.index("total_bwd_bytes")] = 5e8
    row[CANONICAL_FEATURE_NAMES.index("flow_bytes_per_sec")] = 2e5
    row[CANONICAL_FEATURE_NAMES.index("flow_packets_per_sec")] = 350.0
    row[CANONICAL_FEATURE_NAMES.index("fwd_packet_len_mean")] = 9500.0
    row[CANONICAL_FEATURE_NAMES.index("bwd_packet_len_mean")] = 9500.0
    row[CANONICAL_FEATURE_NAMES.index("packet_len_min")] = 4000.0
    row[CANONICAL_FEATURE_NAMES.index("packet_len_max")] = 16000.0
    row[CANONICAL_FEATURE_NAMES.index("down_up_ratio")] = 500.0
    row[CANONICAL_FEATURE_NAMES.index("dst_port_bucket")] = 2.0
    row[CANONICAL_FEATURE_NAMES.index("is_icmp")] = 1.0
    row[CANONICAL_FEATURE_NAMES.index("src_unique_dst_ports_window")] = 12000.0
    return row
