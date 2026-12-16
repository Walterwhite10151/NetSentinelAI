"""Canonical feature schema, attack taxonomy, and validation helpers for NetSentinel AI 2.0."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Sequence

import numpy as np
import pandas as pd

SCHEMA_VERSION = "2.0.0"


class SchemaValidationError(ValueError):
    """Raised when an input feature batch violates FEATURE_SCHEMA.md."""


class AttackCategory(str, Enum):
    """Canonical supervised class taxonomy for NetSentinel AI 2.0."""

    NORMAL = "NORMAL"
    DOS_DDOS = "DOS_DDOS"
    PORT_SCAN = "PORT_SCAN"
    BRUTE_FORCE = "BRUTE_FORCE"
    BOTNET = "BOTNET"
    WEB_ATTACK = "WEB_ATTACK"


UNKNOWN_ATTACK_LABEL = "UNKNOWN_ATTACK"

# Ordered class tuple matching multiclass classifier class indices 0..5.
CANONICAL_CLASSES: tuple[str, ...] = tuple(c.value for c in AttackCategory)
ATTACK_ONLY_CLASSES: tuple[str, ...] = tuple(
    c.value for c in AttackCategory if c is not AttackCategory.NORMAL
)


class Verdict(str, Enum):
    """Five-state output verdict of the Detection & Decision Engine."""

    NORMAL = "NORMAL"
    MALICIOUS = "MALICIOUS"
    UNUSUAL_BEHAVIOUR = "UNUSUAL_BEHAVIOUR"
    UNKNOWN_OOD = "UNKNOWN_OOD"
    UNCERTAIN_REVIEW = "UNCERTAIN_REVIEW"


class Severity(str, Enum):
    """Advisory severity level (never triggers automatic network blocking)."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RecommendedAction(str, Enum):
    """Strictly passive, advisory actions for analysts and dashboard consumers."""

    LOG_ONLY = "LOG_ONLY"
    MONITOR = "MONITOR"
    ANALYST_REVIEW = "ANALYST_REVIEW"
    HIGH_PRIORITY_ALERT = "HIGH_PRIORITY_ALERT"


@dataclass(frozen=True)
class FeatureSpec:
    """Metadata and physical constraints for a single canonical flow feature."""

    name: str
    label: str
    unit: str
    min_value: float
    max_value: float
    description: str


CANONICAL_FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    FeatureSpec("flow_duration_ms", "Flow Duration", "ms", 0.0, 86_400_000.0, "Total flow duration in milliseconds."),
    FeatureSpec("total_fwd_packets", "Forward Packets", "count", 0.0, 1e9, "Packets sent from source to destination."),
    FeatureSpec("total_bwd_packets", "Backward Packets", "count", 0.0, 1e9, "Packets sent from destination to source."),
    FeatureSpec("total_fwd_bytes", "Forward Bytes", "bytes", 0.0, 1e12, "Total IP-layer bytes sent in forward direction (L3+L4+payload)."),
    FeatureSpec("total_bwd_bytes", "Backward Bytes", "bytes", 0.0, 1e12, "Total IP-layer bytes sent in backward direction (L3+L4+payload)."),
    FeatureSpec("flow_bytes_per_sec", "Byte Throughput", "B/s", 0.0, 1e12, "Aggregate bytes per second across flow."),
    FeatureSpec("flow_packets_per_sec", "Packet Rate", "pkt/s", 0.0, 1e9, "Aggregate packets per second across flow."),
    FeatureSpec("fwd_packet_len_mean", "Mean Fwd Packet Size", "bytes", 0.0, 65535.0, "Mean IP packet length in forward direction."),
    FeatureSpec("fwd_packet_len_std", "Std Fwd Packet Size", "bytes", 0.0, 65535.0, "Population std dev of forward IP packet lengths."),
    FeatureSpec("bwd_packet_len_mean", "Mean Bwd Packet Size", "bytes", 0.0, 65535.0, "Mean IP packet length in backward direction."),
    FeatureSpec("bwd_packet_len_std", "Std Bwd Packet Size", "bytes", 0.0, 65535.0, "Population std dev of backward IP packet lengths."),
    FeatureSpec("packet_len_min", "Min Packet Size", "bytes", 0.0, 65535.0, "Minimum IP packet length observed in flow."),
    FeatureSpec("packet_len_max", "Max Packet Size", "bytes", 0.0, 65535.0, "Maximum IP packet length observed in flow."),
    FeatureSpec("flow_iat_mean_ms", "Mean Flow IAT", "ms", 0.0, 86_400_000.0, "Mean inter-arrival time across all packets."),
    FeatureSpec("flow_iat_std_ms", "Std Flow IAT", "ms", 0.0, 86_400_000.0, "Std dev of inter-arrival time across packets."),
    FeatureSpec("fwd_iat_mean_ms", "Mean Fwd IAT", "ms", 0.0, 86_400_000.0, "Mean inter-arrival time of forward packets."),
    FeatureSpec("bwd_iat_mean_ms", "Mean Bwd IAT", "ms", 0.0, 86_400_000.0, "Mean inter-arrival time of backward packets."),
    FeatureSpec("syn_flag_ratio", "SYN Flag Ratio", "ratio", 0.0, 1.0, "Fraction of packets with TCP SYN flag set."),
    FeatureSpec("ack_flag_ratio", "ACK Flag Ratio", "ratio", 0.0, 1.0, "Fraction of packets with TCP ACK flag set."),
    FeatureSpec("fin_flag_ratio", "FIN Flag Ratio", "ratio", 0.0, 1.0, "Fraction of packets with TCP FIN flag set."),
    FeatureSpec("rst_flag_ratio", "RST Flag Ratio", "ratio", 0.0, 1.0, "Fraction of packets with TCP RST flag set."),
    FeatureSpec("psh_flag_ratio", "PSH Flag Ratio", "ratio", 0.0, 1.0, "Fraction of packets with TCP PSH flag set."),
    FeatureSpec("down_up_ratio", "Down/Up Byte Ratio", "ratio", 0.0, 1000.0, "Smoothed backward-to-forward byte ratio."),
    FeatureSpec("dst_port_bucket", "Destination Port Bucket", "bucket", 0.0, 2.0, "0=well-known, 1=registered, 2=ephemeral."),
    FeatureSpec("is_tcp", "TCP Indicator", "flag", 0.0, 1.0, "1.0 if protocol is TCP else 0.0."),
    FeatureSpec("is_udp", "UDP Indicator", "flag", 0.0, 1.0, "1.0 if protocol is UDP else 0.0."),
    FeatureSpec("is_icmp", "ICMP Indicator", "flag", 0.0, 1.0, "1.0 if protocol is ICMP/ICMPv6 else 0.0."),
    FeatureSpec(
        "src_unique_dst_ports_window",
        "Unique Dst Ports (Window)",
        "count",
        1.0,
        65535.0,
        "Distinct destination ports contacted by source IP in rolling window.",
    ),
)

CANONICAL_FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in CANONICAL_FEATURE_SPECS)
CANONICAL_FEATURE_SPEC_MAP: dict[str, FeatureSpec] = {
    spec.name: spec for spec in CANONICAL_FEATURE_SPECS
}
CANONICAL_FEATURE_INDEX: dict[str, int] = {
    name: idx for idx, name in enumerate(CANONICAL_FEATURE_NAMES)
}
CANONICAL_SCHEMA_HASH: str = hashlib.sha256(
    ",".join(CANONICAL_FEATURE_NAMES).encode("utf-8")
).hexdigest()


def validate_feature_names(names: Sequence[str]) -> None:
    """Validate that provided column names match the canonical feature order."""
    if tuple(names) != CANONICAL_FEATURE_NAMES:
        missing = [n for n in CANONICAL_FEATURE_NAMES if n not in names]
        extra = [n for n in names if n not in CANONICAL_FEATURE_SPEC_MAP]
        raise SchemaValidationError(
            f"Feature column mismatch with schema v{SCHEMA_VERSION}. "
            f"Missing={missing}, Extra={extra}, Expected order={list(CANONICAL_FEATURE_NAMES)}"
        )


def validate_feature_matrix(
    matrix: np.ndarray | Sequence[Sequence[float]],
    check_bounds: bool = True,
) -> np.ndarray:
    """Validate a 2D numeric feature matrix and return contiguous float64 ndarray."""
    arr = np.asarray(matrix, dtype=np.float64)
    if arr.ndim != 2:
        raise SchemaValidationError(f"Expected 2D feature matrix, got shape {arr.shape}.")
    if arr.shape[0] == 0:
        raise SchemaValidationError("Feature batch must contain at least one flow.")
    if arr.shape[1] != len(CANONICAL_FEATURE_SPECS):
        raise SchemaValidationError(
            f"Expected {len(CANONICAL_FEATURE_SPECS)} features, got {arr.shape[1]}."
        )
    if not np.all(np.isfinite(arr)):
        bad_cols = [
            CANONICAL_FEATURE_NAMES[j]
            for j in range(arr.shape[1])
            if not np.all(np.isfinite(arr[:, j]))
        ]
        raise SchemaValidationError(f"Non-finite values (NaN/inf) found in columns: {bad_cols}")

    if check_bounds:
        for i in range(arr.shape[0]):
            ok, reasons = validate_row_bounds(arr[i])
            if not ok:
                raise SchemaValidationError(
                    f"Row {i} failed physical schema bounds: {reasons[0]}"
                )

    return np.ascontiguousarray(arr, dtype=np.float64)


def validate_row_bounds(
    row: np.ndarray,
) -> tuple[bool, list[str]]:
    """Validate physical bounds and protocol discrete constraints for a single flow vector.

    Returns:
        (is_valid, list_of_violation_reasons)
    """
    reasons: list[str] = []
    if not np.all(np.isfinite(row)):
        bad_indices = [idx for idx, val in enumerate(row) if not np.isfinite(val)]
        reasons.append(f"Non-finite values found in features: {[CANONICAL_FEATURE_NAMES[i] for i in bad_indices]}")
        return False, reasons

    for idx, spec in enumerate(CANONICAL_FEATURE_SPECS):
        val = float(row[idx])
        if val < spec.min_value or val > spec.max_value:
            reasons.append(
                f"Feature '{spec.name}'={val} violates bounds [{spec.min_value}, {spec.max_value}]"
            )

    # Discrete / Flag checks
    idx_bucket = CANONICAL_FEATURE_INDEX["dst_port_bucket"]
    if row[idx_bucket] not in (0.0, 1.0, 2.0):
        reasons.append(f"Feature 'dst_port_bucket'={row[idx_bucket]} must be in {{0.0, 1.0, 2.0}}")

    for flag_col in ("is_tcp", "is_udp", "is_icmp"):
        f_idx = CANONICAL_FEATURE_INDEX[flag_col]
        if row[f_idx] not in (0.0, 1.0):
            reasons.append(f"Feature '{flag_col}'={row[f_idx]} must be binary 0.0 or 1.0")

    # Flag mutual exclusion check
    l4_sum = (
        row[CANONICAL_FEATURE_INDEX["is_tcp"]]
        + row[CANONICAL_FEATURE_INDEX["is_udp"]]
        + row[CANONICAL_FEATURE_INDEX["is_icmp"]]
    )
    if l4_sum > 1.0:
        reasons.append(f"Mutually exclusive protocol flags violation: is_tcp + is_udp + is_icmp = {l4_sum} > 1.0")

    return len(reasons) == 0, reasons




def validate_feature_dataframe(
    df: pd.DataFrame,
    check_bounds: bool = True,
) -> np.ndarray:
    """Extract and validate canonical columns from a DataFrame."""
    missing = [name for name in CANONICAL_FEATURE_NAMES if name not in df.columns]
    if missing:
        raise SchemaValidationError(
            f"DataFrame is missing canonical columns required by schema v{SCHEMA_VERSION}: {missing}"
        )
    ordered = df.loc[:, list(CANONICAL_FEATURE_NAMES)]
    try:
        numeric_matrix = ordered.to_numpy(dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Failed to convert canonical features to float64: {exc}") from exc
    return validate_feature_matrix(numeric_matrix, check_bounds=check_bounds)


def verify_schema_compatibility(schema_version: str, schema_hash: str) -> None:
    """Assert that a batch or model bundle matches the active canonical schema."""
    if schema_version != SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Schema version mismatch: expected {SCHEMA_VERSION}, got {schema_version}."
        )
    if schema_hash != CANONICAL_SCHEMA_HASH:
        raise SchemaValidationError(
            f"Schema hash mismatch: expected {CANONICAL_SCHEMA_HASH}, got {schema_hash}."
        )


def format_class_probabilities(probs: Iterable[float], classes: Sequence[str] = CANONICAL_CLASSES) -> dict[str, float]:
    """Convert a class probability vector into an ordered dict."""
    return {cls_name: float(prob) for cls_name, prob in zip(classes, probs)}
