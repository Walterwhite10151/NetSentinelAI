"""Data validation and structural consistency checks aligned with detection/schema.py."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np

from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_INDEX,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_FEATURE_SPECS,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    validate_row_bounds,
)


@dataclass(frozen=True)
class DataValidationReport:
    """Structured diagnostic report for canonical feature matrix validation."""

    schema_version: str
    schema_hash: str
    total_rows: int
    valid_rows: int
    invalid_rows: int
    missing_features: list[str]
    unexpected_features: list[str]
    non_finite_counts: dict[str, int]
    missing_counts: dict[str, int]
    out_of_range_counts: dict[str, int]
    structural_violation_counts: dict[str, int]
    excessive_missingness_features: list[str]
    invalid_row_indices: list[int]
    sample_errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return (
            not self.missing_features
            and not self.unexpected_features
            and self.invalid_rows == 0
            and not self.excessive_missingness_features
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "is_valid": self.is_valid,
            "total_rows": self.total_rows,
            "valid_rows": self.valid_rows,
            "invalid_rows": self.invalid_rows,
            "missing_features": list(self.missing_features),
            "unexpected_features": list(self.unexpected_features),
            "non_finite_counts": dict(self.non_finite_counts),
            "missing_counts": dict(self.missing_counts),
            "out_of_range_counts": dict(self.out_of_range_counts),
            "structural_violation_counts": dict(self.structural_violation_counts),
            "excessive_missingness_features": list(self.excessive_missingness_features),
            "invalid_row_indices_count": len(self.invalid_row_indices),
            "sample_errors": list(self.sample_errors),
        }


def check_structural_consistency(row: np.ndarray) -> list[str]:
    """Check cross-feature physical invariants for a single canonical 28-feature row."""
    issues: list[str] = []
    if not np.all(np.isfinite(row)):
        return ["non_finite_row"]

    idx = CANONICAL_FEATURE_INDEX
    pkt_min = float(row[idx["packet_len_min"]])
    pkt_max = float(row[idx["packet_len_max"]])
    fwd_pkts = float(row[idx["total_fwd_packets"]])
    bwd_pkts = float(row[idx["total_bwd_packets"]])
    fwd_bytes = float(row[idx["total_fwd_bytes"]])
    bwd_bytes = float(row[idx["total_bwd_bytes"]])
    total_pkts = fwd_pkts + bwd_pkts
    is_tcp = float(row[idx["is_tcp"]])

    if pkt_min > 0.0 and pkt_max > 0.0 and pkt_min > pkt_max + 1e-6:
        issues.append("packet_len_min_gt_max")

    if fwd_pkts == 0.0 and (fwd_bytes > 0.0 or float(row[idx["fwd_packet_len_mean"]]) > 0.0):
        issues.append("zero_fwd_packets_nonzero_bytes")
    if bwd_pkts == 0.0 and (bwd_bytes > 0.0 or float(row[idx["bwd_packet_len_mean"]]) > 0.0):
        issues.append("zero_bwd_packets_nonzero_bytes")

    if fwd_pkts >= 5.0 and fwd_bytes <= 0.0:
        issues.append("nonzero_fwd_packets_zero_bytes")
    if bwd_pkts >= 5.0 and bwd_bytes <= 0.0:
        issues.append("nonzero_bwd_packets_zero_bytes")

    tcp_flag_sum = (
        float(row[idx["syn_flag_ratio"]])
        + float(row[idx["ack_flag_ratio"]])
        + float(row[idx["fin_flag_ratio"]])
        + float(row[idx["rst_flag_ratio"]])
        + float(row[idx["psh_flag_ratio"]])
    )
    if is_tcp < 0.5 and tcp_flag_sum > 1e-6:
        issues.append("non_tcp_with_tcp_flags")

    if total_pkts < 2.0 and float(row[idx["flow_iat_mean_ms"]]) > 1e-6:
        issues.append("single_packet_nonzero_iat")

    return issues


def validate_canonical_matrix(
    X: np.ndarray,
    feature_names: Sequence[str] | None = None,
    max_missing_rate: float = 0.05,
    check_structural: bool = True,
    max_sample_errors: int = 20,
) -> DataValidationReport:
    """Validate a 2D canonical feature matrix without raising on individual bad rows."""
    names = tuple(feature_names) if feature_names is not None else CANONICAL_FEATURE_NAMES
    missing_features = [f for f in CANONICAL_FEATURE_NAMES if f not in names]
    unexpected_features = [f for f in names if f not in CANONICAL_FEATURE_INDEX]

    arr = np.asarray(X, dtype=np.float64)
    if arr.ndim != 2:
        return DataValidationReport(
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            total_rows=0,
            valid_rows=0,
            invalid_rows=0,
            missing_features=missing_features,
            unexpected_features=unexpected_features,
            non_finite_counts={},
            missing_counts={},
            out_of_range_counts={},
            structural_violation_counts={},
            excessive_missingness_features=[],
            invalid_row_indices=[],
            sample_errors=[f"Expected 2D matrix, got shape {arr.shape}."],
        )

    n_rows, n_cols = arr.shape
    non_finite_counts: dict[str, int] = {}
    missing_counts: dict[str, int] = {}
    out_of_range_counts: dict[str, int] = {}
    excessive_missingness: list[str] = []

    if n_cols == len(CANONICAL_FEATURE_SPECS) and not missing_features:
        for j, spec in enumerate(CANONICAL_FEATURE_SPECS):
            col = arr[:, j]
            n_nan = int(np.sum(np.isnan(col)))
            n_inf = int(np.sum(np.isinf(col)))
            if n_nan > 0:
                missing_counts[spec.name] = n_nan
                if n_rows > 0 and (n_nan / n_rows) > max_missing_rate:
                    excessive_missingness.append(spec.name)
            if n_nan + n_inf > 0:
                non_finite_counts[spec.name] = n_nan + n_inf
            finite_mask = np.isfinite(col)
            if np.any(finite_mask):
                finite_vals = col[finite_mask]
                n_oor = int(np.sum((finite_vals < spec.min_value) | (finite_vals > spec.max_value)))
                if n_oor > 0:
                    out_of_range_counts[spec.name] = n_oor

    invalid_indices: list[int] = []
    structural_counter: Counter[str] = Counter()
    sample_errors: list[str] = []

    if n_cols != len(CANONICAL_FEATURE_SPECS):
        sample_errors.append(
            f"Column count mismatch: expected {len(CANONICAL_FEATURE_SPECS)}, got {n_cols}."
        )
        invalid_indices = list(range(n_rows))
    else:
        for i in range(n_rows):
            row = arr[i]
            ok, reasons = validate_row_bounds(row)
            struct_issues = check_structural_consistency(row) if (ok and check_structural) else []
            if struct_issues:
                for issue in struct_issues:
                    structural_counter[issue] += 1
            if not ok or struct_issues:
                invalid_indices.append(i)
                if len(sample_errors) < max_sample_errors:
                    detail = "; ".join(reasons + struct_issues)
                    sample_errors.append(f"row[{i}]: {detail}")

    return DataValidationReport(
        schema_version=SCHEMA_VERSION,
        schema_hash=CANONICAL_SCHEMA_HASH,
        total_rows=n_rows,
        valid_rows=n_rows - len(invalid_indices),
        invalid_rows=len(invalid_indices),
        missing_features=missing_features,
        unexpected_features=unexpected_features,
        non_finite_counts=non_finite_counts,
        missing_counts=missing_counts,
        out_of_range_counts=out_of_range_counts,
        structural_violation_counts=dict(structural_counter),
        excessive_missingness_features=excessive_missingness,
        invalid_row_indices=invalid_indices,
        sample_errors=sample_errors,
    )
