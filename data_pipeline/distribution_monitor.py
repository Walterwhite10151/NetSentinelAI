"""Lightweight data-quality and distribution-shift monitor (pure NumPy, no SciPy required)."""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import MonitoringConfig
from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_INDEX,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_FEATURE_SPECS,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
)

SHIFT_NON_ATTACK_DISCLAIMER = (
    "Distribution shift and data-quality anomalies indicate statistical differences between "
    "incoming traffic and reference training data (e.g., new applications, ISP/network changes, "
    "or sensor drift). They do NOT classify traffic as malicious and are NOT proof of an attack."
)


def _ks_pvalue_approx(ks_stat: float, n_ref: int, n_cur: int) -> float:
    """Asymptotic two-sample Kolmogorov-Smirnov p-value using truncated series."""
    if ks_stat <= 0.0 or n_ref <= 0 or n_cur <= 0:
        return 1.0
    n_eff = (n_ref * n_cur) / (n_ref + n_cur)
    lam = (math.sqrt(n_eff) + 0.12 + 0.11 / math.sqrt(n_eff)) * ks_stat
    if lam <= 0.0:
        return 1.0
    total = 0.0
    for k in range(1, 51):
        term = math.exp(-2.0 * (k * k) * (lam * lam))
        total += term if (k % 2 == 1) else -term
        if term < 1e-12:
            break
    return float(min(1.0, max(0.0, 2.0 * total)))


def _compute_psi(ref_props: np.ndarray, cur_counts: np.ndarray, eps: float = 1e-6) -> float:
    """Compute Population Stability Index (PSI) between reference and incoming bin distributions."""
    total_cur = float(np.sum(cur_counts))
    if total_cur <= 0.0:
        return 0.0
    cur_props = cur_counts / total_cur
    p = np.clip(ref_props, eps, 1.0)
    q = np.clip(cur_props, eps, 1.0)
    p = p / np.sum(p)
    q = q / np.sum(q)
    return float(np.sum((q - p) * np.log(q / p)))


def _compute_ks_from_quantiles(ref_quantiles: np.ndarray, cur_finite: np.ndarray) -> float:
    """Compute fast two-sample KS distance D using stored reference empirical quantiles."""
    if cur_finite.size == 0 or ref_quantiles.size < 2:
        return 0.0
    cur_sorted = np.sort(cur_finite)
    # Evaluate both ECDFs on union grid of reference quantiles and sample deciles/grid
    grid = ref_quantiles
    ref_cdf = np.searchsorted(ref_quantiles, grid, side="right") / float(ref_quantiles.size)
    cur_cdf = np.searchsorted(cur_sorted, grid, side="right") / float(cur_sorted.size)
    d1 = float(np.max(np.abs(ref_cdf - cur_cdf)))

    # Also evaluate at current sample quantiles for sharp spikes inside ref quantile gaps
    cur_grid = np.percentile(cur_sorted, np.linspace(0.0, 100.0, ref_quantiles.size))
    ref_cdf2 = np.searchsorted(ref_quantiles, cur_grid, side="right") / float(ref_quantiles.size)
    cur_cdf2 = np.searchsorted(cur_sorted, cur_grid, side="right") / float(cur_sorted.size)
    d2 = float(np.max(np.abs(ref_cdf2 - cur_cdf2)))
    return float(max(d1, d2))


@dataclass(frozen=True)
class FeatureReferenceProfile:
    """Compact, JSON-serializable summary of one training feature's distribution."""

    name: str
    mean: float
    std: float
    median: float
    iqr: float
    min_val: float
    max_val: float
    missing_rate: float
    bin_edges: list[float]
    bin_proportions: list[float]
    quantiles: list[float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "mean": self.mean,
            "std": self.std,
            "median": self.median,
            "iqr": self.iqr,
            "min_val": self.min_val,
            "max_val": self.max_val,
            "missing_rate": self.missing_rate,
            "bin_edges": list(self.bin_edges),
            "bin_proportions": list(self.bin_proportions),
            "quantiles": list(self.quantiles),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeatureReferenceProfile":
        return cls(
            name=str(data["name"]),
            mean=float(data["mean"]),
            std=float(data["std"]),
            median=float(data["median"]),
            iqr=float(data["iqr"]),
            min_val=float(data["min_val"]),
            max_val=float(data["max_val"]),
            missing_rate=float(data["missing_rate"]),
            bin_edges=[float(x) for x in data["bin_edges"]],
            bin_proportions=[float(x) for x in data["bin_proportions"]],
            quantiles=[float(x) for x in data["quantiles"]],
        )


@dataclass(frozen=True)
class ReferenceDistribution:
    """Training-set reference distribution for ongoing quality & shift monitoring."""

    schema_version: str
    schema_hash: str
    created_at_utc: str
    sample_count: int
    feature_profiles: dict[str, FeatureReferenceProfile]
    protocol_proportions: dict[str, float]
    dataset_source: str = "unspecified"

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "created_at_utc": self.created_at_utc,
            "sample_count": self.sample_count,
            "dataset_source": self.dataset_source,
            "protocol_proportions": dict(self.protocol_proportions),
            "feature_profiles": {k: v.to_dict() for k, v in self.feature_profiles.items()},
        }
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path) -> "ReferenceDistribution":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            schema_version=str(data["schema_version"]),
            schema_hash=str(data["schema_hash"]),
            created_at_utc=str(data["created_at_utc"]),
            sample_count=int(data["sample_count"]),
            dataset_source=str(data.get("dataset_source", "unspecified")),
            protocol_proportions={str(k): float(v) for k, v in data.get("protocol_proportions", {}).items()},
            feature_profiles={
                str(k): FeatureReferenceProfile.from_dict(v)
                for k, v in data["feature_profiles"].items()
            },
        )


@dataclass(frozen=True)
class FeatureDriftDiagnostic:
    """Per-feature quality and distribution-shift diagnostics."""

    feature_name: str
    missing_rate: float
    non_finite_count: int
    out_of_range_count: int
    psi: float
    ks_statistic: float
    ks_pvalue_approx: float
    mean_z_shift: float
    variance_ratio: float
    q05_delta: float
    q50_delta: float
    q95_delta: float
    status: str  # "OK", "WARNING", "SHIFT_DETECTED", "QUALITY_ISSUE"
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_name": self.feature_name,
            "missing_rate": round(self.missing_rate, 6),
            "non_finite_count": self.non_finite_count,
            "out_of_range_count": self.out_of_range_count,
            "psi": round(self.psi, 6),
            "ks_statistic": round(self.ks_statistic, 6),
            "ks_pvalue_approx": round(self.ks_pvalue_approx, 6),
            "mean_z_shift": round(self.mean_z_shift, 4),
            "variance_ratio": round(self.variance_ratio, 4),
            "q05_delta": round(self.q05_delta, 4),
            "q50_delta": round(self.q50_delta, 4),
            "q95_delta": round(self.q95_delta, 4),
            "status": self.status,
            "flags": list(self.flags),
        }


@dataclass(frozen=True)
class MonitoringReport:
    """Structured diagnostic output compatible with Martin's DetectionEngine monitoring."""

    schema_version: str
    schema_hash: str
    generated_at_utc: str
    incoming_rows: int
    reference_rows: int
    missing_features: list[str]
    unexpected_features: list[str]
    invalid_dtype_features: list[str]
    unseen_protocols: list[str]
    overall_status: str  # "OK", "WARNING", "SHIFT_DETECTED", "SCHEMA_ERROR"
    shifted_features: list[str]
    quality_issue_features: list[str]
    feature_diagnostics: dict[str, FeatureDriftDiagnostic]
    disclaimer: str = SHIFT_NON_ATTACK_DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "generated_at_utc": self.generated_at_utc,
            "incoming_rows": self.incoming_rows,
            "reference_rows": self.reference_rows,
            "missing_features": list(self.missing_features),
            "unexpected_features": list(self.unexpected_features),
            "invalid_dtype_features": list(self.invalid_dtype_features),
            "unseen_protocols": list(self.unseen_protocols),
            "overall_status": self.overall_status,
            "shifted_features": list(self.shifted_features),
            "quality_issue_features": list(self.quality_issue_features),
            "feature_diagnostics": {k: v.to_dict() for k, v in self.feature_diagnostics.items()},
            "disclaimer": self.disclaimer,
        }


class DataQualityMonitor:
    """Computes lightweight PSI, KS, moment, quantile, missingness, and protocol checks."""

    def __init__(self, config: MonitoringConfig | None = None) -> None:
        self.config = config or MonitoringConfig()

    def fit_reference(
        self,
        X_train: np.ndarray | pd.DataFrame,
        protocols: Sequence[str] | None = None,
        dataset_source: str = "unspecified",
    ) -> ReferenceDistribution:
        """Build a ReferenceDistribution strictly from training data."""
        if isinstance(X_train, pd.DataFrame):
            arr = X_train.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
            if protocols is None and "protocol" in X_train.columns:
                protocols = X_train["protocol"].astype(str).tolist()
        else:
            arr = np.asarray(X_train, dtype=np.float64)

        if arr.ndim != 2 or arr.shape[1] != len(CANONICAL_FEATURE_NAMES):
            raise ValueError(
                f"Expected shape (N, {len(CANONICAL_FEATURE_NAMES)}), got {arr.shape}."
            )
        n_rows = arr.shape[0]
        if n_rows == 0:
            raise ValueError("Cannot fit ReferenceDistribution on empty training data.")

        profiles: dict[str, FeatureReferenceProfile] = {}
        q_grid = np.linspace(0.0, 100.0, self.config.n_quantiles)

        for j, name in enumerate(CANONICAL_FEATURE_NAMES):
            col = arr[:, j]
            missing_rate = float(np.mean(~np.isfinite(col)))
            finite = col[np.isfinite(col)]
            if finite.size == 0:
                profiles[name] = FeatureReferenceProfile(
                    name=name,
                    mean=0.0,
                    std=1.0,
                    median=0.0,
                    iqr=1.0,
                    min_val=0.0,
                    max_val=0.0,
                    missing_rate=1.0,
                    bin_edges=[0.0, 1.0],
                    bin_proportions=[1.0],
                    quantiles=[0.0] * self.config.n_quantiles,
                )
                continue

            # Quantile-based unique bin edges prevent empty/collapsed PSI bins on sparse flags
            raw_edges = np.percentile(finite, np.linspace(0.0, 100.0, self.config.n_psi_bins + 1))
            edges = np.unique(raw_edges)
            if edges.size < 2:
                val = float(edges[0])
                edges = np.array([val - 0.5, val + 0.5], dtype=np.float64)
            else:
                # Expand outermost edges slightly to make histogram open-ended inside range
                edges[0] -= 1e-9
                edges[-1] += 1e-9

            counts, _ = np.histogram(finite, bins=edges)
            total = max(float(np.sum(counts)), 1.0)
            props = (counts / total).tolist()
            q25, med, q75 = np.percentile(finite, [25.0, 50.0, 75.0])
            quantiles = np.percentile(finite, q_grid).tolist()

            profiles[name] = FeatureReferenceProfile(
                name=name,
                mean=float(np.mean(finite)),
                std=float(np.std(finite)),
                median=float(med),
                iqr=float(q75 - q25),
                min_val=float(np.min(finite)),
                max_val=float(np.max(finite)),
                missing_rate=missing_rate,
                bin_edges=[float(e) for e in edges],
                bin_proportions=[float(p) for p in props],
                quantiles=[float(q) for q in quantiles],
            )

        proto_props: dict[str, float] = {}
        if protocols is not None and len(protocols) > 0:
            c = Counter(str(p).strip().upper() for p in protocols)
            tot = float(sum(c.values()))
            proto_props = {k: round(v / tot, 6) for k, v in sorted(c.items())}
        else:
            # Infer from one-hot indicators when protocol strings not provided
            n_tcp = float(np.sum(arr[:, CANONICAL_FEATURE_INDEX["is_tcp"]] == 1.0))
            n_udp = float(np.sum(arr[:, CANONICAL_FEATURE_INDEX["is_udp"]] == 1.0))
            n_icmp = float(np.sum(arr[:, CANONICAL_FEATURE_INDEX["is_icmp"]] == 1.0))
            n_other = max(0.0, float(n_rows) - (n_tcp + n_udp + n_icmp))
            for k, cnt in (("TCP", n_tcp), ("UDP", n_udp), ("ICMP", n_icmp), ("OTHER", n_other)):
                if cnt > 0:
                    proto_props[k] = round(cnt / float(n_rows), 6)

        return ReferenceDistribution(
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            created_at_utc=datetime.now(timezone.utc).isoformat(),
            sample_count=int(n_rows),
            feature_profiles=profiles,
            protocol_proportions=proto_props,
            dataset_source=dataset_source,
        )

    def evaluate(
        self,
        incoming: np.ndarray | pd.DataFrame,
        reference: ReferenceDistribution,
        protocols: Sequence[str] | None = None,
        feature_names: Sequence[str] | None = None,
    ) -> MonitoringReport:
        """Compare incoming flows against a training ReferenceDistribution."""
        cfg = self.config
        missing_features: list[str] = []
        unexpected_features: list[str] = []
        invalid_dtype_features: list[str] = []

        if isinstance(incoming, pd.DataFrame):
            cols = list(incoming.columns)
            missing_features = [f for f in CANONICAL_FEATURE_NAMES if f not in cols]
            meta_allowed = {"flow_id", "timestamp_utc", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "host_scope", "original_label", "source_file", "label", "attack_category"}
            unexpected_features = [c for c in cols if c not in CANONICAL_FEATURE_INDEX and c not in meta_allowed]
            if protocols is None and "protocol" in incoming.columns:
                protocols = incoming["protocol"].astype(str).tolist()
            n_rows = len(incoming)
            matrix = np.full((n_rows, len(CANONICAL_FEATURE_NAMES)), np.nan, dtype=np.float64)
            for j, name in enumerate(CANONICAL_FEATURE_NAMES):
                if name in incoming.columns:
                    try:
                        matrix[:, j] = pd.to_numeric(incoming[name], errors="raise").to_numpy(dtype=np.float64)
                    except (TypeError, ValueError):
                        invalid_dtype_features.append(name)
                        matrix[:, j] = pd.to_numeric(incoming[name], errors="coerce").to_numpy(dtype=np.float64)
        else:
            if feature_names is not None:
                missing_features = [f for f in CANONICAL_FEATURE_NAMES if f not in feature_names]
                unexpected_features = [f for f in feature_names if f not in CANONICAL_FEATURE_INDEX]
            matrix = np.asarray(incoming, dtype=np.float64)
            if matrix.ndim != 2 or matrix.shape[1] != len(CANONICAL_FEATURE_NAMES):
                return MonitoringReport(
                    schema_version=SCHEMA_VERSION,
                    schema_hash=CANONICAL_SCHEMA_HASH,
                    generated_at_utc=datetime.now(timezone.utc).isoformat(),
                    incoming_rows=int(matrix.shape[0]) if matrix.ndim >= 1 else 0,
                    reference_rows=reference.sample_count,
                    missing_features=missing_features,
                    unexpected_features=unexpected_features,
                    invalid_dtype_features=["<matrix_shape_mismatch>"],
                    unseen_protocols=[],
                    overall_status="SCHEMA_ERROR",
                    shifted_features=[],
                    quality_issue_features=[],
                    feature_diagnostics={},
                )
            n_rows = matrix.shape[0]

        # Check previously unseen protocols
        known_protos = set(reference.protocol_proportions.keys()) | set(cfg.expected_protocols)
        unseen_protocols: list[str] = []
        if protocols is not None:
            for p in protocols:
                norm_p = str(p).strip().upper()
                if norm_p and norm_p not in known_protos and norm_p not in unseen_protocols:
                    unseen_protocols.append(norm_p)

        diagnostics: dict[str, FeatureDriftDiagnostic] = {}
        shifted_features: list[str] = []
        quality_issue_features: list[str] = []
        any_warning = False

        for j, spec in enumerate(CANONICAL_FEATURE_SPECS):
            name = spec.name
            if name in missing_features or n_rows == 0:
                diagnostics[name] = FeatureDriftDiagnostic(
                    feature_name=name,
                    missing_rate=1.0 if name in missing_features else 0.0,
                    non_finite_count=0,
                    out_of_range_count=0,
                    psi=0.0,
                    ks_statistic=0.0,
                    ks_pvalue_approx=1.0,
                    mean_z_shift=0.0,
                    variance_ratio=1.0,
                    q05_delta=0.0,
                    q50_delta=0.0,
                    q95_delta=0.0,
                    status="QUALITY_ISSUE" if name in missing_features else "OK",
                    flags=["missing_feature"] if name in missing_features else [],
                )
                if name in missing_features:
                    quality_issue_features.append(name)
                continue

            col = matrix[:, j]
            non_finite_mask = ~np.isfinite(col)
            n_non_finite = int(np.sum(non_finite_mask))
            missing_rate = float(n_non_finite / n_rows)
            finite = col[~non_finite_mask]

            n_oor = int(np.sum((finite < spec.min_value) | (finite > spec.max_value))) if finite.size > 0 else 0
            flags: list[str] = []
            if name in invalid_dtype_features:
                flags.append("invalid_dtype")
            if missing_rate > cfg.max_missing_rate_per_feature:
                flags.append("excessive_missingness")
            if n_oor > 0:
                flags.append("out_of_range_values")

            ref_prof = reference.feature_profiles.get(name)
            psi = ks_stat = mean_z = var_ratio = q05_d = q50_d = q95_d = 0.0
            ks_p = 1.0
            var_ratio = 1.0

            if ref_prof is not None and finite.size > 0:
                # Clip histogram evaluation edges to [-inf, ..., +inf] so out-of-range tails are captured
                edges = np.asarray(ref_prof.bin_edges, dtype=np.float64).copy()
                edges[0] = -np.inf
                edges[-1] = np.inf
                cur_counts, _ = np.histogram(finite, bins=edges)
                psi = _compute_psi(np.asarray(ref_prof.bin_proportions, dtype=np.float64), cur_counts)

                ref_q = np.asarray(ref_prof.quantiles, dtype=np.float64)
                ks_stat = _compute_ks_from_quantiles(ref_q, finite)
                ks_p = _ks_pvalue_approx(ks_stat, reference.sample_count, int(finite.size))

                cur_mean = float(np.mean(finite))
                cur_std = float(np.std(finite))
                denom_std = max(ref_prof.std, 1e-6)
                mean_z = abs(cur_mean - ref_prof.mean) / denom_std
                var_ratio = (cur_std ** 2) / max(ref_prof.std ** 2, 1e-12) if ref_prof.std > 1e-6 else (1.0 if cur_std <= 1e-6 else float("inf"))

                c05, c50, c95 = np.percentile(finite, [5.0, 50.0, 95.0])
                r05, r50, r95 = np.percentile(ref_q, [5.0, 50.0, 95.0])
                q05_d = float(c05 - r05)
                q50_d = float(c50 - r50)
                q95_d = float(c95 - r95)

                if psi >= cfg.psi_shift_threshold:
                    flags.append("psi_significant_shift")
                elif psi >= cfg.psi_warning_threshold:
                    flags.append("psi_moderate_shift")

                if ks_stat >= cfg.ks_shift_threshold and ks_p <= cfg.ks_alpha:
                    flags.append("ks_significant_shift")

                if mean_z >= cfg.mean_z_shift_threshold:
                    flags.append("mean_shift")

                if math.isfinite(var_ratio) and (var_ratio >= cfg.variance_ratio_warning or (var_ratio > 0 and 1.0 / var_ratio >= cfg.variance_ratio_warning)):
                    flags.append("variance_shift")

            if any(f in flags for f in ("invalid_dtype", "excessive_missingness", "out_of_range_values")):
                status = "QUALITY_ISSUE"
                quality_issue_features.append(name)
            elif any(f in flags for f in ("psi_significant_shift", "ks_significant_shift")):
                status = "SHIFT_DETECTED"
                shifted_features.append(name)
            elif flags:
                status = "WARNING"
                any_warning = True
            else:
                status = "OK"

            diagnostics[name] = FeatureDriftDiagnostic(
                feature_name=name,
                missing_rate=missing_rate,
                non_finite_count=n_non_finite,
                out_of_range_count=n_oor,
                psi=psi,
                ks_statistic=ks_stat,
                ks_pvalue_approx=ks_p,
                mean_z_shift=mean_z,
                variance_ratio=var_ratio if math.isfinite(var_ratio) else 9999.0,
                q05_delta=q05_d,
                q50_delta=q50_d,
                q95_delta=q95_d,
                status=status,
                flags=flags,
            )

        if missing_features or invalid_dtype_features:
            overall = "SCHEMA_ERROR"
        elif shifted_features or quality_issue_features or unseen_protocols:
            overall = "SHIFT_DETECTED" if shifted_features else "WARNING"
        elif any_warning or unexpected_features:
            overall = "WARNING"
        else:
            overall = "OK"

        return MonitoringReport(
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            generated_at_utc=datetime.now(timezone.utc).isoformat(),
            incoming_rows=int(n_rows),
            reference_rows=reference.sample_count,
            missing_features=missing_features,
            unexpected_features=unexpected_features,
            invalid_dtype_features=invalid_dtype_features,
            unseen_protocols=unseen_protocols,
            overall_status=overall,
            shifted_features=shifted_features,
            quality_issue_features=quality_issue_features,
            feature_diagnostics=diagnostics,
        )
