"""Leak-free preprocessing pipeline & PreprocessorProtocol implementation."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import FeatureEngineeringConfig, PreprocessingConfig
from data_pipeline.data_validation import check_structural_consistency
from data_pipeline.feature_engineering import FeatureEngineer
from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_INDEX,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_FEATURE_SPECS,
    CANONICAL_SCHEMA_HASH,
    FlowMetadata,
    ProcessedFlowBatch,
    RawNetworkFlow,
    SCHEMA_VERSION,
    validate_row_bounds,
    verify_schema_compatibility,
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PreprocessingBatchReport:
    """Structured diagnostic report for a single transform call."""

    total_rows: int
    accepted_rows: int
    rejected_rows: int
    imputed_values_count: int
    inf_values_handled: int
    clipped_values_count: int
    rejection_reasons_count: dict[str, int]
    rejected_row_indices: list[int]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_rows": self.total_rows,
            "accepted_rows": self.accepted_rows,
            "rejected_rows": self.rejected_rows,
            "imputed_values_count": self.imputed_values_count,
            "inf_values_handled": self.inf_values_handled,
            "clipped_values_count": self.clipped_values_count,
            "rejection_reasons_count": dict(self.rejection_reasons_count),
            "rejected_row_indices_count": len(self.rejected_row_indices),
            "warnings": list(self.warnings),
        }


class FlowPreprocessor:
    """Reusable, train-only-fitted preprocessor implementing ``PreprocessorProtocol``.

    Guarantees:
    - Exact canonical 28-feature ordering, schema version, and schema hash.
    - Zero data leakage: imputers & scalers are fitted strictly inside ``fit()``.
    - Explicit handling of NaN, ±inf, physical bound violations, and empty batches.
    - Portable JSON bundle persistence (no pickle fragility) with SHA-256 checksum.
    """

    def __init__(
        self,
        config: PreprocessingConfig | None = None,
        feature_config: FeatureEngineeringConfig | None = None,
    ) -> None:
        self.config = config or PreprocessingConfig()
        self.feature_engineer = FeatureEngineer(config=feature_config)

        # Validate log1p feature names early
        unknown_log = [f for f in self.config.log1p_features if f not in CANONICAL_FEATURE_INDEX]
        if unknown_log:
            raise ValueError(f"Unknown log1p_features: {unknown_log}")

        self._is_fitted: bool = False
        self._fit_row_count: int = 0
        self._fit_timestamp_utc: str | None = None
        self._medians: np.ndarray | None = None
        self._means: np.ndarray | None = None
        self._stds: np.ndarray | None = None
        self._iqrs: np.ndarray | None = None
        self._mins: np.ndarray | None = None
        self._maxs: np.ndarray | None = None
        self._last_batch_report: PreprocessingBatchReport | None = None

    @property
    def is_fitted(self) -> bool:
        return self._is_fitted

    @property
    def fit_row_count(self) -> int:
        return self._fit_row_count

    @property
    def last_batch_report(self) -> PreprocessingBatchReport | None:
        """Report from the most recent ``transform()`` or ``transform_matrix()`` call."""
        return self._last_batch_report

    def _bounds_arrays(self) -> tuple[np.ndarray, np.ndarray]:
        lows = np.array([s.min_value for s in CANONICAL_FEATURE_SPECS], dtype=np.float64)
        highs = np.array([s.max_value for s in CANONICAL_FEATURE_SPECS], dtype=np.float64)
        return lows, highs

    def fit(self, X_train: np.ndarray | pd.DataFrame) -> "FlowPreprocessor":
        """Fit imputation and scaling statistics strictly on training data."""
        arr = self._extract_matrix(X_train)
        if arr.shape[0] == 0:
            raise ValueError("Cannot fit FlowPreprocessor on an empty training matrix.")

        # Replace ±inf with NaN solely while computing robust training statistics
        work = np.where(np.isinf(arr), np.nan, arr)

        # Optional log1p transform applied before computing scaling statistics
        log_indices = [CANONICAL_FEATURE_INDEX[f] for f in self.config.log1p_features]
        for j in log_indices:
            col = work[:, j]
            valid_pos = np.isfinite(col) & (col >= 0.0)
            work[valid_pos, j] = np.log1p(col[valid_pos])
            work[(~valid_pos) & np.isfinite(col), j] = np.nan

        n_cols = len(CANONICAL_FEATURE_NAMES)
        medians = np.zeros(n_cols, dtype=np.float64)
        means = np.zeros(n_cols, dtype=np.float64)
        stds = np.ones(n_cols, dtype=np.float64)
        iqrs = np.ones(n_cols, dtype=np.float64)
        mins = np.zeros(n_cols, dtype=np.float64)
        maxs = np.ones(n_cols, dtype=np.float64)

        for j in range(n_cols):
            col = work[:, j]
            finite = col[np.isfinite(col)]
            if finite.size == 0:
                if self.config.missing_policy in ("impute_median", "impute_mean"):
                    raise ValueError(
                        f"Training feature '{CANONICAL_FEATURE_NAMES[j]}' has zero finite values; "
                        "cannot fit imputer."
                    )
                continue
            med = float(np.median(finite))
            mean = float(np.mean(finite))
            std = float(np.std(finite))
            q25, q75 = np.percentile(finite, [25.0, 75.0])
            iqr = float(q75 - q25)

            medians[j] = med
            means[j] = mean
            stds[j] = std if std > 1e-8 else 1.0
            iqrs[j] = iqr if iqr > 1e-8 else (std if std > 1e-8 else 1.0)
            mins[j] = float(np.min(finite))
            maxs[j] = float(np.max(finite))

        self._medians = medians
        self._means = means
        self._stds = stds
        self._iqrs = iqrs
        self._mins = mins
        self._maxs = maxs
        self._fit_row_count = int(arr.shape[0])
        self._fit_timestamp_utc = datetime.now(timezone.utc).isoformat()
        self._is_fitted = True
        return self

    def fit_transform(
        self,
        X_train: np.ndarray | pd.DataFrame,
    ) -> tuple[np.ndarray, np.ndarray, PreprocessingBatchReport]:
        """Fit on training data only and immediately transform it."""
        self.fit(X_train)
        return self.transform_matrix(X_train)

    def _requires_fitted_stats(self) -> bool:
        return (
            self.config.missing_policy in ("impute_median", "impute_mean")
            or self.config.scaling_strategy != "none"
        )

    def _extract_matrix(self, data: np.ndarray | pd.DataFrame) -> np.ndarray:
        if isinstance(data, pd.DataFrame):
            missing = [f for f in CANONICAL_FEATURE_NAMES if f not in data.columns]
            if missing:
                raise ValueError(f"DataFrame missing canonical columns: {missing}")
            arr = data.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64, copy=True)
        else:
            arr = np.array(data, dtype=np.float64, copy=True)
        if arr.ndim != 2 or arr.shape[1] != len(CANONICAL_FEATURE_NAMES):
            raise ValueError(
                f"Expected 2D matrix with {len(CANONICAL_FEATURE_NAMES)} canonical columns, got shape {arr.shape}."
            )
        return arr

    def transform_matrix(
        self,
        X: np.ndarray | pd.DataFrame,
        check_structural: bool = False,
    ) -> tuple[np.ndarray, np.ndarray, PreprocessingBatchReport]:
        """Transform a canonical matrix using already-fitted training statistics.

        Returns:
            (X_transformed, kept_indices, PreprocessingBatchReport)
        """
        if self._requires_fitted_stats() and not self._is_fitted:
            raise RuntimeError(
                "FlowPreprocessor must be fitted on training data before calling transform_matrix() "
                f"with missing_policy='{self.config.missing_policy}' or scaling_strategy='{self.config.scaling_strategy}'."
            )

        raw = self._extract_matrix(X)
        n_rows = raw.shape[0]
        warnings: list[str] = []
        if self.config.scaling_strategy != "none":
            warnings.append(
                f"Non-default scaling_strategy='{self.config.scaling_strategy}' is active. "
                "Martin's DetectionEngine & OODReferenceStats expect unscaled physical canonical units."
            )

        if n_rows == 0:
            out_dtype = np.float32 if self.config.float_dtype == "float32" else np.float64
            report = PreprocessingBatchReport(
                total_rows=0,
                accepted_rows=0,
                rejected_rows=0,
                imputed_values_count=0,
                inf_values_handled=0,
                clipped_values_count=0,
                rejection_reasons_count={},
                rejected_row_indices=[],
                warnings=warnings,
            )
            self._last_batch_report = report
            return np.empty((0, len(CANONICAL_FEATURE_NAMES)), dtype=out_dtype), np.empty(0, dtype=np.int64), report

        work = raw.copy()
        lows, highs = self._bounds_arrays()
        inf_handled = 0
        imputed_count = 0
        clipped_count = 0
        rejection_reasons: Counter[str] = Counter()
        keep_mask = np.ones(n_rows, dtype=bool)

        # 1. Handle infinite values explicitly
        inf_mask = np.isinf(work)
        n_inf = int(np.sum(inf_mask))
        if n_inf > 0:
            if self.config.inf_policy == "reject":
                bad_rows = np.any(inf_mask, axis=1)
                n_bad = int(np.sum(bad_rows & keep_mask))
                keep_mask &= ~bad_rows
                rejection_reasons["infinite_value"] += n_bad
            elif self.config.inf_policy == "clip_bounds":
                pos_inf = np.isposinf(work)
                neg_inf = np.isneginf(work)
                for j in range(work.shape[1]):
                    work[pos_inf[:, j], j] = highs[j]
                    work[neg_inf[:, j], j] = lows[j]
                inf_handled += n_inf
                clipped_count += n_inf
            else:  # to_nan_then_handle
                work[inf_mask] = np.nan
                inf_handled += n_inf

        # 2. Handle NaN / missing values explicitly
        nan_mask = np.isnan(work)
        n_nan = int(np.sum(nan_mask))
        if n_nan > 0:
            if self.config.missing_policy == "reject":
                bad_rows = np.any(nan_mask, axis=1) & keep_mask
                n_bad = int(np.sum(bad_rows))
                keep_mask &= ~bad_rows
                rejection_reasons["missing_value"] += n_bad
            elif self.config.missing_policy == "impute_zero":
                work[nan_mask] = 0.0
                imputed_count += int(np.sum(nan_mask[keep_mask]))
            elif self.config.missing_policy == "impute_median":
                assert self._medians is not None
                for j in range(work.shape[1]):
                    col_nan = nan_mask[:, j] & keep_mask
                    if np.any(col_nan):
                        work[col_nan, j] = self._medians[j]
                        imputed_count += int(np.sum(col_nan))
            elif self.config.missing_policy == "impute_mean":
                assert self._means is not None
                for j in range(work.shape[1]):
                    col_nan = nan_mask[:, j] & keep_mask
                    if np.any(col_nan):
                        work[col_nan, j] = self._means[j]
                        imputed_count += int(np.sum(col_nan))

        # 3. Validate physical bounds & discrete protocol constraints
        for i in range(n_rows):
            if not keep_mask[i]:
                continue
            row = work[i]
            ok, reasons = validate_row_bounds(row)
            if not ok:
                if self.config.bound_violation_policy == "clip":
                    before = row.copy()
                    clipped = np.clip(row, lows, highs)
                    # Snap discrete bucket/flag columns safely only if finite
                    b_idx = CANONICAL_FEATURE_INDEX["dst_port_bucket"]
                    clipped[b_idx] = float(int(round(clipped[b_idx])))
                    for flag_col in ("is_tcp", "is_udp", "is_icmp"):
                        f_idx = CANONICAL_FEATURE_INDEX[flag_col]
                        clipped[f_idx] = 1.0 if clipped[f_idx] >= 0.5 else 0.0
                    # Resolve mutual exclusion deterministically if broken
                    f_tcp = CANONICAL_FEATURE_INDEX["is_tcp"]
                    f_udp = CANONICAL_FEATURE_INDEX["is_udp"]
                    f_icmp = CANONICAL_FEATURE_INDEX["is_icmp"]
                    if clipped[f_tcp] + clipped[f_udp] + clipped[f_icmp] > 1.0:
                        keep_mask[i] = False
                        rejection_reasons["mutually_exclusive_protocol"] += 1
                        continue
                    clipped_count += int(np.sum(clipped != before))
                    work[i] = clipped
                elif self.config.bound_violation_policy == "reject":
                    keep_mask[i] = False
                    rejection_reasons["physical_bound_violation"] += 1
                    continue
                else:  # flag_only
                    warnings.append(f"Row {i} kept with bound violation: {reasons[0]}")

            if check_structural:
                issues = check_structural_consistency(work[i])
                if issues and self.config.bound_violation_policy == "reject":
                    keep_mask[i] = False
                    rejection_reasons[f"structural:{issues[0]}"] += 1

        kept_indices = np.nonzero(keep_mask)[0]
        rejected_indices = np.nonzero(~keep_mask)[0].tolist()
        out = work[kept_indices].copy()

        # 4. Optional monotonic log1p transform (training-consistent)
        if out.shape[0] > 0 and self.config.log1p_features:
            for feat in self.config.log1p_features:
                j = CANONICAL_FEATURE_INDEX[feat]
                out[:, j] = np.log1p(np.maximum(out[:, j], 0.0))

        # 5. Optional scaling using strictly training-fitted statistics
        if out.shape[0] > 0 and self.config.scaling_strategy != "none":
            if self.config.scaling_strategy == "standard":
                assert self._means is not None and self._stds is not None
                out = (out - self._means) / self._stds
            elif self.config.scaling_strategy == "robust":
                assert self._medians is not None and self._iqrs is not None
                out = (out - self._medians) / self._iqrs
            elif self.config.scaling_strategy == "minmax":
                assert self._mins is not None and self._maxs is not None
                denom = np.where((self._maxs - self._mins) > 1e-8, self._maxs - self._mins, 1.0)
                out = (out - self._mins) / denom

        out_dtype = np.float32 if self.config.float_dtype == "float32" else np.float64
        out = np.ascontiguousarray(out, dtype=out_dtype)

        report = PreprocessingBatchReport(
            total_rows=n_rows,
            accepted_rows=int(out.shape[0]),
            rejected_rows=len(rejected_indices),
            imputed_values_count=imputed_count,
            inf_values_handled=inf_handled,
            clipped_values_count=clipped_count,
            rejection_reasons_count=dict(rejection_reasons),
            rejected_row_indices=rejected_indices,
            warnings=warnings,
        )
        self._last_batch_report = report
        return out, kept_indices, report

    def transform(self, flows: Sequence[RawNetworkFlow]) -> ProcessedFlowBatch:
        """Transform RawNetworkFlow sequence into a validated ProcessedFlowBatch.

        Implements ``detection.contracts.PreprocessorProtocol``.
        Handles empty and malformed batches safely without throwing on single bad rows.
        """
        if not flows:
            self._last_batch_report = PreprocessingBatchReport(
                total_rows=0,
                accepted_rows=0,
                rejected_rows=0,
                imputed_values_count=0,
                inf_values_handled=0,
                clipped_values_count=0,
                rejection_reasons_count={},
                rejected_row_indices=[],
                warnings=["Empty input batch; DetectionEngine.analyze_batch requires >= 1 flow."],
            )
            return ProcessedFlowBatch(
                schema_version=SCHEMA_VERSION,
                schema_hash=CANONICAL_SCHEMA_HASH,
                feature_names=CANONICAL_FEATURE_NAMES,
                records=[],
                features=[],
            )

        raw_matrix, metadata, _ = self.feature_engineer.transform_raw_flows(
            flows,
            default_host_scope=self.config.default_host_scope,
        )
        X_out, kept_idx, _ = self.transform_matrix(raw_matrix, check_structural=False)
        kept_records = [metadata[int(i)] for i in kept_idx]
        # Convert explicitly to Python float list matching ProcessedFlowBatch contract
        features_list = [[float(v) for v in row] for row in X_out.astype(np.float64)]

        return ProcessedFlowBatch(
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            feature_names=CANONICAL_FEATURE_NAMES,
            records=kept_records,
            features=features_list,
        )

    def to_bundle_dict(self) -> dict[str, Any]:
        """Serialize config, schema hash, and fitted training statistics to a JSON-safe dict."""
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "schema_hash": CANONICAL_SCHEMA_HASH,
            "feature_names": list(CANONICAL_FEATURE_NAMES),
            "is_fitted": self._is_fitted,
            "fit_row_count": self._fit_row_count,
            "fit_timestamp_utc": self._fit_timestamp_utc,
            "config": {
                "missing_policy": self.config.missing_policy,
                "inf_policy": self.config.inf_policy,
                "bound_violation_policy": self.config.bound_violation_policy,
                "scaling_strategy": self.config.scaling_strategy,
                "log1p_features": list(self.config.log1p_features),
                "default_host_scope": self.config.default_host_scope,
                "float_dtype": self.config.float_dtype,
            },
            "fitted_stats": None,
        }
        if self._is_fitted:
            assert self._medians is not None and self._means is not None
            assert self._stds is not None and self._iqrs is not None
            assert self._mins is not None and self._maxs is not None
            payload["fitted_stats"] = {
                "medians": self._medians.tolist(),
                "means": self._means.tolist(),
                "stds": self._stds.tolist(),
                "iqrs": self._iqrs.tolist(),
                "mins": self._mins.tolist(),
                "maxs": self._maxs.tolist(),
            }
        return payload

    def save(self, path: str | Path) -> Path:
        """Save portable JSON preprocessing bundle with SHA-256 integrity field."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        body = self.to_bundle_dict()
        canonical_json = json.dumps(body, sort_keys=True, indent=2)
        envelope = {
            "payload": body,
            "sha256": _sha256_text(canonical_json),
        }
        target.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path, verify_checksum: bool = True) -> "FlowPreprocessor":
        """Load and verify a saved FlowPreprocessor JSON bundle."""
        source = Path(path)
        envelope = json.loads(source.read_text(encoding="utf-8"))
        body = envelope["payload"]
        if verify_checksum:
            expected = envelope.get("sha256", "")
            actual = _sha256_text(json.dumps(body, sort_keys=True, indent=2))
            if expected != actual:
                raise ValueError(
                    f"FlowPreprocessor bundle checksum mismatch: expected={expected}, actual={actual}"
                )

        verify_schema_compatibility(body["schema_version"], body["schema_hash"])
        if tuple(body["feature_names"]) != CANONICAL_FEATURE_NAMES:
            raise ValueError("Saved feature_names do not match canonical schema order.")

        cfg_raw = body["config"]
        cfg = PreprocessingConfig(
            missing_policy=cfg_raw["missing_policy"],
            inf_policy=cfg_raw["inf_policy"],
            bound_violation_policy=cfg_raw["bound_violation_policy"],
            scaling_strategy=cfg_raw["scaling_strategy"],
            log1p_features=tuple(cfg_raw.get("log1p_features", ())),
            default_host_scope=cfg_raw.get("default_host_scope", "global"),
            float_dtype=cfg_raw.get("float_dtype", "float64"),
        )
        instance = cls(config=cfg)
        if body.get("is_fitted") and body.get("fitted_stats") is not None:
            stats = body["fitted_stats"]
            instance._medians = np.asarray(stats["medians"], dtype=np.float64)
            instance._means = np.asarray(stats["means"], dtype=np.float64)
            instance._stds = np.asarray(stats["stds"], dtype=np.float64)
            instance._iqrs = np.asarray(stats["iqrs"], dtype=np.float64)
            instance._mins = np.asarray(stats["mins"], dtype=np.float64)
            instance._maxs = np.asarray(stats["maxs"], dtype=np.float64)
            instance._fit_row_count = int(body.get("fit_row_count", 0))
            instance._fit_timestamp_utc = body.get("fit_timestamp_utc")
            instance._is_fitted = True
        return instance
