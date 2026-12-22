"""Config dataclasses and explicit policies for NetSentinel AI 2.0 data pipeline."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

MissingPolicy = Literal["reject", "impute_median", "impute_mean", "impute_zero"]
InfPolicy = Literal["reject", "to_nan_then_handle", "clip_bounds"]
BoundViolationPolicy = Literal["reject", "clip", "flag_only"]
UnknownLabelPolicy = Literal["mark_unknown", "reject"]
ScalingStrategy = Literal["none", "standard", "robust", "minmax"]
UnsupportedWindowPolicy = Literal["mark_unsupported", "reject", "impute_constant_1"]
SplitStrategy = Literal["stratified", "time_based", "group_based", "session_aware"]


@dataclass(frozen=True)
class IngestionConfig:
    """Configuration for chunked CSV ingestion."""

    chunk_size: int = 50_000
    encodings: tuple[str, ...] = ("utf-8-sig", "utf-8", "cp1252", "latin-1")
    drop_duplicates: bool = True
    drop_repeated_headers: bool = True
    preserve_original_label: bool = True
    max_rows: int | None = None
    max_rejection_examples: int = 20
    missing_values_tokens: tuple[str, ...] = ("", "na", "n/a", "nan", "null", "none", "?")

    def __post_init__(self) -> None:
        if self.chunk_size < 1:
            raise ValueError("chunk_size must be >= 1.")
        if self.max_rows is not None and self.max_rows < 1:
            raise ValueError("max_rows must be >= 1 when specified.")


@dataclass(frozen=True)
class LabelMappingConfig:
    """Configuration for label normalization into the canonical 6-class taxonomy."""

    dataset_profile: str = "auto"
    unknown_label_policy: UnknownLabelPolicy = "mark_unknown"
    custom_mappings: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class FeatureEngineeringConfig:
    """Configuration for RawNetworkFlow and dataset-to-canonical conversion."""

    window_seconds: float = 60.0
    max_tracked_sources: int = 50_000
    max_ports_per_source: int = 65_535
    duration_floor_sec: float = 1e-3
    down_up_ratio_cap: float = 1000.0
    unsupported_window_policy: UnsupportedWindowPolicy = "mark_unsupported"
    sort_by_timestamp_for_window: bool = True
    strict_structural_checks: bool = False

    def __post_init__(self) -> None:
        if self.window_seconds <= 0.0:
            raise ValueError("window_seconds must be > 0.")
        if self.duration_floor_sec <= 0.0:
            raise ValueError("duration_floor_sec must be > 0.")
        if self.down_up_ratio_cap <= 0.0:
            raise ValueError("down_up_ratio_cap must be > 0.")


@dataclass(frozen=True)
class PreprocessingConfig:
    """Configuration for train-only preprocessing and live ProcessedFlowBatch creation."""

    missing_policy: MissingPolicy = "reject"
    inf_policy: InfPolicy = "reject"
    bound_violation_policy: BoundViolationPolicy = "reject"
    scaling_strategy: ScalingStrategy = "none"
    log1p_features: tuple[str, ...] = ()
    default_host_scope: str = "global"
    float_dtype: Literal["float32", "float64"] = "float64"


@dataclass(frozen=True)
class SplitConfig:
    """Configuration for leak-resistant train/validation/test splitting."""

    strategy: SplitStrategy = "session_aware"
    train_ratio: float = 0.70
    val_ratio: float = 0.15
    test_ratio: float = 0.15
    random_seed: int = 42
    embargo_rows: int = 0
    embargo_seconds: float = 0.0
    group_column: str | None = None
    session_column: str | None = None
    timestamp_column: str | None = "timestamp_utc"

    def __post_init__(self) -> None:
        total = self.train_ratio + self.val_ratio + self.test_ratio
        if self.train_ratio <= 0.0 or self.val_ratio <= 0.0 or self.test_ratio <= 0.0:
            raise ValueError("train_ratio, val_ratio, and test_ratio must all be > 0.")
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Split ratios must sum to 1.0, got {total:.6f}.")
        if self.embargo_rows < 0 or self.embargo_seconds < 0.0:
            raise ValueError("embargo_rows and embargo_seconds must be >= 0.")


@dataclass(frozen=True)
class MonitoringConfig:
    """Thresholds for lightweight data-quality and distribution-shift monitoring."""

    max_missing_rate_per_feature: float = 0.05
    psi_warning_threshold: float = 0.10
    psi_shift_threshold: float = 0.25
    ks_shift_threshold: float = 0.15
    ks_alpha: float = 0.01
    mean_z_shift_threshold: float = 2.0
    variance_ratio_warning: float = 3.0
    n_psi_bins: int = 10
    n_quantiles: int = 101
    expected_protocols: tuple[str, ...] = ("TCP", "UDP", "ICMP", "OTHER")

    def __post_init__(self) -> None:
        if not (0.0 <= self.max_missing_rate_per_feature <= 1.0):
            raise ValueError("max_missing_rate_per_feature must be in [0, 1].")
        if self.n_psi_bins < 2:
            raise ValueError("n_psi_bins must be >= 2.")
        if self.n_quantiles < 5:
            raise ValueError("n_quantiles must be >= 5.")


@dataclass(frozen=True)
class OODConfig:
    """Configuration for versioned OODReferenceStats generation."""

    bundle_version: str = "2.0.0-data-ood"
    lower_quantile: float = 1.0
    upper_quantile: float = 99.0
    margin_scale_factor: float = 0.5
    scale_floor: float = 1e-6
    include_class_conditional: bool = True
    include_global_benign: bool = True

    def __post_init__(self) -> None:
        if not (0.0 <= self.lower_quantile < self.upper_quantile <= 100.0):
            raise ValueError("Quantiles must satisfy 0 <= lower_quantile < upper_quantile <= 100.")
        if self.scale_floor <= 0.0:
            raise ValueError("scale_floor must be > 0.")


@dataclass(frozen=True)
class PipelineConfig:
    """Top-level configuration aggregating all data-pipeline sub-configs."""

    dataset_profile: str = "auto"
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    label_mapping: LabelMappingConfig = field(default_factory=LabelMappingConfig)
    feature_engineering: FeatureEngineeringConfig = field(default_factory=FeatureEngineeringConfig)
    preprocessing: PreprocessingConfig = field(default_factory=PreprocessingConfig)
    splitting: SplitConfig = field(default_factory=SplitConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    ood: OODConfig = field(default_factory=OODConfig)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PipelineConfig":
        def _tuple_field(d: dict[str, Any], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
            val = d.get(key, default)
            return tuple(val) if isinstance(val, (list, tuple)) else default

        ing_raw = dict(data.get("ingestion", {}))
        if "encodings" in ing_raw:
            ing_raw["encodings"] = _tuple_field(ing_raw, "encodings", IngestionConfig.encodings)
        if "missing_values_tokens" in ing_raw:
            ing_raw["missing_values_tokens"] = _tuple_field(
                ing_raw, "missing_values_tokens", IngestionConfig.missing_values_tokens
            )

        prep_raw = dict(data.get("preprocessing", {}))
        if "log1p_features" in prep_raw:
            prep_raw["log1p_features"] = _tuple_field(prep_raw, "log1p_features", ())

        mon_raw = dict(data.get("monitoring", {}))
        if "expected_protocols" in mon_raw:
            mon_raw["expected_protocols"] = _tuple_field(
                mon_raw, "expected_protocols", MonitoringConfig.expected_protocols
            )

        return cls(
            dataset_profile=str(data.get("dataset_profile", "auto")),
            ingestion=IngestionConfig(**ing_raw),
            label_mapping=LabelMappingConfig(**data.get("label_mapping", {})),
            feature_engineering=FeatureEngineeringConfig(**data.get("feature_engineering", {})),
            preprocessing=PreprocessingConfig(**prep_raw),
            splitting=SplitConfig(**data.get("splitting", {})),
            monitoring=MonitoringConfig(**mon_raw),
            ood=OODConfig(**data.get("ood", {})),
        )

    @classmethod
    def load_json(cls, path: str | Path) -> "PipelineConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
