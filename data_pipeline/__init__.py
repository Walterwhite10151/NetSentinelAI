"""NETSENTINEL AI 2.0 — Dataset Engineering, Feature Engineering & Preprocessing Package (Krish)."""

from data_pipeline.config import (
    FeatureEngineeringConfig,
    IngestionConfig,
    LabelMappingConfig,
    MonitoringConfig,
    OODConfig,
    PipelineConfig,
    PreprocessingConfig,
    SplitConfig,
)
from data_pipeline.data_validation import (
    DataValidationReport,
    check_structural_consistency,
    validate_canonical_matrix,
)
from data_pipeline.dataset_registry import (
    DATASET_REGISTRY,
    DatasetSpec,
    detect_dataset_profile,
    map_columns_to_canonical_raw,
    normalize_column_name,
    resolve_dataset_spec,
)
from data_pipeline.dataset_splitting import DatasetSplitter, SplitResult
from data_pipeline.distribution_monitor import (
    SHIFT_NON_ATTACK_DISCLAIMER,
    DataQualityMonitor,
    FeatureDriftDiagnostic,
    FeatureReferenceProfile,
    MonitoringReport,
    ReferenceDistribution,
)
from data_pipeline.feature_engineering import (
    FeatureEngineer,
    FeatureEngineeringReport,
    RollingDstPortWindow,
    compute_down_up_byte_ratio,
    compute_rates,
    dst_port_to_bucket,
    extract_raw_flows_from_pcap,
    normalize_protocol_name,
    protocol_to_flags,
    raw_flow_to_canonical_dict,
    timestamps_to_epoch_seconds,
)
from data_pipeline.ingestion import CSVIngestionEngine, IngestionReport
from data_pipeline.label_mapping import (
    DEFAULT_LABEL_MAPS,
    INVALID_LABEL,
    UNKNOWN_LABEL,
    LabelDistributionReport,
    LabelNormalizer,
    normalize_raw_label_key,
)
from data_pipeline.ood_reference import (
    OOD_NON_ATTACK_DISCLAIMER,
    OODReferenceArtifact,
    RobustOODProfile,
    build_ood_reference,
)
from data_pipeline.pipeline import DataPipeline, PreparationSummary
from data_pipeline.preprocessing import FlowPreprocessor, PreprocessingBatchReport

__all__ = [
    "CSVIngestionEngine",
    "DATASET_REGISTRY",
    "DEFAULT_LABEL_MAPS",
    "DataPipeline",
    "DataQualityMonitor",
    "DataValidationReport",
    "DatasetSpec",
    "DatasetSplitter",
    "FeatureDriftDiagnostic",
    "FeatureEngineer",
    "FeatureEngineeringConfig",
    "FeatureEngineeringReport",
    "FeatureReferenceProfile",
    "FlowPreprocessor",
    "INVALID_LABEL",
    "IngestionConfig",
    "IngestionReport",
    "LabelDistributionReport",
    "LabelMappingConfig",
    "LabelNormalizer",
    "MonitoringConfig",
    "MonitoringReport",
    "OODConfig",
    "OODReferenceArtifact",
    "OOD_NON_ATTACK_DISCLAIMER",
    "PipelineConfig",
    "PreparationSummary",
    "PreprocessingBatchReport",
    "PreprocessingConfig",
    "ReferenceDistribution",
    "RobustOODProfile",
    "RollingDstPortWindow",
    "SHIFT_NON_ATTACK_DISCLAIMER",
    "SplitConfig",
    "SplitResult",
    "UNKNOWN_LABEL",
    "build_ood_reference",
    "check_structural_consistency",
    "compute_down_up_byte_ratio",
    "compute_rates",
    "detect_dataset_profile",
    "dst_port_to_bucket",
    "extract_raw_flows_from_pcap",
    "map_columns_to_canonical_raw",
    "normalize_column_name",
    "normalize_protocol_name",
    "normalize_raw_label_key",
    "protocol_to_flags",
    "raw_flow_to_canonical_dict",
    "resolve_dataset_spec",
    "timestamps_to_epoch_seconds",
    "validate_canonical_matrix",
]
