"""NETSENTINEL AI 2.0 — ML Model Training, Calibration & Evaluation Package (Ayush)."""

from training.artifact_exporter import BundleExportResult, export_model_bundle, verify_exported_bundle
from training.calibration import (
    CalibrationResult,
    compute_binary_ece,
    compute_multiclass_ece,
    compute_reliability_bins,
    evaluate_calibration_methods,
    fit_calibrated_classifier,
)
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_loader import (
    DatasetAuditReport,
    PreparedDatasetSplits,
    audit_dataframe_leakage,
    audit_feature_matrix,
    load_external_validation_csv,
    load_prepared_splits,
)
from training.evaluator import (
    BinaryEvaluationMetrics,
    FullEvaluationReport,
    IsolationForestMetrics,
    MulticlassEvaluationMetrics,
    check_provisional_targets,
    evaluate_binary_model,
    evaluate_isolation_forest,
    evaluate_model_manager,
    evaluate_multiclass_model,
    evaluate_with_decision_engine,
)
from training.model_factory import (
    build_base_models,
    build_bounded_search_space,
    compute_balanced_sample_weights,
    encode_multiclass_targets,
)
from training.split_manager import LeakageAuditReport, SplitManager, audit_cross_split_leakage
from training.threshold_optimizer import (
    PolicyOptimizationResult,
    ThresholdOptimizer,
    optimize_decision_policy,
)
from training.trainer import ModelSuiteTrainer, TrainedSuiteResult
from training.training_pipeline import TrainingPipeline, TrainingRunSummary

__all__ = [
    "ArtifactExportConfig",
    "BinaryEvaluationMetrics",
    "BundleExportResult",
    "CalibrationResult",
    "DatasetAuditReport",
    "EvaluationConfig",
    "FullEvaluationReport",
    "IsolationForestMetrics",
    "LeakageAuditReport",
    "ModelSearchConfig",
    "ModelSuiteTrainer",
    "ModelTrainingConfig",
    "MulticlassEvaluationMetrics",
    "PolicyOptimizationResult",
    "PreparedDatasetSplits",
    "SplitManager",
    "ThresholdOptimizationConfig",
    "ThresholdOptimizer",
    "TrainedSuiteResult",
    "TrainingPipeline",
    "TrainingPipelineConfig",
    "TrainingRunSummary",
    "audit_cross_split_leakage",
    "audit_dataframe_leakage",
    "audit_feature_matrix",
    "build_base_models",
    "build_bounded_search_space",
    "check_provisional_targets",
    "compute_balanced_sample_weights",
    "compute_binary_ece",
    "compute_multiclass_ece",
    "compute_reliability_bins",
    "encode_multiclass_targets",
    "evaluate_binary_model",
    "evaluate_calibration_methods",
    "evaluate_isolation_forest",
    "evaluate_model_manager",
    "evaluate_multiclass_model",
    "evaluate_with_decision_engine",
    "export_model_bundle",
    "fit_calibrated_classifier",
    "load_external_validation_csv",
    "load_prepared_splits",
    "optimize_decision_policy",
    "verify_exported_bundle",
]
