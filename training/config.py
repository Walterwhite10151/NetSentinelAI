"""Configuration dataclasses for NetSentinel AI 2.0 ML training, optimization, and export."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

CalibrationMethod = Literal["sigmoid", "isotonic", "none"]
ThresholdObjective = Literal["f1_with_max_fpr", "recall_with_max_fpr", "f_beta_with_max_fpr"]


@dataclass(frozen=True)
class ModelTrainingConfig:
    """Resource-conscious hyperparameters for the 5-model detection suite."""

    random_state: int = 42
    n_jobs: int = 2

    # Random Forest (binary & multiclass)
    rf_n_estimators: int = 160
    rf_max_depth: int | None = 18
    rf_min_samples_leaf: int = 2
    rf_min_samples_split: int = 4
    rf_max_features: str | float = "sqrt"
    rf_class_weight: str | None = "balanced_subsample"

    # XGBoost (binary & multiclass)
    xgb_n_estimators: int = 180
    xgb_max_depth: int = 6
    xgb_learning_rate: float = 0.07
    xgb_subsample: float = 0.85
    xgb_colsample_bytree: float = 0.85
    xgb_min_child_weight: float = 2.0
    xgb_reg_alpha: float = 0.1
    xgb_reg_lambda: float = 1.5
    xgb_use_class_weight: bool = True

    # Calibration
    calibration_method: CalibrationMethod = "sigmoid"
    calibration_cv: int = 3
    compare_calibration_methods: bool = True

    # Isolation Forest (trained strictly on NORMAL training flows)
    iso_n_estimators: int = 150
    iso_contamination: float = 0.02
    iso_max_samples: int | str = "auto"

    # Optional bounded cap per class during training (None = use all rows)
    max_train_rows: int | None = None
    max_eval_rows: int | None = None

    def __post_init__(self) -> None:
        if self.n_jobs < 1:
            raise ValueError("n_jobs must be >= 1.")
        if self.rf_n_estimators < 10 or self.xgb_n_estimators < 10:
            raise ValueError("n_estimators must be >= 10.")
        if self.calibration_cv < 2:
            raise ValueError("calibration_cv must be >= 2.")
        if not (0.0 < self.iso_contamination < 0.5):
            raise ValueError("iso_contamination must be strictly between 0 and 0.5.")


@dataclass(frozen=True)
class ModelSearchConfig:
    """Bounded, reproducible hyperparameter optimization configuration."""

    enabled: bool = True
    max_candidates_per_model: int = 6
    min_improvement_delta: float = 0.001
    rf_n_estimators_options: tuple[int, ...] = (120, 200)
    rf_max_depth_options: tuple[int | None, ...] = (14, 20, None)
    rf_min_samples_leaf_options: tuple[int, ...] = (1, 2, 4)
    xgb_n_estimators_options: tuple[int, ...] = (120, 220)
    xgb_max_depth_options: tuple[int, ...] = (4, 6, 8)
    xgb_learning_rate_options: tuple[float, ...] = (0.05, 0.08, 0.12)
    xgb_min_child_weight_options: tuple[float, ...] = (1.0, 3.0)


@dataclass(frozen=True)
class ThresholdOptimizationConfig:
    """Validation-only operational objectives for DecisionPolicy optimization."""

    objective: ThresholdObjective = "recall_with_max_fpr"
    target_max_fpr: float = 0.02
    f_beta: float = 0.5
    threshold_grid_min: float = 0.10
    threshold_grid_max: float = 0.95
    threshold_grid_step: float = 0.01
    review_margin_below_attack: float = 0.25
    min_review_threshold: float = 0.15
    anomaly_benign_quantile: float = 0.98
    ood_in_dist_quantile: float = 0.99
    extreme_ood_multiplier: float = 1.75
    min_category_confidence: float = 0.45
    max_binary_disagreement: float = 0.35
    max_multiclass_jsd: float = 0.30
    max_multiclass_entropy: float = 0.75
    min_multiclass_margin: float = 0.10

    def __post_init__(self) -> None:
        if not (0.0 < self.target_max_fpr < 1.0):
            raise ValueError("target_max_fpr must be strictly in (0, 1).")
        if not (0.0 < self.threshold_grid_min < self.threshold_grid_max < 1.0):
            raise ValueError("Threshold grid bounds must satisfy 0 < min < max < 1.")
        if self.threshold_grid_step <= 0.0:
            raise ValueError("threshold_grid_step must be > 0.")


@dataclass(frozen=True)
class EvaluationConfig:
    """Settings for evaluation metrics, calibration diagnostics, and provisional targets."""

    n_calibration_bins: int = 10
    default_binary_threshold: float = 0.50
    target_binary_precision: float = 0.95
    target_binary_fpr: float = 0.02
    target_binary_recall: float = 0.90
    target_multiclass_macro_f1: float = 0.90
    run_decision_engine_eval: bool = True
    max_decision_engine_eval_rows: int = 5_000


@dataclass(frozen=True)
class ArtifactExportConfig:
    """Versioning and safety settings for ModelManager bundle export."""

    output_root: str = "models/v2"
    candidate_name: str = "candidate_001"
    bundle_version: str = "2.0.0-candidate-001"
    allow_overwrite: bool = False
    verify_reload: bool = True
    verify_checksums: bool = True


@dataclass(frozen=True)
class TrainingPipelineConfig:
    """Top-level configuration aggregating all training, tuning, and export settings."""

    model_training: ModelTrainingConfig = field(default_factory=ModelTrainingConfig)
    search: ModelSearchConfig = field(default_factory=ModelSearchConfig)
    threshold: ThresholdOptimizationConfig = field(default_factory=ThresholdOptimizationConfig)
    evaluation: EvaluationConfig = field(default_factory=EvaluationConfig)
    export: ArtifactExportConfig = field(default_factory=ArtifactExportConfig)
    require_l3_byte_parity: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save_json(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TrainingPipelineConfig":
        search_raw = dict(data.get("search", {}))
        for tuple_key in (
            "rf_n_estimators_options",
            "rf_max_depth_options",
            "rf_min_samples_leaf_options",
            "xgb_n_estimators_options",
            "xgb_max_depth_options",
            "xgb_learning_rate_options",
            "xgb_min_child_weight_options",
        ):
            if tuple_key in search_raw and isinstance(search_raw[tuple_key], list):
                search_raw[tuple_key] = tuple(search_raw[tuple_key])

        return cls(
            model_training=ModelTrainingConfig(**data.get("model_training", {})),
            search=ModelSearchConfig(**search_raw),
            threshold=ThresholdOptimizationConfig(**data.get("threshold", {})),
            evaluation=EvaluationConfig(**data.get("evaluation", {})),
            export=ArtifactExportConfig(**data.get("export", {})),
            require_l3_byte_parity=bool(data.get("require_l3_byte_parity", False)),
        )

    @classmethod
    def load_json(cls, path: str | Path) -> "TrainingPipelineConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
