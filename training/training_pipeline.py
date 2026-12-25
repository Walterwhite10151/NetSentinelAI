"""End-to-end training, tuning, calibration, evaluation, and bundle export pipeline."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from data_pipeline.ood_reference import OODReferenceArtifact
from detection.contracts import ModelValidationMetrics
from detection.model_manager import OODReferenceStats
from detection.schema import (
    CANONICAL_BYTE_SEMANTICS,
    FeatureCompatibilityError,
    build_canonical_feature_definition,
)
from training.artifact_exporter import BundleExportResult, export_model_bundle
from training.config import TrainingPipelineConfig
from training.dataset_loader import PreparedDatasetSplits, load_prepared_splits
from training.evaluator import FullEvaluationReport, evaluate_model_manager
from training.split_manager import LeakageAuditReport, audit_cross_split_leakage
from training.threshold_optimizer import PolicyOptimizationResult, optimize_decision_policy
from training.trainer import ModelSuiteTrainer, TrainedSuiteResult


@dataclass(frozen=True)
class TrainingRunSummary:
    """Complete structured record of an end-to-end training and evaluation run."""

    bundle_export: BundleExportResult
    leakage_audit: LeakageAuditReport
    val_report: FullEvaluationReport
    test_report: FullEvaluationReport
    policy_optimization: PolicyOptimizationResult
    trained_metadata: dict[str, Any]
    total_pipeline_seconds: float
    dataset_source: str
    byte_semantics: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset_source": self.dataset_source,
            "byte_semantics": self.byte_semantics,
            "total_pipeline_seconds": round(self.total_pipeline_seconds, 4),
            "bundle_export": self.bundle_export.to_dict(),
            "leakage_audit": self.leakage_audit.to_dict(),
            "validation_evaluation": self.val_report.to_dict(),
            "test_evaluation": self.test_report.to_dict(),
            "policy_optimization": {
                k: v for k, v in self.policy_optimization.to_dict().items() if k != "threshold_sweep"
            },
            "trained_metadata": self.trained_metadata,
        }


class TrainingPipeline:
    """Coordinates dataset loading, leakage auditing, training, calibration, tuning, test eval & export."""

    def __init__(self, config: TrainingPipelineConfig | None = None) -> None:
        self.config = config or TrainingPipelineConfig()

    def run_from_splits(
        self,
        splits: PreparedDatasetSplits,
        preprocessing_bundle_path: str | Path | None = None,
        external_ood_path: str | Path | None = None,
    ) -> TrainingRunSummary:
        """Execute full training, validation-only tuning, untouched test eval, and export."""
        t0 = time.perf_counter()

        resolved_bs = str(splits.byte_semantics or "unknown").strip()
        if self.config.require_l3_byte_parity and resolved_bs != CANONICAL_BYTE_SEMANTICS:
            raise FeatureCompatibilityError(
                f"TrainingPipeline requires canonical '{CANONICAL_BYTE_SEMANTICS}' byte_semantics "
                f"for live/training parity, got '{resolved_bs}' (dataset_source={splits.dataset_source!r})."
            )
        manifest_fd = (
            dict(splits.manifest["feature_definition"])
            if isinstance(splits.manifest, dict) and isinstance(splits.manifest.get("feature_definition"), dict)
            else None
        )
        feature_def = manifest_fd or build_canonical_feature_definition(
            byte_semantics=resolved_bs,
            feature_source=f"training:{splits.dataset_source}",
        )

        # 1. Cross-split duplicate/leakage audit
        leakage_audit = audit_cross_split_leakage(
            X_train=splits.X_train,
            X_val=splits.X_val,
            X_test=splits.X_test,
        )

        # 2. Train & calibrate 5-model suite strictly on train (tuned on val only)
        trainer = ModelSuiteTrainer(
            training_config=self.config.model_training,
            search_config=self.config.search,
        )
        trained: TrainedSuiteResult = trainer.fit(
            X_train=splits.X_train,
            y_train_labels=splits.y_train.tolist(),
            X_val=splits.X_val,
            y_val_labels=splits.y_val.tolist(),
            bundle_version=self.config.export.bundle_version,
            n_calibration_bins=self.config.evaluation.n_calibration_bins,
        )
        manager = trained.model_manager
        manager.byte_semantics = resolved_bs
        manager.feature_definition = feature_def
        manager.training_provenance.update(
            {
                "dataset_source": splits.dataset_source,
                "byte_semantics": resolved_bs,
                "feature_definition": feature_def,
            }
        )

        # Optional cross-check with Krish's data_pipeline OOD artifact if present
        ood_compat_note = "Fitted via detection.model_manager.OODReferenceStats.fit() on training split."
        if external_ood_path is not None and Path(external_ood_path).is_dir():
            krish_ood = OODReferenceArtifact.load(external_ood_path, verify_checksum=True)
            krish_parsed = OODReferenceStats.from_dict(krish_ood.to_ood_stats_dict())
            d_k, _ = krish_parsed.score(splits.X_val[: min(50, len(splits.X_val))])
            d_m, _ = manager.ood_stats.score(splits.X_val[: min(50, len(splits.X_val))])
            ood_compat_note = (
                f"Verified Krish OODReferenceArtifact compatibility "
                f"(classes={sorted(krish_parsed.class_profiles.keys())}, "
                f"val_median_krish={float(d_k.mean()):.4f}, val_median_model_mgr={float(d_m.mean()):.4f})."
            )

        # 3. Optimize DecisionPolicy strictly on VALIDATION data (test untouched!)
        policy_opt = optimize_decision_policy(
            model_manager=manager,
            X_val=splits.X_val,
            y_val_labels=splits.y_val.tolist(),
            config=self.config.threshold,
        )
        manager.update_decision_policy(policy_opt.policy)

        # 4. Evaluate on validation and UNTOUCHED final test split
        val_report = evaluate_model_manager(
            model_manager=manager,
            X=splits.X_val,
            y_labels=splits.y_val.tolist(),
            split_name="val",
            eval_cfg=self.config.evaluation,
            use_policy_threshold=True,
        )
        test_report = evaluate_model_manager(
            model_manager=manager,
            X=splits.X_test,
            y_labels=splits.y_test.tolist(),
            split_name="test",
            eval_cfg=self.config.evaluation,
            use_policy_threshold=True,
        )

        # Update manifest validation_metrics with final calibrated validation results
        val_metrics_for_manifest: dict[str, ModelValidationMetrics] = {
            "rf_binary": val_report.binary_models["rf_binary"].to_validation_metrics(
                notes=f"Validation split (thr={policy_opt.policy.attack_threshold:.4f}); dataset={splits.dataset_source}."
            ),
            "xgb_binary": val_report.binary_models["xgb_binary"].to_validation_metrics(
                notes=f"Validation split (thr={policy_opt.policy.attack_threshold:.4f}); dataset={splits.dataset_source}."
            ),
            "rf_multiclass": val_report.multiclass_models["rf_multiclass"].to_validation_metrics(
                notes=f"Validation split; dataset={splits.dataset_source}."
            ),
            "xgb_multiclass": val_report.multiclass_models["xgb_multiclass"].to_validation_metrics(
                notes=f"Validation split; dataset={splits.dataset_source}."
            ),
        }
        manager.validation_metrics = val_metrics_for_manifest

        trained_meta = trained.to_metadata_dict()
        trained_meta["dataset_source"] = splits.dataset_source
        trained_meta["byte_semantics"] = resolved_bs
        trained_meta["feature_definition"] = feature_def
        trained_meta["ood_compatibility_note"] = ood_compat_note
        trained_meta["split_audits"] = {k: v.to_dict() for k, v in splits.audits.items()}
        trained_meta["leakage_audit"] = leakage_audit.to_dict()
        trained_meta["pipeline_config"] = self.config.to_dict()

        companion_reports = {
            "training_metadata.json": trained_meta,
            "evaluation_report.json": {
                "validation": val_report.to_dict(),
                "test": test_report.to_dict(),
            },
            "calibration_report.json": {
                k: v.to_dict() for k, v in trained.calibration_results.items()
            },
            "threshold_sweep.json": policy_opt.to_dict(),
            "ood_reference_metadata.json": {
                "dataset_source": splits.dataset_source,
                "byte_semantics": resolved_bs,
                "feature_definition": feature_def,
                "class_counts": trained.ood_class_counts,
                "compatibility_note": ood_compat_note,
            },
        }

        # 5. Export bundle via ModelManager.save_bundle() & verify reload
        sample_n = min(32, len(splits.X_test))
        export_res = export_model_bundle(
            model_manager=manager,
            config=self.config.export,
            companion_reports=companion_reports,
            preprocessing_bundle_path=preprocessing_bundle_path,
            X_verify_sample=splits.X_test[:sample_n],
        )

        # Write compact run summary alongside bundle
        summary = TrainingRunSummary(
            bundle_export=export_res,
            leakage_audit=leakage_audit,
            val_report=val_report,
            test_report=test_report,
            policy_optimization=policy_opt,
            trained_metadata=trained_meta,
            total_pipeline_seconds=time.perf_counter() - t0,
            dataset_source=splits.dataset_source,
            byte_semantics=resolved_bs,
        )
        (Path(export_res.bundle_dir) / "run_summary.json").write_text(
            json.dumps(summary.to_dict(), indent=2), encoding="utf-8"
        )
        return summary

    def run_from_prepared_dir(self, prepared_dir: str | Path) -> TrainingRunSummary:
        """Load Krish's prepared directory and run the complete training & evaluation workflow."""
        prep_root = Path(prepared_dir)
        splits = load_prepared_splits(
            prep_root,
            check_bounds=True,
            max_train_rows=self.config.model_training.max_train_rows,
            max_eval_rows=self.config.model_training.max_eval_rows,
            random_state=self.config.model_training.random_state,
        )
        prep_bundle = prep_root / "preprocessor_bundle.json"
        return self.run_from_splits(
            splits=splits,
            preprocessing_bundle_path=prep_bundle if prep_bundle.is_file() else None,
            external_ood_path=prep_root if (prep_root / "ood_reference_metadata.json").is_file() else None,
        )
