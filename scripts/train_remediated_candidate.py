"""Reproducible M17/Round-1 training script for remediated candidate bundles.

Uses ONLY train and validation splits for fitting, bounded hyperparameter
selection, multi-fold CV probability calibration across all 4 supervised slots,
and FPR-constrained DecisionPolicy optimization. The test split is evaluated
strictly once after all model weights, calibrators, and thresholds are frozen.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.contracts import ModelValidationMetrics
from detection.model_manager import ModelManager
from training.artifact_exporter import export_model_bundle
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_loader import load_prepared_splits
from training.split_manager import audit_cross_split_leakage
from training.evaluator import evaluate_model_manager
from training.threshold_optimizer import optimize_decision_policy
from training.trainer import ModelSuiteTrainer


def train_remediated_candidate(
    *,
    prepared_dir: str | Path,
    output_root: str | Path,
    candidate_name: str = "candidate_006_cse2018_l3_cal",
    bundle_version: str = "2.0.0-cse2018-l3-cal-006",
    target_max_fpr: float = 0.01,
    allow_overwrite: bool = False,
) -> dict:
    """Train, calibrate, threshold-tune on val, evaluate on untouched test, and export."""
    prep_path = Path(prepared_dir)
    splits = load_prepared_splits(prep_path, check_bounds=True)

    cfg = TrainingPipelineConfig(
        require_l3_byte_parity=True,
        model_training=ModelTrainingConfig(
            random_state=42,
            n_jobs=2,
            rf_n_estimators=160,
            rf_max_depth=18,
            rf_min_samples_leaf=2,
            xgb_n_estimators=180,
            xgb_max_depth=6,
            xgb_learning_rate=0.07,
            calibration_method="sigmoid",
            calibration_cv=3,
            compare_calibration_methods=True,
            iso_n_estimators=150,
            iso_contamination=0.02,
        ),
        search=ModelSearchConfig(enabled=True, max_candidates_per_model=4),
        threshold=ThresholdOptimizationConfig(
            objective="f_beta_with_max_fpr",
            target_max_fpr=float(target_max_fpr),
            f_beta=0.5,
            threshold_grid_min=0.25,
            threshold_grid_max=0.95,
            threshold_grid_step=0.01,
        ),
        evaluation=EvaluationConfig(run_decision_engine_eval=True, n_calibration_bins=10),
        export=ArtifactExportConfig(
            output_root=str(output_root),
            candidate_name=candidate_name,
            bundle_version=bundle_version,
            verify_reload=True,
            allow_overwrite=allow_overwrite,
        ),
    )

    leakage_audit = audit_cross_split_leakage(splits.X_train, splits.X_val, splits.X_test)
    trainer = ModelSuiteTrainer(training_config=cfg.model_training, search_config=cfg.search)
    trained = trainer.fit(
        X_train=splits.X_train,
        y_train_labels=splits.y_train.tolist(),
        X_val=splits.X_val,
        y_val_labels=splits.y_val.tolist(),
        bundle_version=bundle_version,
        n_calibration_bins=cfg.evaluation.n_calibration_bins,
    )

    manager = trained.model_manager
    manager.byte_semantics = splits.byte_semantics
    manager.feature_definition = dict(splits.manifest.get("feature_definition", {}))
    manager.training_provenance.update(
        {
            "dataset_source": splits.dataset_source,
            "byte_semantics": splits.byte_semantics,
            "feature_definition": manager.feature_definition,
            "split_strategy": splits.manifest.get("split_strategy", "unknown"),
            "dos_training_covered": True,
            "host_disjoint_validated": False,
            "trained_metadata": trained.to_metadata_dict(),
            "calibration_results": {k: v.to_dict() for k, v in trained.calibration_results.items()},
        }
    )

    policy_opt = optimize_decision_policy(
        model_manager=manager,
        X_val=splits.X_val,
        y_val_labels=splits.y_val.tolist(),
        config=cfg.threshold,
    )
    val_policy = policy_opt.policy.model_copy(
        update={
            "policy_version": "2.0.0-val-cal-006",
            "ood_override_min_binary_prob": 0.70,
            "uncalibrated_estimator_guard": True,
        }
    )
    manager.update_decision_policy(val_policy)

    val_report = evaluate_model_manager(
        model_manager=manager,
        X=splits.X_val,
        y_labels=splits.y_val.tolist(),
        split_name="val",
        eval_cfg=cfg.evaluation,
        use_policy_threshold=True,
    )
    test_report = evaluate_model_manager(
        model_manager=manager,
        X=splits.X_test,
        y_labels=splits.y_test.tolist(),
        split_name="test",
        eval_cfg=cfg.evaluation,
        use_policy_threshold=True,
    )

    manager.validation_metrics = {
        "rf_binary": val_report.binary_models["rf_binary"].to_validation_metrics(
            notes=f"Validation split (thr={val_policy.attack_threshold:.4f}); dataset={splits.dataset_source}."
        ),
        "xgb_binary": val_report.binary_models["xgb_binary"].to_validation_metrics(
            notes=f"Validation split (thr={val_policy.attack_threshold:.4f}); dataset={splits.dataset_source}."
        ),
        "rf_multiclass": val_report.multiclass_models["rf_multiclass"].to_validation_metrics(
            notes=f"Validation split; dataset={splits.dataset_source}."
        ),
        "xgb_multiclass": val_report.multiclass_models["xgb_multiclass"].to_validation_metrics(
            notes=f"Validation split; dataset={splits.dataset_source}."
        ),
    }

    trained_meta = trained.to_metadata_dict()
    trained_meta["dataset_source"] = splits.dataset_source
    trained_meta["byte_semantics"] = splits.byte_semantics
    trained_meta["split_audits"] = {k: v.to_dict() for k, v in splits.audits.items()}
    trained_meta["leakage_audit"] = leakage_audit.to_dict()
    trained_meta["pipeline_config"] = cfg.to_dict()

    prep_bundle = prep_path / "preprocessor_bundle.json"
    export_res = export_model_bundle(
        model_manager=manager,
        config=cfg.export,
        companion_reports={
            "training_metadata.json": trained_meta,
            "evaluation_report.json": {
                "validation": val_report.to_dict(),
                "test": test_report.to_dict(),
            },
            "calibration_report.json": {k: v.to_dict() for k, v in trained.calibration_results.items()},
            "threshold_sweep.json": policy_opt.to_dict(),
        },
        preprocessing_bundle_path=prep_bundle if prep_bundle.is_file() else None,
        X_verify_sample=splits.X_test[: min(32, len(splits.X_test))],
    )

    # Confirm reload & strict calibration provenance
    reloaded = ModelManager.load_bundle(
        export_res.bundle_dir,
        verify_checksums=True,
        strict_feature_parity=True,
    )
    meta = reloaded.get_bundle_metadata()
    return {
        "bundle_dir": export_res.bundle_dir,
        "bundle_version": export_res.bundle_version,
        "total_size_mb": export_res.total_size_mb,
        "reload_verified": export_res.reload_verified,
        "calibration_status": meta.calibration_status,
        "decision_policy": meta.decision_policy,
        "val_binary_eval": {
            "xgb": val_report.binary_models["xgb_binary"].to_dict(),
            "rf": val_report.binary_models["rf_binary"].to_dict(),
        },
        "test_binary_eval": {
            "xgb": test_report.binary_models["xgb_binary"].to_dict(),
            "rf": test_report.binary_models["rf_binary"].to_dict(),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train remediated calibrated NetSentinel AI candidate bundle.")
    parser.add_argument("--prepared-dir", required=True, help="Directory with train.npz, val.npz, test.npz, dataset_manifest.json.")
    parser.add_argument("--output-root", required=True, help="Destination models root directory.")
    parser.add_argument("--candidate-name", default="candidate_006_cse2018_l3_cal", help="Target folder name.")
    parser.add_argument("--bundle-version", default="2.0.0-cse2018-l3-cal-006", help="Bundle version string.")
    parser.add_argument("--target-max-fpr", type=float, default=0.01, help="Validation max FPR constraint.")
    parser.add_argument("--allow-overwrite", action="store_true", help="Allow overwriting an existing bundle directory.")
    args = parser.parse_args(argv)

    summary = train_remediated_candidate(
        prepared_dir=args.prepared_dir,
        output_root=args.output_root,
        candidate_name=args.candidate_name,
        bundle_version=args.bundle_version,
        target_max_fpr=args.target_max_fpr,
        allow_overwrite=args.allow_overwrite,
    )
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
