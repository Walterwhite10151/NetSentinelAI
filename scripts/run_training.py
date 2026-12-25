"""CLI to train, tune, calibrate, evaluate, and export the NetSentinel AI 2.0 5-model bundle."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.training_pipeline import TrainingPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run end-to-end training, calibration, validation threshold tuning & ModelManager export."
    )
    parser.add_argument("prepared_dir", help="Directory containing train.npz, val.npz, test.npz & dataset_manifest.json.")
    parser.add_argument("--config", default=None, help="Optional JSON TrainingPipelineConfig.")
    parser.add_argument("--output-root", default="models/v2")
    parser.add_argument("--candidate-name", default="candidate_001")
    parser.add_argument("--bundle-version", default="2.0.0-candidate-001")
    parser.add_argument("--allow-overwrite", action="store_true")
    parser.add_argument("--n-jobs", type=int, default=2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-search", action="store_true", help="Skip bounded hyperparameter search.")
    parser.add_argument("--max-candidates", type=int, default=6)
    parser.add_argument("--rf-estimators", type=int, default=160)
    parser.add_argument("--xgb-estimators", type=int, default=180)
    parser.add_argument("--calibration-cv", type=int, default=3)
    parser.add_argument("--target-max-fpr", type=float, default=0.02)
    parser.add_argument("--max-train-rows", type=int, default=None)
    parser.add_argument("--max-eval-rows", type=int, default=None)
    parser.add_argument("--require-l3-parity", action="store_true", help="Require canonical l3_ip_total prepared splits.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.config:
        cfg = TrainingPipelineConfig.load_json(args.config)
        if args.require_l3_parity:
            cfg = replace(cfg, require_l3_byte_parity=True)
    else:
        cfg = TrainingPipelineConfig(
            model_training=ModelTrainingConfig(
                random_state=args.seed,
                n_jobs=args.n_jobs,
                rf_n_estimators=args.rf_estimators,
                xgb_n_estimators=args.xgb_estimators,
                calibration_cv=args.calibration_cv,
                max_train_rows=args.max_train_rows,
                max_eval_rows=args.max_eval_rows,
            ),
            search=ModelSearchConfig(
                enabled=not args.no_search,
                max_candidates_per_model=args.max_candidates,
            ),
            threshold=ThresholdOptimizationConfig(
                target_max_fpr=args.target_max_fpr,
            ),
            evaluation=EvaluationConfig(),
            export=ArtifactExportConfig(
                output_root=args.output_root,
                candidate_name=args.candidate_name,
                bundle_version=args.bundle_version,
                allow_overwrite=args.allow_overwrite,
            ),
            require_l3_byte_parity=bool(args.require_l3_parity),
        )

    pipeline = TrainingPipeline(config=cfg)
    summary = pipeline.run_from_prepared_dir(args.prepared_dir)
    print(json.dumps(summary.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
