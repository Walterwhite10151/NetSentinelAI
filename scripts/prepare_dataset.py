"""CLI to run leak-free dataset preparation for Ayush's training handoff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.config import (
    FeatureEngineeringConfig,
    IngestionConfig,
    LabelMappingConfig,
    PipelineConfig,
    PreprocessingConfig,
    SplitConfig,
)
from data_pipeline.pipeline import DataPipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Prepare training-ready splits, fitted preprocessor bundle, monitoring reference & OOD stats."
    )
    parser.add_argument("input_path", help="Local CSV file or directory containing CSV files.")
    parser.add_argument("output_dir", help="Destination directory for prepared dataset artifacts.")
    parser.add_argument("--config", default=None, help="Optional JSON PipelineConfig file.")
    parser.add_argument("--profile", default="auto", help="Dataset profile or 'auto'.")
    parser.add_argument("--chunk-size", type=int, default=50_000)
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument(
        "--missing-policy",
        choices=("reject", "impute_median", "impute_mean", "impute_zero"),
        default="reject",
    )
    parser.add_argument(
        "--inf-policy",
        choices=("reject", "to_nan_then_handle", "clip_bounds"),
        default="to_nan_then_handle",
    )
    parser.add_argument(
        "--bound-policy",
        choices=("reject", "clip", "flag_only"),
        default="reject",
    )
    parser.add_argument(
        "--scaling",
        choices=("none", "standard", "robust", "minmax"),
        default="none",
    )
    parser.add_argument(
        "--split-strategy",
        choices=("stratified", "time_based", "group_based", "session_aware"),
        default="session_aware",
    )
    parser.add_argument(
        "--unknown-label-policy",
        choices=("mark_unknown", "reject"),
        default="reject",
    )
    parser.add_argument(
        "--unsupported-window-policy",
        choices=("mark_unsupported", "reject", "impute_constant_1"),
        default="mark_unsupported",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--save-csv", action="store_true", help="Also emit train/val/test CSV files alongside .npz.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.config:
        cfg = PipelineConfig.load_json(args.config)
    else:
        cfg = PipelineConfig(
            dataset_profile=args.profile,
            ingestion=IngestionConfig(chunk_size=args.chunk_size, max_rows=args.max_rows),
            label_mapping=LabelMappingConfig(unknown_label_policy=args.unknown_label_policy),
            feature_engineering=FeatureEngineeringConfig(unsupported_window_policy=args.unsupported_window_policy),
            preprocessing=PreprocessingConfig(
                missing_policy=args.missing_policy,
                inf_policy=args.inf_policy,
                bound_violation_policy=args.bound_policy,
                scaling_strategy=args.scaling,
            ),
            splitting=SplitConfig(strategy=args.split_strategy, random_seed=args.seed),
        )

    pipeline = DataPipeline(config=cfg)
    summary = pipeline.prepare_dataset(args.input_path, args.output_dir, save_csv=args.save_csv)
    print(json.dumps(summary.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
