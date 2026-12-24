"""CLI to evaluate a saved ModelManager bundle on held-out .npz splits or external CSV datasets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.model_manager import ModelManager
from detection.schema import CANONICAL_CLASSES, validate_feature_matrix
from training.config import EvaluationConfig
from training.dataset_loader import load_external_validation_csv
from training.evaluator import evaluate_model_manager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate an exported ModelManager bundle on an .npz split or external CSV dataset."
    )
    parser.add_argument("bundle_dir", help="Path to saved ModelManager bundle directory.")
    parser.add_argument("dataset_path", help="Path to .npz archive OR external CSV file/dir.")
    parser.add_argument("--split-name", default="external_eval")
    parser.add_argument("--profile", default="auto", help="Dataset profile for CSV inputs.")
    parser.add_argument(
        "--preprocessor",
        default=None,
        help="Path to train-fitted preprocessor_bundle.json (required for external CSVs).",
    )
    parser.add_argument(
        "--unsupported-window-policy",
        choices=("mark_unsupported", "reject", "impute_constant_1"),
        default="mark_unsupported",
    )
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--no-decision-engine", action="store_true")
    parser.add_argument("--output-json", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    manager = ModelManager.load_bundle(args.bundle_dir, verify_checksums=True)
    ds_path = Path(args.dataset_path)
    meta: dict[str, object] = {"bundle_dir": str(args.bundle_dir), "dataset_path": str(ds_path)}

    if ds_path.suffix.lower() == ".npz":
        with np.load(ds_path, allow_pickle=False) as archive:
            X = validate_feature_matrix(np.asarray(archive["X"], dtype=np.float64), check_bounds=False)
            y = np.asarray([str(lbl) for lbl in archive["y_label"].tolist()], dtype=str)
        if args.max_rows is not None and len(y) > args.max_rows:
            rng = np.random.default_rng(42)
            idx = np.sort(rng.choice(len(y), size=args.max_rows, replace=False))
            X, y = X[idx], y[idx]
        valid_mask = np.isin(y, CANONICAL_CLASSES)
        if not np.all(valid_mask):
            meta["excluded_non_canonical_rows"] = int(np.sum(~valid_mask))
            X, y = X[valid_mask], y[valid_mask]
    else:
        prep_path = args.preprocessor or str(Path(args.bundle_dir) / "preprocessing_metadata.json")
        if not Path(prep_path).is_file():
            raise FileNotFoundError(
                f"External CSV evaluation requires --preprocessor pointing to a train-fitted preprocessor bundle (tried {prep_path})."
            )
        X, y, _, ext_report = load_external_validation_csv(
            input_paths=ds_path,
            preprocessor_bundle_path=prep_path,
            dataset_profile=args.profile,
            unsupported_window_policy=args.unsupported_window_policy,
            max_rows=args.max_rows,
            unknown_label_policy="reject",
        )
        meta["external_dataset_report"] = ext_report

    eval_cfg = EvaluationConfig(run_decision_engine_eval=not args.no_decision_engine)
    report = evaluate_model_manager(
        model_manager=manager,
        X=X,
        y_labels=y.tolist(),
        split_name=args.split_name,
        eval_cfg=eval_cfg,
        use_policy_threshold=True,
    )
    payload = {**meta, "evaluation": report.to_dict()}
    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote evaluation report to {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
