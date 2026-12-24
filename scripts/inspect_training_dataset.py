"""CLI to audit a dataset or prepared .npz split for training readiness and feature compatibility."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.config import FeatureEngineeringConfig, IngestionConfig
from data_pipeline.feature_engineering import FeatureEngineer
from data_pipeline.ingestion import CSVIngestionEngine
from data_pipeline.label_mapping import LabelNormalizer
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES
from training.dataset_loader import audit_dataframe_leakage, load_prepared_splits


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect a raw CSV directory or prepared .npz split directory for ML training readiness."
    )
    parser.add_argument("input_path", help="Raw CSV path/dir OR prepared dataset dir (with train.npz).")
    parser.add_argument("--profile", default="auto", help="Dataset profile name or 'auto' (for raw CSVs).")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional row cap for quick sampling.")
    parser.add_argument("--chunk-size", type=int, default=50_000)
    parser.add_argument("--output-json", default=None, help="Optional output path for JSON report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.input_path)

    if target.is_dir() and (target / "train.npz").is_file() and (target / "dataset_manifest.json").is_file():
        splits = load_prepared_splits(target, check_bounds=True)
        payload: dict[str, object] = {
            "mode": "prepared_npz_splits",
            "source_dir": splits.source_dir,
            "dataset_source": splits.dataset_source,
            "byte_semantics": splits.byte_semantics,
            "schema_version": splits.schema_version,
            "schema_hash": splits.schema_hash,
            "canonical_feature_count": len(CANONICAL_FEATURE_NAMES),
            "canonical_classes": list(CANONICAL_CLASSES),
            "audits": {k: v.to_dict() for k, v in splits.audits.items()},
        }
    else:
        ing_cfg = IngestionConfig(chunk_size=args.chunk_size, max_rows=args.max_rows, drop_duplicates=True)
        ingester = CSVIngestionEngine(dataset_profile=args.profile, config=ing_cfg)
        df_raw, ing_report, spec = ingester.ingest(target)

        lbl_report_dict = None
        feat_report_dict = None
        if not df_raw.empty:
            raw_labels = (
                df_raw["original_label"].tolist()
                if "original_label" in df_raw.columns
                else df_raw["label"].tolist()
            )
            norm = LabelNormalizer(dataset_profile=spec.name)
            _, _, lbl_report = norm.normalize_sequence(raw_labels)
            lbl_report_dict = lbl_report.to_dict()

            fe = FeatureEngineer(config=FeatureEngineeringConfig(unsupported_window_policy="mark_unsupported"))
            _, feat_report = fe.transform_dataset_frame(df_raw, spec)
            feat_report_dict = feat_report.to_dict()

        payload = {
            "mode": "raw_csv",
            "dataset_source": spec.name,
            "display_name": spec.display_name,
            "byte_semantics": spec.byte_semantics,
            "unsupported_features": list(spec.unsupported_features),
            "leakage_flagged_columns": audit_dataframe_leakage(list(df_raw.columns)),
            "ingestion_report": ing_report.to_dict(),
            "label_report": lbl_report_dict,
            "feature_engineering_report": feat_report_dict,
        }

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote training dataset audit to {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
