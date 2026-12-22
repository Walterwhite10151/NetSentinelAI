"""CLI to inspect a local NIDS CSV dataset without modifying source files."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.config import IngestionConfig
from data_pipeline.ingestion import CSVIngestionEngine
from data_pipeline.label_mapping import LabelNormalizer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect a local network-flow CSV file or directory (chunked, read-only)."
    )
    parser.add_argument("input_path", help="Path to a CSV file or directory containing CSV files.")
    parser.add_argument("--profile", default="auto", help="Dataset profile name or 'auto'.")
    parser.add_argument("--chunk-size", type=int, default=50_000, help="CSV chunk size.")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional row limit for quick sampling.")
    parser.add_argument("--output-json", default=None, help="Optional path to write JSON report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = IngestionConfig(chunk_size=args.chunk_size, max_rows=args.max_rows)
    ingester = CSVIngestionEngine(dataset_profile=args.profile, config=cfg)
    df, ing_report, spec = ingester.ingest(args.input_path)

    payload: dict[str, object] = {
        "dataset_profile": spec.name,
        "display_name": spec.display_name,
        "byte_semantics": spec.byte_semantics,
        "ingestion_report": ing_report.to_dict(),
    }

    if not df.empty and ("original_label" in df.columns or "label" in df.columns):
        raw_labels = df["original_label"].tolist() if "original_label" in df.columns else df["label"].tolist()
        normalizer = LabelNormalizer(dataset_profile=spec.name)
        _, _, lbl_report = normalizer.normalize_sequence(raw_labels)
        payload["label_report"] = lbl_report.to_dict()

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote inspection report to {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
