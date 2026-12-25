"""CLI to validate canonical datasets (.npz or .csv) and check distribution drift."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.data_validation import validate_canonical_matrix
from data_pipeline.distribution_monitor import DataQualityMonitor, ReferenceDistribution
from data_pipeline._schema_bridge import CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION
from training.dataset_validator import (
    validate_csv_dataset_source,
    validate_pcap_csv_label_compatibility,
    validate_pcap_dataset_source,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a canonical .npz/.csv, raw CIC CSV, or PCAP dataset against schema v2.0.0."
    )
    parser.add_argument("input_path", help="Path to a .npz, raw/canonical .csv file/dir, or .pcap file/dir.")
    parser.add_argument(
        "--mode",
        choices=("auto", "canonical", "raw_csv", "pcap"),
        default="auto",
        help="Validation mode (auto inspects extension/directory contents).",
    )
    parser.add_argument("--dataset-id", default=None, help="Optional CIC catalog dataset_id for completeness checks.")
    parser.add_argument("--profile", default="auto", help="Dataset profile for raw CSV mode.")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional row/packet cap for validation.")
    parser.add_argument("--compare-csv", default=None, help="Optional companion TrafficLabelling CSV to test PCAP label matching.")
    parser.add_argument("--reference", default=None, help="Optional reference_distribution.json for drift monitoring.")
    parser.add_argument("--output-json", default=None, help="Optional path to save JSON diagnostics.")
    return parser


def _load_matrix(path: Path) -> tuple[np.ndarray, list[str], list[str] | None]:
    if path.suffix.lower() == ".npz":
        data = np.load(path, allow_pickle=False)
        X = np.asarray(data["X"], dtype=np.float64)
        names = [str(n) for n in data["feature_names"].tolist()] if "feature_names" in data else list(CANONICAL_FEATURE_NAMES)
        if "schema_version" in data and str(data["schema_version"][0]) != SCHEMA_VERSION:
            raise ValueError(f"Schema version mismatch in {path.name}.")
        if "schema_hash" in data and str(data["schema_hash"][0]) != CANONICAL_SCHEMA_HASH:
            raise ValueError(f"Schema hash mismatch in {path.name}.")
        return X, names, None

    df = pd.read_csv(path)
    protos = df["protocol"].astype(str).tolist() if "protocol" in df.columns else None
    feature_cols = [c for c in CANONICAL_FEATURE_NAMES if c in df.columns]
    X = df.loc[:, feature_cols].to_numpy(dtype=np.float64) if feature_cols else np.empty((len(df), 0))
    return X, list(df.columns), protos


def _detect_mode(path: Path, explicit_mode: str) -> str:
    if explicit_mode != "auto":
        return explicit_mode
    if path.is_file():
        suf = path.suffix.lower()
        if suf == ".npz":
            return "canonical"
        if suf in {".pcap", ".pcapng", ".cap"}:
            return "pcap"
        header_df = pd.read_csv(path, nrows=0)
        if all(col in header_df.columns for col in CANONICAL_FEATURE_NAMES):
            return "canonical"
        return "raw_csv"
    if path.is_dir():
        has_pcaps = any(p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".cap"} for p in path.rglob("*"))
        has_csvs = any(p.is_file() and p.suffix.lower() == ".csv" for p in path.rglob("*"))
        if has_pcaps and not has_csvs:
            return "pcap"
        return "raw_csv"
    return "canonical"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    path = Path(args.input_path)
    mode = _detect_mode(path, args.mode)

    if mode == "raw_csv":
        rep = validate_csv_dataset_source(
            path,
            dataset_profile=args.profile,
            dataset_id=args.dataset_id,
            max_rows=args.max_rows,
        )
        payload: dict[str, object] = rep.to_dict()
        ok = rep.is_readable and not rep.errors
    elif mode == "pcap":
        rep = validate_pcap_dataset_source(
            path,
            dataset_id=args.dataset_id,
            max_packets_per_file=args.max_rows,
        )
        payload = rep.to_dict()
        if args.compare_csv:
            prof = "cic_ids2017_traffic_labelling" if args.profile == "auto" else args.profile
            payload["label_compatibility"] = validate_pcap_csv_label_compatibility(
                pcap_path=path,
                csv_path=args.compare_csv,
                dataset_profile=prof,
                max_packets=args.max_rows,
            )
        ok = rep.is_readable and not rep.errors
    else:
        X, names, protos = _load_matrix(path)
        val_report = validate_canonical_matrix(X, feature_names=names, check_structural=True)
        payload = {"validation_report": val_report.to_dict()}

        if args.reference:
            ref = ReferenceDistribution.load(args.reference)
            monitor = DataQualityMonitor()
            mon_report = monitor.evaluate(X, ref, protocols=protos, feature_names=names)
            payload["monitoring_report"] = mon_report.to_dict()
        ok = val_report.is_valid

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote validation report to {out_path}")
    else:
        print(rendered)

    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
