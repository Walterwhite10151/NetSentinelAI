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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a canonical .npz/.csv dataset against schema v2.0.0 and optional reference stats."
    )
    parser.add_argument("input_path", help="Path to a .npz or .csv canonical dataset.")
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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    path = Path(args.input_path)
    X, names, protos = _load_matrix(path)

    val_report = validate_canonical_matrix(X, feature_names=names, check_structural=True)
    payload: dict[str, object] = {"validation_report": val_report.to_dict()}

    if args.reference:
        ref = ReferenceDistribution.load(args.reference)
        monitor = DataQualityMonitor()
        mon_report = monitor.evaluate(X, ref, protocols=protos, feature_names=names)
        payload["monitoring_report"] = mon_report.to_dict()

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote validation report to {out_path}")
    else:
        print(rendered)

    return 0 if val_report.is_valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
