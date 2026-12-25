"""CLI for reproducible dataset preparation matching NetSentinel AI 2.0 contracts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from training.dataset_preparer import (
    DatasetPreparationConfig,
    ReproducibleDatasetPreparer,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepare reproducible train/val/test/unknown_ood archives and manifests from CSV or PCAP datasets."
    )
    parser.add_argument("input_path", help="Raw CSV/PCAP file or directory.")
    parser.add_argument("output_dir", help="Target directory for prepared NPZ archives, manifest, and reports.")
    parser.add_argument("--config", type=str, default=None, help="Optional preparation config JSON path.")
    parser.add_argument("--dataset-identity", type=str, default="cic_ids2017")
    parser.add_argument("--profile", type=str, default="auto")
    parser.add_argument("--embargo-rows", type=int, default=5)
    parser.add_argument("--embargo-seconds", type=float, default=0.0)
    parser.add_argument(
        "--contradiction-policy",
        choices=["drop_all", "majority_vote_or_drop"],
        default="drop_all",
    )
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--pcap", action="store_true", help="Treat input_path as a PCAP file for canonical L3 prep.")
    parser.add_argument("--pcap-labels-csv", default=None, help="Companion TrafficLabelling CSV for PCAP 5-tuple labels.")
    parser.add_argument("--pcap-day-label", default=None, help="Uniform label for single-class benign PCAPs (e.g., BENIGN).")
    parser.add_argument("--require-l3-parity", action="store_true", help="Enforce canonical l3_ip_total byte semantics.")
    parser.add_argument("--synthetic-fixture", action="store_true", help="Mark output manifest as synthetic test data.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.config:
        cfg = DatasetPreparationConfig.load_json(args.config)
    else:
        cfg = DatasetPreparationConfig(
            dataset_identity=args.dataset_identity,
            dataset_profile=args.profile,
            embargo_rows=args.embargo_rows,
            embargo_seconds=args.embargo_seconds,
            contradiction_policy=args.contradiction_policy,
            max_rows=args.max_rows,
            require_l3_byte_parity=bool(args.require_l3_parity or args.pcap),
        )

    preparer = ReproducibleDatasetPreparer(cfg)
    in_path = Path(args.input_path)
    if args.pcap or (in_path.is_file() and in_path.suffix.lower() in {".pcap", ".pcapng", ".cap"}):
        artifacts = preparer.prepare_from_pcap(
            pcap_path=in_path,
            output_dir=Path(args.output_dir),
            flow_labels=args.pcap_day_label,
            labels_csv_path=args.pcap_labels_csv,
            is_synthetic_fixture=args.synthetic_fixture,
        )
    else:
        artifacts = preparer.prepare(
            input_paths=in_path,
            output_dir=Path(args.output_dir),
            is_synthetic_fixture=args.synthetic_fixture,
        )
    print(json.dumps(artifacts.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
