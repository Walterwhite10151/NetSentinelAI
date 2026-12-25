"""CLI to initialize, inspect, ingest, and checksum-verify official CIC datasets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from training.dataset_provisioning import (
    PROVISIONING_CATALOG,
    check_storage_and_memory_budget,
    init_provisioning_layout,
    inspect_all_cic_datasets,
    inspect_dataset_provisioning,
    probe_official_dataset_sources,
    provision_from_local_sources,
    validate_requested_dataset_id,
    write_checksum_manifest,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Provision, inspect, and checksum-verify CIC-IDS2017 / CSE-CIC-IDS2018 datasets outside Git."
    )
    parser.add_argument("--datasets-root", default="datasets", help="Local gitignored dataset root directory.")
    parser.add_argument(
        "--dataset",
        default=None,
        help=f"Specific dataset_id ({', '.join(sorted(PROVISIONING_CATALOG.keys()))}).",
    )
    parser.add_argument("--init-layout", action="store_true", help="Create gitignored datasets/ folders & README.")
    parser.add_argument("--status", action="store_true", help="Inspect completeness and checksums for CIC datasets.")
    parser.add_argument(
        "--ingest-local",
        nargs="+",
        default=None,
        help="Copy/extract downloaded local ZIP, CSV, or PCAP files into datasets/<dataset_id>.",
    )
    parser.add_argument("--write-checksums", action="store_true", help="Write SHA256SUMS.json for --dataset.")
    parser.add_argument("--check-storage", action="store_true", help="Check local disk and RAM budgets against dataset sizes.")
    parser.add_argument("--probe-sources", action="store_true", help="Probe official UNB and AWS S3 dataset endpoints.")
    parser.add_argument("--checksum-manifest", default=None, help="Explicit checksum manifest file path.")
    parser.add_argument("--output-json", default=None, help="Optional JSON output file path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    payload: dict[str, object] = {"datasets_root": str(args.datasets_root)}

    if args.init_layout:
        readme_path = init_provisioning_layout(args.datasets_root)
        payload["initialized_readme"] = str(readme_path)

    if args.ingest_local:
        if not args.dataset:
            raise ValueError("--ingest-local requires --dataset.")
        st = provision_from_local_sources(
            args.ingest_local,
            dataset_id=args.dataset,
            datasets_root=args.datasets_root,
        )
        payload["provision_result"] = st.to_dict()
    elif args.write_checksums:
        if not args.dataset:
            raise ValueError("--write-checksums requires --dataset.")
        spec = validate_requested_dataset_id(args.dataset)
        target_dir = Path(args.datasets_root) / spec.default_subdir
        manifest_path = write_checksum_manifest(target_dir, dataset_id=spec.dataset_id)
        payload["written_checksum_manifest"] = str(manifest_path)

    if args.check_storage:
        ds_ids = [args.dataset] if args.dataset else sorted(PROVISIONING_CATALOG.keys())
        payload["storage_budgets"] = {
            ds_id: check_storage_and_memory_budget(ds_id, datasets_root=args.datasets_root).to_dict()
            for ds_id in ds_ids
        }

    if args.probe_sources:
        payload["official_source_probes"] = probe_official_dataset_sources()

    if args.dataset and not args.ingest_local:
        st = inspect_dataset_provisioning(
            args.dataset,
            datasets_root=args.datasets_root,
            checksum_manifest=args.checksum_manifest,
        )
        payload["dataset_status"] = st.to_dict()
    elif args.status or (
        not args.init_layout
        and not args.ingest_local
        and not args.write_checksums
        and not args.check_storage
        and not args.probe_sources
    ):
        statuses = inspect_all_cic_datasets(args.datasets_root)
        payload["datasets"] = {k: v.to_dict() for k, v in statuses.items()}

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out = Path(args.output_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        print(f"Wrote provisioning report to {out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
