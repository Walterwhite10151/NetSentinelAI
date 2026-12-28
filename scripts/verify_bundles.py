"""Verify candidate ML bundle integrity, SHA-256 checksums, L3 parity, and AdaptiveModelSelector ranking."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.model_manager import ModelManager
from detection.model_selection import AdaptiveModelSelector, ModelSelectionPolicy, inspect_host_environment


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify NetSentinel AI model bundles and adaptive policy selection.")
    parser.add_argument(
        "--models-root",
        default=os.environ.get("NETSENTINEL_MODELS_ROOT", "models/v2"),
        help="Root directory containing candidate model folders (or env NETSENTINEL_MODELS_ROOT).",
    )
    parser.add_argument(
        "--deployment-mode",
        choices=("endpoint", "network_sensor"),
        default="endpoint",
        help="Target deployment topology for adaptive scoring.",
    )
    parser.add_argument("--no-checksums", action="store_true", help="Skip SHA-256 file checksum verification.")
    parser.add_argument("--no-strict-l3", action="store_true", help="Allow non-L3 bundles during verification.")
    args = parser.parse_args(argv)

    verify_checksums = not args.no_checksums
    strict_l3 = not args.no_strict_l3
    root = Path(args.models_root)

    bundles = ModelManager.discover_bundles(search_roots=[root])
    bundle_checks: list[dict[str, Any]] = []
    any_valid = False
    for bdir in bundles:
        entry: dict[str, Any] = {"bundle_dir": str(bdir), "profile_id": bdir.name}
        try:
            mm = ModelManager.load_bundle(
                bdir,
                verify_checksums=verify_checksums,
                strict_feature_parity=strict_l3,
            )
            meta = mm.get_bundle_metadata()
            entry["loaded_ok"] = True
            entry["bundle_version"] = meta.bundle_version
            entry["byte_semantics"] = meta.byte_semantics
            entry["schema_hash"] = meta.schema_hash
            entry["calibration_status"] = meta.calibration_status
            entry["error"] = None
            any_valid = True
        except Exception as exc:
            entry["loaded_ok"] = False
            entry["error"] = f"{type(exc).__name__}: {exc}"
        bundle_checks.append(entry)

    env_profile = inspect_host_environment(deployment_mode=args.deployment_mode)
    policy = ModelSelectionPolicy(
        deployment_mode=args.deployment_mode,
        require_l3_byte_parity=strict_l3,
    )
    _, decision = AdaptiveModelSelector.select_and_load(
        search_roots=[root],
        policy=policy,
        environment=env_profile,
        verify_checksums=verify_checksums,
        strict_feature_parity=strict_l3,
    )

    out = {
        "models_root": str(root),
        "discovered_count": len(bundles),
        "verify_checksums": verify_checksums,
        "strict_l3_parity": strict_l3,
        "bundles": bundle_checks,
        "selection_decision": decision.model_dump(mode="json"),
    }
    print(json.dumps(out, indent=2, default=str))
    return 0 if (any_valid or len(bundles) == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
