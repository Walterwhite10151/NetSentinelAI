"""User-ready local startup launcher and preflight validator for NetSentinel AI 2.0.

Usage examples (Windows / Linux / macOS, zero hardcoded local paths):
    python scripts/start_netsentinel.py --check-only --mode live --models-root <path-to-models>
    python scripts/start_netsentinel.py --mode live --interface "Wi-Fi" --models-root <path> --model-profile candidate_004_cse2018_l3_dos
    python scripts/start_netsentinel.py --mode demo
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def run_preflight_checks(
    *,
    mode: str,
    interface: str | None,
    models_root: str | None,
    model_profile: str | None,
    baseline_db: str,
    incident_db: str,
) -> dict[str, Any]:
    """Validate dependencies, capture backend/interfaces, model bundles, and SQLite write paths."""
    report: dict[str, Any] = {
        "mode": mode,
        "dependencies_ok": False,
        "interfaces": [],
        "selected_interface_found": None,
        "model_profiles": [],
        "selected_bundle_valid": None,
        "baseline_db_writable": False,
        "incident_db_writable": False,
        "warnings": [],
        "errors": [],
    }

    required_mods = ("numpy", "pandas", "sklearn", "xgboost", "pydantic", "joblib", "streamlit", "scapy")
    missing_mods = []
    for mod in required_mods:
        try:
            __import__(mod)
        except Exception as exc:
            missing_mods.append(f"{mod} ({exc})")
    if missing_mods:
        report["errors"].append(f"Missing required Python package(s): {', '.join(missing_mods)}")
        return report
    report["dependencies_ok"] = True

    from agent.platform_adapter import PlatformAdapter
    from dashboard.models import DashboardMode
    from dashboard.service import DashboardDataService

    pa = PlatformAdapter()
    try:
        ifaces = pa.list_interfaces()
        report["interfaces"] = [i.name for i in ifaces]
        if interface:
            found = any(i.name.lower() == interface.strip().lower() for i in ifaces)
            report["selected_interface_found"] = found
            if not found:
                report["errors"].append(
                    f"Requested interface {interface!r} not found. Discovered interfaces: {report['interfaces']}"
                )
    except Exception as exc:
        report["warnings"].append(f"Interface discovery warning: {exc}")

    for db_key, db_val in (("baseline_db_writable", baseline_db), ("incident_db_writable", incident_db)):
        try:
            p = Path(db_val)
            p.parent.mkdir(parents=True, exist_ok=True)
            # Check non-destructive directory write access cleanly
            probe = p.parent / ".netsentinel_write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            report[db_key] = True
        except Exception as exc:
            report["errors"].append(f"Database directory not writable for {db_val}: {exc}")

    svc = DashboardDataService(
        mode=DashboardMode.DEMO,
        baseline_db_path=baseline_db,
        incident_db_path=incident_db,
        models_root=models_root,
        model_profile=model_profile,
        interface=interface,
        auto_start_capture=False,
    )
    profiles = svc.list_available_model_profiles()
    report["model_profiles"] = [
        {
            "profile_id": p.profile_id,
            "mode_kind": p.mode_kind,
            "bundle_version": p.bundle_version,
            "schema_compatible": p.schema_compatible,
            "error": p.error,
        }
        for p in profiles
    ]

    if model_profile and model_profile not in ("auto", "baseline-only", "none"):
        prof_path = Path(model_profile)
        matched = next((p for p in profiles if p.profile_id == model_profile), None)
        if matched is not None:
            report["selected_bundle_valid"] = matched.schema_compatible
            if not matched.schema_compatible:
                report["errors"].append(
                    f"Selected model profile {model_profile!r} is incompatible: {matched.error}"
                )
        elif prof_path.exists():
            from detection.model_manager import ModelManager

            info = ModelManager.inspect_bundle_manifest(prof_path)
            report["selected_bundle_valid"] = bool(info.get("compatible"))
            if not info.get("compatible"):
                report["errors"].append(f"Bundle at {prof_path} incompatible: {info.get('error')}")
        else:
            report["selected_bundle_valid"] = False
            report["errors"].append(
                f"Model profile {model_profile!r} not found under configured models root "
                f"({models_root or 'models/v2, models'}). Available profiles: {[p.profile_id for p in profiles]}"
            )
    elif model_profile in ("baseline-only", "none"):
        report["selected_bundle_valid"] = True
        report["warnings"].append("Baseline-only profile selected: ML detection disabled intentionally.")
    else:
        bundle_opts = [p for p in profiles if p.mode_kind == "bundle" and p.schema_compatible]
        if not bundle_opts:
            report["warnings"].append(
                "No compatible ML bundles found under models root; LIVE mode will run in safe local-baseline-only fallback."
            )
        report["selected_bundle_valid"] = bool(bundle_opts)

    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Launch NetSentinel AI 2.0 passive SOC dashboard cleanly.")
    parser.add_argument("--mode", choices=["live", "demo"], default="live", help="Initial dashboard mode (default: live).")
    parser.add_argument("--interface", default=None, help="Passive capture interface name (e.g. 'Wi-Fi', 'eth0').")
    parser.add_argument("--models-root", default=None, help="Directory containing candidate ML bundle folders (env NETSENTINEL_MODELS_ROOT).")
    parser.add_argument(
        "--model-profile",
        default=None,
        help="Explicit model profile: 'auto', 'baseline-only', folder name (e.g. candidate_004_cse2018_l3_dos), or bundle path.",
    )
    parser.add_argument("--baseline-db", default="data/netsentinel_live_baseline.db", help="SQLite baseline DB path.")
    parser.add_argument("--incident-db", default="data/netsentinel_live_incidents.db", help="SQLite persistent incident DB path.")
    parser.add_argument("--port", type=int, default=8501, help="Streamlit server port (default: 8501).")
    parser.add_argument("--auto-capture", action="store_true", help="Automatically start passive capture on launch in LIVE mode.")
    parser.add_argument("--check-only", action="store_true", help="Validate configuration, models, interfaces, and exit without starting UI.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    mode_upper = args.mode.upper()

    report = run_preflight_checks(
        mode=mode_upper,
        interface=args.interface,
        models_root=args.models_root,
        model_profile=args.model_profile,
        baseline_db=args.baseline_db,
        incident_db=args.incident_db,
    )

    print("=== NetSentinel AI 2.0 Startup Preflight ===")
    print(f"Mode: {mode_upper} | Interfaces discovered: {len(report['interfaces'])}")
    if report["interfaces"]:
        print("Available NICs:", ", ".join(report["interfaces"]))
    for w in report["warnings"]:
        print(f"WARNING: {w}")
    for e in report["errors"]:
        print(f"ERROR: {e}", file=sys.stderr)

    if report["errors"]:
        return 1
    if args.check_only:
        print("Preflight validation PASSED.")
        return 0

    env = os.environ.copy()
    env["NETSENTINEL_MODE"] = mode_upper
    env["NETSENTINEL_AUTO_CAPTURE"] = "1" if args.auto_capture else "0"
    env["NETSENTINEL_BASELINE_DB"] = args.baseline_db
    env["NETSENTINEL_INCIDENT_DB"] = args.incident_db
    if args.interface:
        env["NETSENTINEL_INTERFACE"] = args.interface
    if args.models_root:
        env["NETSENTINEL_MODELS_ROOT"] = args.models_root
    if args.model_profile:
        env["NETSENTINEL_MODEL_PROFILE"] = args.model_profile

    app_path = ROOT_DIR / "dashboard" / "app.py"
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.port",
        str(args.port),
    ]
    print(f"Starting Streamlit SOC Dashboard on port {args.port} (Passive-Only)...")
    return subprocess.call(cmd, cwd=str(ROOT_DIR), env=env)


if __name__ == "__main__":
    raise SystemExit(main())
