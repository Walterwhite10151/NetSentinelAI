"""User-ready local startup launcher and preflight validator for NetSentinel AI 2.0.

Usage examples (Windows / Linux / macOS, zero hardcoded local paths):
    python scripts/start_netsentinel.py --check-only --mode live --interface "Wi-Fi" --models-root <path-to-models>
    python scripts/start_netsentinel.py --mode live --interface "Wi-Fi" --models-root <path> --model-profile candidate_004_cse2018_l3_dos
    python scripts/start_netsentinel.py --mode live --model-profile baseline-only
    python scripts/start_netsentinel.py --mode demo
"""

from __future__ import annotations

import argparse
import os
import platform
import signal
import socket
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def check_port_available(port: int) -> tuple[bool, str | None]:
    """Return ``(is_free, reason)`` checking both IPv4 and IPv6 loopback sockets."""
    if port < 1 or port > 65535:
        return False, f"Invalid port number {port}; must be in range 1..65535."

    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.5)
                if probe.connect_ex((host, int(port))) == 0:
                    return False, f"Port {port} is already accepting connections on {host}."
        except OSError:
            pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", int(port)))
    except OSError as exc:
        return False, f"Port {port} could not be bound on 127.0.0.1: {exc}"
    return True, None


def _check_sqlite_target(db_path_str: str, label: str) -> tuple[bool, str | None, dict[str, Any]]:
    """Verify parent directory is writable and existing SQLite DB passes PRAGMA quick_check."""
    p = Path(db_path_str)
    meta: dict[str, Any] = {"path": str(p), "exists": p.exists(), "bytes": p.stat().st_size if p.exists() else 0}
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        probe = p.parent / ".netsentinel_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except Exception as exc:
        return False, f"{label} directory is not writable ({p.parent}): {exc}", meta

    if p.exists():
        try:
            conn = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True)
            try:
                row = conn.execute("PRAGMA quick_check").fetchone()
                ok = bool(row and str(row[0]).lower() == "ok")
                meta["quick_check"] = str(row[0]) if row else None
                if not ok:
                    return False, f"{label} SQLite integrity check failed ({p}): {row}", meta
            finally:
                conn.close()
        except (sqlite3.Error, OSError) as exc:
            meta["quick_check"] = f"ERROR: {exc}"
            return False, f"{label} database unavailable/corrupted ({p}): {exc}", meta
    else:
        meta["quick_check"] = "new_db_will_initialize"
    return True, None, meta


def _probe_capture_privilege(interface_name: str) -> tuple[bool, str | None]:
    """Open and immediately close a passive capture handle via ScapyCaptureBackend to verify permissions."""
    from agent.platform_adapter import ScapyCaptureBackend

    backend = ScapyCaptureBackend()
    try:
        backend.start(interface=interface_name, on_packet=lambda _pkt: None)
        return True, None
    except Exception as exc:
        detail = str(exc)
        hint = (
            "Run from an Administrator shell or configure Npcap to allow non-admin packet capture; "
            "or use '--mode demo' for synthetic fixtures (LIVE mode never falls back to DEMO)."
        )
        return (
            False,
            f"Missing raw capture privileges on interface {interface_name!r}: {detail}. {hint}",
        )
    finally:
        try:
            backend.stop()
        except Exception:
            pass


def run_preflight_checks(
    *,
    mode: str,
    interface: str | None,
    models_root: str | None,
    model_profile: str | None,
    baseline_db: str,
    incident_db: str,
    port: int | None = None,
    check_capture_privileges: bool = False,
) -> dict[str, Any]:
    """Validate runtime, dependencies, capture backend/privileges, models, DBs, and port."""
    mode_norm = mode.strip().upper()
    report: dict[str, Any] = {
        "mode": mode_norm,
        "python_version": platform.python_version(),
        "venv_active": sys.prefix != getattr(sys, "base_prefix", sys.prefix),
        "os": platform.platform(),
        "dependencies_ok": False,
        "interfaces": [],
        "selected_interface_found": None,
        "capture_privileges_ok": None,
        "model_profiles": [],
        "selected_bundle_valid": None,
        "baseline_db_writable": False,
        "incident_db_writable": False,
        "db_diagnostics": {},
        "port_available": None,
        "warnings": [],
        "errors": [],
    }

    if sys.version_info < (3, 11):
        report["errors"].append(f"Python 3.11+ required; running {platform.python_version()}.")
        return report

    required_mods = ("numpy", "pandas", "sklearn", "xgboost", "pydantic", "joblib", "streamlit", "scapy", "shap")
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

    if port is not None:
        port_ok, port_err = check_port_available(int(port))
        report["port_available"] = port_ok
        if not port_ok and port_err:
            report["errors"].append(f"{port_err} Choose '--port <free_port>' or stop the existing dashboard process.")

    from agent.platform_adapter import PlatformAdapter
    from dashboard.models import DashboardMode
    from dashboard.service import DashboardDataService
    from detection.model_manager import ModelManager

    pa = PlatformAdapter()
    ifaces = []
    try:
        ifaces = pa.list_interfaces()
        report["interfaces"] = [i.name for i in ifaces]
        if interface:
            matched_iface = next((i for i in ifaces if i.name.lower() == interface.strip().lower()), None)
            found = matched_iface is not None
            report["selected_interface_found"] = found
            if not found:
                report["errors"].append(
                    f"Requested interface {interface!r} not found. Discovered interfaces: {report['interfaces']}"
                )
            elif check_capture_privileges and mode_norm == "LIVE":
                priv_ok, priv_err = _probe_capture_privilege(matched_iface.name)
                report["capture_privileges_ok"] = priv_ok
                if not priv_ok and priv_err:
                    report["errors"].append(priv_err)
    except Exception as exc:
        if mode_norm == "LIVE":
            report["errors"].append(f"Capture interface discovery failed: {exc}")
        else:
            report["warnings"].append(f"Interface discovery warning: {exc}")

    for db_key, label, db_val in (
        ("baseline_db_writable", "Baseline DB", baseline_db),
        ("incident_db_writable", "Incident DB", incident_db),
    ):
        db_ok, db_err, db_meta = _check_sqlite_target(db_val, label)
        report[db_key] = db_ok
        report["db_diagnostics"][label] = db_meta
        if not db_ok and db_err:
            report["errors"].append(db_err)

    svc = DashboardDataService(
        mode=DashboardMode.DEMO,
        baseline_db_path=baseline_db,
        incident_db_path=incident_db,
        models_root=models_root,
        model_profile=model_profile,
        interface=interface,
        auto_start_capture=False,
    )
    try:
        profiles = svc.list_available_model_profiles()
    finally:
        svc.shutdown()
    report["model_profiles"] = [
        {
            "profile_id": p.profile_id,
            "mode_kind": p.mode_kind,
            "bundle_version": p.bundle_version,
            "schema_compatible": p.schema_compatible,
            "policy_version": p.policy_version,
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
    parser.add_argument(
        "--deployment-mode",
        choices=["endpoint", "network_sensor"],
        default="endpoint",
        help="Operational topology: local endpoint NIDS or SPAN/TAP network sensor.",
    )
    parser.add_argument(
        "--topology",
        choices=["local_nic", "span_mirror", "network_tap"],
        default=None,
        help="Capture topology (default: local_nic for endpoint, span_mirror for network_sensor).",
    )
    parser.add_argument(
        "--promiscuous",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable/disable promiscuous NIC mode (defaults to enabled in network_sensor mode).",
    )
    parser.add_argument("--models-root", default=None, help="Directory containing candidate ML bundle folders (env NETSENTINEL_MODELS_ROOT).")
    parser.add_argument(
        "--model-profile",
        default=None,
        help="Explicit model profile: 'auto', 'baseline-only', folder name (e.g. candidate_004_cse2018_l3_dos), or bundle path.",
    )
    parser.add_argument("--baseline-db", default="data/netsentinel_live_baseline.db", help="SQLite baseline DB path.")
    parser.add_argument("--incident-db", default="data/netsentinel_live_incidents.db", help="SQLite persistent incident DB path.")
    parser.add_argument("--archive-dir", default=None, help="Directory for append-only archived incident JSONL files.")
    parser.add_argument("--retention-days", type=float, default=None, help="Explicit incident retention window in days (optional).")
    parser.add_argument("--max-incidents", type=int, default=1000, help="Active SQLite incident table capacity before archival (default: 1000).")
    parser.add_argument("--port", type=int, default=8501, help="Streamlit server port (default: 8501).")
    parser.add_argument("--auto-capture", action="store_true", help="Automatically start passive capture on launch in LIVE mode.")
    parser.add_argument("--check-only", action="store_true", help="Validate configuration, models, interfaces, DBs, and port, then exit.")
    parser.add_argument(
        "--probe-privileges",
        action="store_true",
        help="Verify OS raw packet capture permissions on the selected LIVE interface during preflight.",
    )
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
        port=None if args.check_only else args.port,
        check_capture_privileges=bool(args.probe_privileges or (not args.check_only and args.auto_capture)),
    )

    env_report = adapter = None
    try:
        from agent.platform_adapter import PlatformAdapter

        adapter = PlatformAdapter()
        eff_topo = args.topology or ("span_mirror" if args.deployment_mode == "network_sensor" else "local_nic")
        eff_promisc = args.promiscuous if args.promiscuous is not None else (args.deployment_mode == "network_sensor")
        env_report = adapter.check_capture_environment(
            interface=args.interface,
            deployment_mode=args.deployment_mode,
            promiscuous=eff_promisc,
        )
    except Exception:
        eff_topo = args.topology or ("span_mirror" if args.deployment_mode == "network_sensor" else "local_nic")
        eff_promisc = bool(args.promiscuous) if args.promiscuous is not None else (args.deployment_mode == "network_sensor")

    print("=== NetSentinel AI 2.0 Startup Preflight ===")
    print(
        f"OS: {report['os']} | Python: {report['python_version']} "
        f"(venv={'yes' if report['venv_active'] else 'no'}) | Passive-Only: YES"
    )
    print(
        f"Mode: {mode_upper} | Deployment: {args.deployment_mode} ({eff_topo}, promiscuous={eff_promisc}) | "
        f"Interfaces discovered: {len(report['interfaces'])} | "
        f"Interface: {args.interface or 'auto'} | Profile: {args.model_profile or 'auto'}"
    )
    if env_report:
        vis_note = env_report.get("visibility_limitation")
        if vis_note:
            print(f"VISIBILITY NOTE: {vis_note}")
        if env_report.get("privilege_likely_sufficient") is False and mode_upper == "LIVE":
            print(
                "PRIVILEGE WARNING: Current process lacks raw capture privileges on this OS "
                f"({env_report.get('privilege_detail')})."
            )
    if report["interfaces"]:
        print("Available NICs:", ", ".join(report["interfaces"]))
    for label, dmeta in report["db_diagnostics"].items():
        print(f"{label}: {dmeta['path']} (bytes={dmeta['bytes']}, integrity={dmeta.get('quick_check')})")
    for w in report["warnings"]:
        print(f"WARNING: {w}")
    for e in report["errors"]:
        print(f"ERROR: {e}", file=sys.stderr)

    if report["errors"]:
        print("Preflight FAILED. Aborting startup without fallback.", file=sys.stderr)
        return 1
    if args.check_only:
        print("Preflight validation PASSED.")
        return 0

    env = os.environ.copy()
    env["NETSENTINEL_MODE"] = mode_upper
    env["NETSENTINEL_AUTO_CAPTURE"] = "1" if args.auto_capture else "0"
    env["NETSENTINEL_DEPLOYMENT_MODE"] = args.deployment_mode
    env["NETSENTINEL_CAPTURE_TOPOLOGY"] = eff_topo
    env["NETSENTINEL_PROMISCUOUS"] = "1" if eff_promisc else "0"
    env["NETSENTINEL_BASELINE_DB"] = args.baseline_db
    env["NETSENTINEL_INCIDENT_DB"] = args.incident_db
    env["NETSENTINEL_MAX_INCIDENTS"] = str(max(1, int(args.max_incidents)))
    if args.archive_dir:
        env["NETSENTINEL_INCIDENT_ARCHIVE_DIR"] = args.archive_dir
    if args.retention_days is not None:
        env["NETSENTINEL_RETENTION_DAYS"] = str(float(args.retention_days))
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
    proc = subprocess.Popen(cmd, cwd=str(ROOT_DIR), env=env)

    def _graceful_stop(_signum: int, _frame: Any) -> None:
        if proc.poll() is None:
            proc.terminate()

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    try:
        signal.signal(signal.SIGINT, _graceful_stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _graceful_stop)
        return int(proc.wait())
    except KeyboardInterrupt:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        return 0
    finally:
        signal.signal(signal.SIGINT, prev_int)
        if prev_term is not None and hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, prev_term)


if __name__ == "__main__":
    raise SystemExit(main())
