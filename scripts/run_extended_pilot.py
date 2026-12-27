"""Controlled extended passive-only live pilot soak runner for NetSentinel AI 2.0.

Runs sustained passive packet capture on a chosen interface, samples pipeline/queue/
memory/SQLite metrics at fixed intervals into an append-only JSONL log, preserves
incident and baseline SQLite databases for post-run forensic & restart inspection,
and shuts down cleanly without leaving orphan worker threads.

Never modifies main, never writes hardcoded personal paths, and enforces passive-only
capture without DEMO fallback.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import sys
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, compute_overview_metrics
from scripts.start_netsentinel import run_preflight_checks


def get_power_status() -> dict[str, Any]:
    """Query host AC power and battery state via Win32 GetSystemPowerStatus when available."""
    if os.name != "nt":
        return {"supported": False, "ac_online": None, "charging": None, "battery_percent": None}

    class _SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [
            ("ACLineStatus", wintypes.BYTE),
            ("BatteryFlag", wintypes.BYTE),
            ("BatteryLifePercent", wintypes.BYTE),
            ("SystemStatusFlag", wintypes.BYTE),
            ("BatteryLifeTime", wintypes.DWORD),
            ("BatteryFullLifeTime", wintypes.DWORD),
        ]

    sps = _SYSTEM_POWER_STATUS()
    ok = ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(sps))
    if not ok:
        return {"supported": False, "ac_online": None, "charging": None, "battery_percent": None}
    ac_online: bool | None = None if sps.ACLineStatus == 255 else bool(sps.ACLineStatus == 1)
    charging: bool | None = None if sps.BatteryFlag == 255 else bool(sps.BatteryFlag & 8)
    pct: int | None = None if sps.BatteryLifePercent > 100 else int(sps.BatteryLifePercent)
    return {
        "supported": True,
        "ac_online": ac_online,
        "charging": charging,
        "battery_percent": pct,
        "battery_flag": int(sps.BatteryFlag),
    }


class _WindowsKeepAwake:
    """Prevent Windows idle system standby during long-duration monitoring without changing user settings."""

    ES_CONTINUOUS = 0x80000000
    ES_SYSTEM_REQUIRED = 0x00000001

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = bool(enabled) and (os.name == "nt")
        self.active = False

    def __enter__(self) -> "_WindowsKeepAwake":
        if self.enabled:
            res = ctypes.windll.kernel32.SetThreadExecutionState(
                self.ES_CONTINUOUS | self.ES_SYSTEM_REQUIRED
            )
            self.active = bool(res)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.enabled and self.active:
            ctypes.windll.kernel32.SetThreadExecutionState(self.ES_CONTINUOUS)
            self.active = False


def get_process_memory_mb() -> dict[str, float]:
    """Return OS working-set and private bytes (Windows K32) or portable fallback."""
    if os.name == "nt":
        class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        pmc = _PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS_EX)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        fn = k32.K32GetProcessMemoryInfo
        fn.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        fn.restype = wintypes.BOOL
        fn(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
        return {
            "working_set_mb": round(pmc.WorkingSetSize / (1024**2), 2),
            "peak_working_set_mb": round(pmc.PeakWorkingSetSize / (1024**2), 2),
            "private_bytes_mb": round(pmc.PrivateUsage / (1024**2), 2),
        }
    import tracemalloc

    if not tracemalloc.is_tracing():
        tracemalloc.start()
    cur, peak = tracemalloc.get_traced_memory()
    return {
        "working_set_mb": round(cur / (1024**2), 2),
        "peak_working_set_mb": round(peak / (1024**2), 2),
        "private_bytes_mb": round(cur / (1024**2), 2),
    }


def collect_checkpoint(
    service: DashboardDataService,
    *,
    elapsed_sec: float,
    cpu_sec_cum: float,
    baseline_db_path: Path,
    incident_db_path: Path,
) -> dict[str, Any]:
    """Sample live pipeline, queue, device, incident, memory, and SQLite state."""
    st = service.get_state()
    snap = st.snapshot
    ov = compute_overview_metrics(snap, is_demo_data=False) if snap else None
    cm = dict(st.collector_metrics or {})
    pipe = service.pipeline
    tel = pipe.get_queue_telemetry() if pipe else {}
    b_wal = Path(f"{baseline_db_path}-wal")
    i_wal = Path(f"{incident_db_path}-wal")

    devices_summary: list[dict[str, Any]] = []
    if snap and snap.device_inventory:
        for dev in snap.device_inventory:
            devices_summary.append(
                {
                    "host_scope": dev.host_scope,
                    "identity_source": dev.identity_source,
                    "baseline_status": dev.baseline_status,
                    "observed_flows": int(dev.observed_flows),
                    "recent_anomaly_count": int(dev.recent_anomaly_count),
                    "last_verdict": dev.last_verdict.value if dev.last_verdict else None,
                }
            )

    incidents_by_verdict: dict[str, int] = {}
    incidents_by_origin: dict[str, int] = {}
    if snap and snap.incident_history:
        for inc in snap.incident_history:
            v_key = inc.latest_alert.verdict.value
            o_key = inc.latest_alert.decision_breakdown.detection_origin
            incidents_by_verdict[v_key] = incidents_by_verdict.get(v_key, 0) + 1
            incidents_by_origin[o_key] = incidents_by_origin.get(o_key, 0) + 1

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_sec": round(elapsed_sec, 2),
        "capture_state": st.capture_state,
        "capture_error": st.capture_error,
        "active_interface": st.active_interface,
        "packets_captured": int(cm.get("packets_captured", 0)),
        "packets_processed": int(cm.get("packets_processed", 0)),
        "packets_dropped": int(cm.get("packets_dropped_queue_full", 0)),
        "flows_emitted": int(cm.get("flows_emitted", 0)),
        "flows_processed_pipeline": ov.total_flows_processed if ov else 0,
        "batches_submitted": int(tel.get("batches_submitted", 0)),
        "batches_processed": int(tel.get("batches_completed", tel.get("batches_processed", 0))),
        "batches_dropped": int(tel.get("batches_dropped_queue_full", 0)),
        "queue_hwm": int(tel.get("queue_high_water_mark", 0)),
        "processing_errors": int(tel.get("processing_errors", 0)),
        "inference_latency_ms": {
            "last": tel.get("last_batch_latency_ms", 0.0),
            "mean": tel.get("mean_batch_latency_ms", 0.0),
            "p95": tel.get("p95_batch_latency_ms", 0.0),
            "max": tel.get("max_batch_latency_ms", 0.0),
        },
        "degraded_monitoring": bool(ov.degraded_monitoring) if ov else False,
        "active_devices": ov.active_devices if ov else 0,
        "verified_devices": ov.verified_devices if ov else 0,
        "mac_derived_devices": ov.mac_derived_devices if ov else 0,
        "unverified_devices": ov.unverified_identities if ov else 0,
        "interface_fallback_scopes": ov.interface_fallback_scopes if ov else 0,
        "baselines_ready": ov.ready_devices if ov else 0,
        "baselines_warming": ov.warming_up_devices if ov else 0,
        "confirmed_malicious": ov.confirmed_malicious_count if ov else 0,
        "analyst_review": ov.analyst_review_count if ov else 0,
        "anomalies": ov.suspicious_anomaly_count if ov else 0,
        "total_incidents": ov.total_incidents if ov else 0,
        "incidents_by_verdict": incidents_by_verdict,
        "incidents_by_detection_origin": incidents_by_origin,
        "baseline_db_bytes": baseline_db_path.stat().st_size if baseline_db_path.exists() else 0,
        "baseline_wal_bytes": b_wal.stat().st_size if b_wal.exists() else 0,
        "incident_db_bytes": incident_db_path.stat().st_size if incident_db_path.exists() else 0,
        "incident_wal_bytes": i_wal.stat().st_size if i_wal.exists() else 0,
        "memory_mb": get_process_memory_mb(),
        "cpu_sec_cum": round(cpu_sec_cum, 3),
        "active_threads": len(threading.enumerate()),
        "power_status": get_power_status(),
        "devices": devices_summary,
    }


def run_extended_session(
    *,
    interface: str,
    models_root: str | Path | None,
    model_profile: str,
    output_dir: str | Path,
    duration_seconds: float,
    sample_interval_seconds: float = 30.0,
    max_incidents: int = 2000,
    retention_days: float | None = None,
    verify_restart: bool = True,
    require_ac: bool = False,
    keep_awake: bool = True,
) -> dict[str, Any]:
    """Run a passive-only extended live capture session and write preserved telemetry."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    b_db = out_dir / "extended_baseline.db"
    i_db = out_dir / "extended_incidents.db"
    arch_dir = out_dir / "incident_archives"
    checkpoints_path = out_dir / "checkpoints.jsonl"
    summary_path = out_dir / "session_summary.json"

    power_preflight = get_power_status()
    if require_ac and power_preflight.get("supported") and power_preflight.get("ac_online") is not True:
        raise RuntimeError(
            f"Extended soak blocked: AC power required (--require-ac), observed {power_preflight}"
        )

    preflight = run_preflight_checks(
        mode="LIVE",
        interface=interface,
        models_root=str(models_root) if models_root is not None else None,
        model_profile=model_profile,
        baseline_db=str(b_db),
        incident_db=str(i_db),
        check_capture_privileges=True,
    )
    if preflight.get("errors"):
        raise RuntimeError(f"Extended pilot preflight failed: {preflight['errors']}")

    stop_event = threading.Event()

    def _on_sig(signum: int, frame: Any) -> None:  # pragma: no cover - OS signal handler
        stop_event.set()

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    try:
        signal.signal(signal.SIGINT, _on_sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_sig)
    except ValueError:
        pass  # non-main thread unit tests

    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        baseline_db_path=b_db,
        incident_db_path=i_db,
        incident_archive_dir=arch_dir,
        incident_retention_days=retention_days,
        max_incidents=max_incidents,
        models_root=models_root,
        model_profile=model_profile,
        interface=interface,
        auto_start_capture=True,
    )

    checkpoints: list[dict[str, Any]] = []
    degraded_intervals = 0
    ac_offline_intervals = 0
    capture_errors_seen: list[str] = []
    t_start = time.perf_counter()
    c_start = time.process_time()
    post_stop_state = "unknown"
    shutdown_ms = 0.0
    interrupted = False
    keep_awake_active = False

    try:
        with _WindowsKeepAwake(enabled=keep_awake) as awake_guard:
            keep_awake_active = awake_guard.active
            while not stop_event.is_set():
                elapsed = time.perf_counter() - t_start
                remaining = duration_seconds - elapsed
                if remaining <= 0:
                    break
                step = min(sample_interval_seconds, remaining)
                if stop_event.wait(timeout=step):
                    interrupted = True
                    break
                cp = collect_checkpoint(
                    svc,
                    elapsed_sec=time.perf_counter() - t_start,
                    cpu_sec_cum=time.process_time() - c_start,
                    baseline_db_path=b_db,
                    incident_db_path=i_db,
                )
                checkpoints.append(cp)
                if cp["degraded_monitoring"]:
                    degraded_intervals += 1
                if cp.get("power_status", {}).get("ac_online") is False:
                    ac_offline_intervals += 1
                if cp["capture_error"] and cp["capture_error"] not in capture_errors_seen:
                    capture_errors_seen.append(cp["capture_error"])
                with checkpoints_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(cp) + "\n")

            if not checkpoints or interrupted:
                cp_final = collect_checkpoint(
                    svc,
                    elapsed_sec=time.perf_counter() - t_start,
                    cpu_sec_cum=time.process_time() - c_start,
                    baseline_db_path=b_db,
                    incident_db_path=i_db,
                )
                checkpoints.append(cp_final)
                with checkpoints_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(cp_final) + "\n")

        st_stop = svc.stop_live_capture()
        post_stop_state = st_stop.capture_state
        t_sh0 = time.perf_counter()
        svc.shutdown()
        shutdown_ms = (time.perf_counter() - t_sh0) * 1000.0
    finally:
        svc.shutdown()
        try:
            signal.signal(signal.SIGINT, prev_int)
            if prev_term is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, prev_term)
        except ValueError:
            pass

    restart_check: dict[str, Any] = {"performed": False}
    if verify_restart:
        svc2 = DashboardDataService(
            mode=DashboardMode.LIVE,
            baseline_db_path=b_db,
            incident_db_path=i_db,
            incident_archive_dir=arch_dir,
            max_incidents=max_incidents,
            models_root=models_root,
            model_profile=model_profile,
            auto_start_capture=False,
        )
        try:
            snap2 = svc2.get_state().snapshot
            restart_check = {
                "performed": True,
                "reloaded_incidents": len(snap2.incident_history) if snap2 else 0,
                "reloaded_devices": len(snap2.device_inventory) if snap2 else 0,
                "device_scopes": [d.host_scope for d in snap2.device_inventory] if snap2 else [],
            }
        finally:
            svc2.shutdown()

    summary: dict[str, Any] = {
        "interface": interface,
        "model_profile": model_profile,
        "requested_duration_sec": round(duration_seconds, 2),
        "actual_wall_sec": round(time.perf_counter() - t_start, 2),
        "interrupted": interrupted,
        "passive_only": True,
        "post_stop_capture_state": post_stop_state,
        "shutdown_ms": round(shutdown_ms, 2),
        "threads_after_shutdown": [t.name for t in threading.enumerate()],
        "power_preflight": power_preflight,
        "power_postrun": get_power_status(),
        "ac_offline_intervals": ac_offline_intervals,
        "keep_awake_active": keep_awake_active,
        "degraded_intervals": degraded_intervals,
        "capture_errors_seen": capture_errors_seen,
        "checkpoint_count": len(checkpoints),
        "final_checkpoint": checkpoints[-1] if checkpoints else None,
        "restart_check": restart_check,
        "artifacts": {
            "baseline_db": str(b_db),
            "incident_db": str(i_db),
            "checkpoints_jsonl": str(checkpoints_path),
            "summary_json": str(summary_path),
        },
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run controlled extended passive-only monitoring soak session.")
    parser.add_argument("--interface", required=True, help="Passive capture interface name (e.g. 'Wi-Fi').")
    parser.add_argument("--models-root", default=None, help="Directory containing candidate ML bundle folders.")
    parser.add_argument("--model-profile", default="candidate_004_cse2018_l3_dos", help="Model profile or 'baseline-only'.")
    parser.add_argument("--output-dir", default="data/extended_pilot", help="Directory for SQLite DBs and telemetry JSONL.")
    parser.add_argument("--duration-minutes", type=float, default=30.0, help="Target continuous live monitoring duration in minutes.")
    parser.add_argument("--sample-interval-sec", type=float, default=30.0, help="Metrics checkpoint interval in seconds (default: 30).")
    parser.add_argument("--max-incidents", type=int, default=2000, help="SQLite incident active row cap before archival.")
    parser.add_argument("--retention-days", type=float, default=None, help="Optional retention window in days.")
    parser.add_argument("--no-restart-check", action="store_true", help="Skip automatic DB reload check after shutdown.")
    parser.add_argument("--require-ac", action="store_true", help="Abort cleanly if host AC power is offline before capture.")
    parser.add_argument("--no-keep-awake", action="store_true", help="Do not call Win32 SetThreadExecutionState keep-awake guard.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    summary = run_extended_session(
        interface=args.interface,
        models_root=args.models_root,
        model_profile=args.model_profile,
        output_dir=args.output_dir,
        duration_seconds=max(1.0, float(args.duration_minutes) * 60.0),
        sample_interval_seconds=max(1.0, float(args.sample_interval_sec)),
        max_incidents=int(args.max_incidents),
        retention_days=args.retention_days,
        verify_restart=not bool(args.no_restart_check),
        require_ac=bool(args.require_ac),
        keep_awake=not bool(args.no_keep_awake),
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
