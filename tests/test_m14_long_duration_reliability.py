"""M14 reliability, recovery, latency telemetry, and overflow degradation regression tests."""

from __future__ import annotations

import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, compute_overview_metrics
from detection.alert_store import SQLiteIncidentStore
from detection.contracts import RawNetworkFlow
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import CaptureState, NetSentinelPipeline
from scripts.manage_db import main as manage_db_main
from scripts.run_extended_pilot import collect_checkpoint


def _raw_flow(flow_id: str, *, src_ip: str = "10.0.0.10", dst_port: int = 443) -> RawNetworkFlow:
    return RawNetworkFlow(
        flow_id=flow_id,
        timestamp_utc=datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc),
        src_ip=src_ip,
        dst_ip="93.184.216.34",
        src_port=52001,
        dst_port=dst_port,
        protocol="TCP",
        interface_name="eth0",
        flow_duration_ms=140.0,
        total_fwd_packets=5,
        total_bwd_packets=5,
        total_fwd_bytes=480,
        total_bwd_bytes=1280,
        fwd_pkt_len_mean=96.0,
        fwd_pkt_len_std=10.0,
        bwd_pkt_len_mean=256.0,
        bwd_pkt_len_std=22.0,
        pkt_len_min=60.0,
        pkt_len_max=512.0,
        flow_iat_mean_ms=14.0,
        flow_iat_std_ms=4.0,
        fwd_iat_mean_ms=28.0,
        bwd_iat_mean_ms=28.0,
        syn_count=1,
        ack_count=8,
        fin_count=1,
        psh_count=2,
        src_unique_dst_ports_window=1,
        device_id="host-m14",
        identity_status="configured",
    )


class _FlakyCollector:
    """Deterministic collector that simulates runtime failure on poll #1 and recovers on restart."""

    def __init__(self, *, fail_first_run: bool = False) -> None:
        self.fail_first_run = fail_first_run
        self.starts = 0
        self.polls = 0
        self.is_running = False
        self.resolved_interface = type("Iface", (), {"name": "mock0"})()

    def start(self):
        self.starts += 1
        self.is_running = True
        return self.resolved_interface

    def stop(self) -> None:
        self.is_running = False

    def collect_batch(self, max_flows: int = 64, timeout_sec: float = 0.25) -> list[RawNetworkFlow]:
        self.polls += 1
        if self.fail_first_run and self.starts == 1 and self.polls == 1:
            self.is_running = False
            raise OSError("Simulated passive NIC link reset")
        if self.starts >= 2 and self.polls == 2:
            return [_raw_flow("flow-recovered-1")]
        time.sleep(min(0.05, timeout_sec))
        return []

    def get_metrics(self) -> dict[str, Any]:
        return {
            "packets_captured": 10 if self.starts >= 2 else 0,
            "packets_processed": 10 if self.starts >= 2 else 0,
            "packets_dropped_queue_full": 0,
            "flows_emitted": 1 if self.starts >= 2 else 0,
            "is_running": self.is_running,
        }


def test_m14_batch_latency_telemetry_and_checkpoint_reporting(
    trained_model_manager: ModelManager, tmp_path: Path
) -> None:
    """Verify NetSentinelPipeline exposes inference batch latency stats in health & extended checkpoints."""
    bundle = tmp_path / "b"
    trained_model_manager.save_bundle(bundle)
    bt = LocalBaselineTracker(db_path=tmp_path / "base.db", min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        model_bundle_dir=bundle,
        baseline_tracker=bt,
        incident_db_path=tmp_path / "inc.db",
        auto_discover_models=False,
    )
    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        pipeline=pipe,
        baseline_db_path=tmp_path / "base.db",
        incident_db_path=tmp_path / "inc.db",
        auto_start_capture=False,
    )
    try:
        pipe.process_flows([_raw_flow("f-1"), _raw_flow("f-2")], update_baseline=True)
        q_tel = pipe.get_queue_telemetry()
        assert q_tel["last_batch_latency_ms"] > 0.0
        assert q_tel["mean_batch_latency_ms"] > 0.0
        assert q_tel["p95_batch_latency_ms"] >= q_tel["mean_batch_latency_ms"] or q_tel["max_batch_latency_ms"] > 0.0

        cp = collect_checkpoint(
            svc,
            elapsed_sec=5.0,
            cpu_sec_cum=0.5,
            baseline_db_path=tmp_path / "base.db",
            incident_db_path=tmp_path / "inc.db",
        )
        assert cp["inference_latency_ms"]["mean"] > 0.0
        assert isinstance(cp["incidents_by_verdict"], dict)
        assert isinstance(cp["incidents_by_detection_origin"], dict)
    finally:
        svc.shutdown()
        bt.close()


def test_m14_capture_interruption_recovery_and_dashboard_restart(
    trained_model_manager: ModelManager, tmp_path: Path
) -> None:
    """Verify mid-run capture failure surfaces ERROR without DEMO fallback and recovers cleanly across restart."""
    models_root = tmp_path / "models_v2"
    trained_model_manager.save_bundle(models_root / "candidate_004_cse2018_l3_dos")
    b_db = tmp_path / "rec_base.db"
    i_db = tmp_path / "rec_inc.db"
    flaky = _FlakyCollector(fail_first_run=True)

    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        collector_factory=lambda iface: flaky,
        models_root=models_root,
        model_profile="candidate_004_cse2018_l3_dos",
        baseline_db_path=b_db,
        incident_db_path=i_db,
        interface="mock0",
        auto_start_capture=True,
    )
    try:
        # Poll until mid-run error is captured cleanly
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st = svc.get_state()
            if st.capture_state == "error":
                break
            time.sleep(0.05)
        st_err = svc.get_state()
        assert st_err.mode is DashboardMode.LIVE
        assert st_err.capture_state == "error"
        assert "Simulated passive NIC link reset" in (st_err.capture_error or "")

        # Explicit capture recovery back to RUNNING and processing flows
        svc.start_live_capture(interface="mock0")
        deadline2 = time.monotonic() + 3.0
        while time.monotonic() < deadline2:
            st_rec = svc.get_state()
            if st_rec.snapshot and len(st_rec.snapshot.recent_activity) >= 1:
                break
            time.sleep(0.05)
        st_ok = svc.get_state()
        assert st_ok.capture_state == "running"
        assert st_ok.snapshot is not None
        assert len(st_ok.snapshot.recent_activity) >= 1
    finally:
        svc.shutdown()

    # Dashboard restart during/after monitoring preserves SQLite baselines cleanly
    svc_restarted = DashboardDataService(
        mode=DashboardMode.LIVE,
        models_root=models_root,
        model_profile="candidate_004_cse2018_l3_dos",
        baseline_db_path=b_db,
        incident_db_path=i_db,
        auto_start_capture=False,
    )
    try:
        assert manage_db_main(["verify", "--incident-db", str(i_db), "--baseline-db", str(b_db)]) == 0
        st_r = svc_restarted.get_state()
        assert st_r.snapshot is not None
        assert isinstance(st_r.snapshot.device_inventory, list)
    finally:
        svc_restarted.shutdown()


def test_m14_queue_overflow_degraded_visibility_recovery_and_graceful_drain(
    trained_model_manager: ModelManager, tmp_path: Path
) -> None:
    """Verify bounded queue overflow triggers explicit degraded visibility, clears only on ack, and drains cleanly."""
    bundle = tmp_path / "ov_b"
    trained_model_manager.save_bundle(bundle)
    bt = LocalBaselineTracker(db_path=tmp_path / "ov_base.db", min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        model_bundle_dir=bundle,
        baseline_tracker=bt,
        incident_db_path=tmp_path / "ov_inc.db",
        max_pending_batches=2,
        auto_discover_models=False,
    )
    # Deliberately fill bounded queue before starting worker so overflow is deterministic
    assert pipe.submit_flows([_raw_flow("q-1")]) is True
    assert pipe.submit_flows([_raw_flow("q-2")]) is True
    assert pipe.submit_flows([_raw_flow("q-dropped-3"), _raw_flow("q-dropped-4")]) is False

    tel_before = pipe.get_queue_telemetry()
    assert tel_before["degraded_monitoring"] is True
    assert tel_before["batches_dropped_queue_full"] == 1
    assert tel_before["flows_dropped_queue_full"] == 2
    assert tel_before["queue_high_water_mark"] == 2
    # Overload is still active -> cannot clear degraded state prematurely
    assert pipe.acknowledge_degraded_state() is False

    pipe.start()
    pipe.stop(timeout=5.0)

    tel_drained = pipe.get_queue_telemetry()
    assert tel_drained["pending_batches"] == 0
    assert tel_drained["batches_processed"] == 2
    assert tel_drained["recovered_since_overflow"] is True
    assert tel_drained["degraded_monitoring"] is True  # Stays visible until acknowledged

    assert pipe.acknowledge_degraded_state() is True
    tel_ack = pipe.get_queue_telemetry()
    assert tel_ack["degraded_monitoring"] is False
    # Cumulative drop counters stay preserved for auditability
    assert tel_ack["batches_dropped_queue_full"] == 1
    assert tel_ack["flows_dropped_queue_full"] == 2

    snap = pipe.get_dashboard_snapshot()
    ov = compute_overview_metrics(snap, is_demo_data=False)
    assert ov.dropped_batches == 1
    assert ov.dropped_flows == 2

    pipe.shutdown(close_baseline=True, close_incidents=True)
    # No orphan pipeline worker thread should survive shutdown
    assert not any(t.name == "netsentinel-detection-pipeline" and t.is_alive() for t in threading.enumerate())


def test_m14_sqlite_write_failure_survival_and_incident_recovery(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
) -> None:
    """Verify capture/pipeline survive SQLite write errors loudly and recover incidents via backup/restore."""
    bundle = tmp_path / "db_rec_b"
    trained_model_manager.save_bundle(bundle)
    b_db = tmp_path / "base.db"
    i_db = tmp_path / "inc.db"
    bak_db = tmp_path / "inc.db.bak"

    bt = LocalBaselineTracker(db_path=b_db, min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        model_bundle_dir=bundle,
        baseline_tracker=bt,
        incident_db_path=i_db,
        auto_discover_models=False,
    )
    try:
        # Process suspicious flow to seed a persisted incident and backup cleanly
        sus = _raw_flow("sus-rec-1", dst_port=443).model_copy(
            update={
                "flow_duration_ms": 15.0,
                "total_fwd_packets": 350,
                "total_bwd_packets": 0,
                "total_fwd_bytes": 42000,
                "total_bwd_bytes": 0,
                "syn_count": 340,
                "ack_count": 0,
            }
        )
        pipe.process_flows([sus], update_baseline=True)
        store = pipe.deduplicator._store
        assert store is not None
        bkp_res = store.backup_database(bak_db)
        assert bkp_res["ok"] is True

        # Simulate mid-run SQLite write error -> pipeline must not crash and must flag degraded_monitoring
        def _fail_upsert(*args, **kwargs):
            raise sqlite3.OperationalError("simulated disk full during monitoring")

        monkeypatch.setattr(store, "upsert_incident", _fail_upsert)
        out_err = pipe.process_flows([sus.model_copy(update={"flow_id": "sus-rec-2", "src_ip": "10.0.0.99"})], update_baseline=False)
        assert out_err.snapshot is not None
        tel = pipe.get_queue_telemetry()
        assert tel["incident_persistence"]["persistence_degraded"] is True
        assert tel["degraded_monitoring"] is True
    finally:
        pipe.shutdown(close_baseline=True, close_incidents=True)

    # Corrupt live incident DB externally, restore from backup, and confirm DashboardDataService reloads intact data
    i_db.write_bytes(b"CORRUPT_HEADER_M14")
    rst = SQLiteIncidentStore.restore_database(bak_db, i_db)
    assert rst["ok"] is True

    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        models_root=tmp_path,
        model_profile="db_rec_b",
        baseline_db_path=b_db,
        incident_db_path=i_db,
        auto_start_capture=False,
    )
    try:
        st = svc.get_state()
        assert st.snapshot is not None
        assert len(st.snapshot.incident_history) >= 1
    finally:
        svc.shutdown()
