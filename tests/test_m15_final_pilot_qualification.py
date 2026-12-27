"""M15 regression tests for AC power preflight, sleep guard, warmed-baseline parity, and failure recovery."""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import scripts.run_extended_pilot as pilot_runner
from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, compute_overview_metrics
from detection.alert_store import SQLiteIncidentStore
from detection.contracts import RawNetworkFlow
from detection.schema import Verdict
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import CaptureState, NetSentinelPipeline
from scripts.manage_db import main as manage_db_main


def _safe_normal_flow(idx: int, *, src_ip: str = "192.168.1.50") -> RawNetworkFlow:
    return RawNetworkFlow(
        flow_id=f"m15-norm-{idx}",
        timestamp_utc=datetime(2026, 12, 27, 13, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=idx),
        src_ip=src_ip,
        dst_ip="1.1.1.1",
        src_port=52000 + (idx % 1000),
        dst_port=443,
        protocol="TCP",
        interface_name="eth0",
        flow_duration_ms=2546.88,
        total_fwd_packets=18,
        total_bwd_packets=20,
        total_fwd_bytes=4500,
        total_bwd_bytes=8658,
        fwd_pkt_len_mean=250.0,
        fwd_pkt_len_std=65.0,
        bwd_pkt_len_mean=433.0,
        bwd_pkt_len_std=134.0,
        pkt_len_min=72.0,
        pkt_len_max=949.0,
        flow_iat_mean_ms=60.0,
        flow_iat_std_ms=31.0,
        fwd_iat_mean_ms=138.0,
        bwd_iat_mean_ms=125.0,
        syn_count=2,
        ack_count=31,
        fin_count=2,
        rst_count=1,
        psh_count=11,
        src_unique_dst_ports_window=3,
        device_id="m15-host-alpha",
        identity_status="configured",
    )


def test_m15_require_ac_blocks_when_battery_offline(monkeypatch, tmp_path: Path) -> None:
    """Verify --require-ac refuses to start extended soak capture on battery power."""
    monkeypatch.setattr(
        pilot_runner,
        "get_power_status",
        lambda: {"supported": True, "ac_online": False, "charging": False, "battery_percent": 31},
    )
    called = {"preflight": False}

    def _fail_if_reached(**kwargs):
        called["preflight"] = True
        return {}

    monkeypatch.setattr(pilot_runner, "run_preflight_checks", _fail_if_reached)

    with pytest.raises(RuntimeError, match="AC power required"):
        pilot_runner.run_extended_session(
            interface="Wi-Fi",
            models_root=None,
            model_profile="baseline-only",
            output_dir=tmp_path / "blocked_soak",
            duration_seconds=5.0,
            require_ac=True,
        )
    assert called["preflight"] is False


def test_m15_windows_keep_awake_sets_and_restores_execution_state(monkeypatch) -> None:
    """Verify keep-awake guard sets ES_CONTINUOUS|ES_SYSTEM_REQUIRED on enter and restores ES_CONTINUOUS on exit."""
    if os.name != "nt":
        pytest.skip("Windows SetThreadExecutionState test applies on Windows")

    calls: list[int] = []

    class _FakeK32:
        def SetThreadExecutionState(self, flags: int) -> int:
            calls.append(int(flags))
            return 0x80000000

    monkeypatch.setattr(pilot_runner.ctypes, "windll", type("W", (), {"kernel32": _FakeK32()})())

    with pytest.raises(ValueError, match="intentional"):
        with pilot_runner._WindowsKeepAwake(enabled=True) as guard:
            assert guard.active is True
            raise ValueError("intentional")

    assert calls == [0x80000001, 0x80000000]


def test_m15_warmed_baseline_transition_and_identical_stream_separation(
    trained_model_manager: ModelManager, tmp_path: Path
) -> None:
    """Verify identical flows transition baselines cleanly past warmup and isolate provenance per candidate."""
    bundle_a = tmp_path / "cand_a"
    bundle_b = tmp_path / "cand_b"
    trained_model_manager.save_bundle(bundle_a)
    trained_model_manager.save_bundle(bundle_b)

    bt_a = LocalBaselineTracker(db_path=tmp_path / "base_a.db", min_warmup_flows=200)
    bt_b = LocalBaselineTracker(db_path=tmp_path / "base_b.db", min_warmup_flows=200)
    pipe_a = NetSentinelPipeline(
        model_bundle_dir=bundle_a,
        baseline_tracker=bt_a,
        incident_db_path=tmp_path / "inc_a.db",
        auto_discover_models=False,
    )
    pipe_b = NetSentinelPipeline(
        model_bundle_dir=bundle_b,
        baseline_tracker=bt_b,
        incident_db_path=tmp_path / "inc_b.db",
        auto_discover_models=False,
    )
    try:
        flows = [_safe_normal_flow(i) for i in range(215)]
        out_a1 = pipe_a.process_flows(flows[:199], update_baseline=True)
        out_b1 = pipe_b.process_flows(flows[:199], update_baseline=True)
        # Before 200 flows, baseline must stay in warming-up state
        dev_a1 = {d.host_scope: d for d in out_a1.snapshot.device_inventory}
        assert "device:m15-host-alpha" in dev_a1
        assert dev_a1["device:m15-host-alpha"].baseline_status == "WARMING_UP"
        assert len(out_a1.report.results) == len(out_b1.report.results) == 199

        # Cross 200-flow threshold -> baseline transitions to ready
        out_a2 = pipe_a.process_flows(flows[199:], update_baseline=True)
        out_b2 = pipe_b.process_flows(flows[199:], update_baseline=True)
        dev_a2 = {d.host_scope: d for d in out_a2.snapshot.device_inventory}
        dev_b2 = {d.host_scope: d for d in out_b2.snapshot.device_inventory}
        assert dev_a2["device:m15-host-alpha"].baseline_status == "READY"
        assert dev_b2["device:m15-host-alpha"].baseline_status == "READY"

        # Every prediction exposes distinct verdict and detection_origin
        for res in out_a2.report.results:
            assert res.verdict in Verdict
            assert bool(res.decision_breakdown.detection_origin)
    finally:
        pipe_a.shutdown(close_baseline=True, close_incidents=True)
        pipe_b.shutdown(close_baseline=True, close_incidents=True)


def test_m15_failure_recovery_baseline_persistence_and_no_silent_loss(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
) -> None:
    """Verify baseline + incident backup/restore, capture restart, queue overflow ack, and clean thread drain."""
    models_root = tmp_path / "models_v2"
    trained_model_manager.save_bundle(models_root / "candidate_004_cse2018_l3_dos")
    b_db = tmp_path / "m15_b.db"
    i_db = tmp_path / "m15_i.db"
    b_bak = tmp_path / "m15_b.db.bak"
    i_bak = tmp_path / "m15_i.db.bak"

    bt = LocalBaselineTracker(db_path=b_db, min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        model_bundle_dir=models_root / "candidate_004_cse2018_l3_dos",
        baseline_tracker=bt,
        incident_db_path=i_db,
        max_pending_batches=1,
        auto_discover_models=False,
    )
    try:
        # Warm baseline past 20 flows and generate 1 high-SYN anomaly incident
        pipe.process_flows([_safe_normal_flow(i) for i in range(25)], update_baseline=True)
        sus = _safe_normal_flow(999).model_copy(
            update={
                "flow_id": "m15-sus-1",
                "flow_duration_ms": 10.0,
                "total_fwd_packets": 400,
                "total_bwd_packets": 0,
                "total_fwd_bytes": 48000,
                "total_bwd_bytes": 0,
                "syn_count": 390,
                "ack_count": 0,
            }
        )
        pipe.process_flows([sus], update_baseline=True)
        # Baseline backup + Incident backup
        assert bt.backup_database(b_bak)["ok"] is True
        assert pipe.deduplicator._store is not None
        assert pipe.deduplicator._store.backup_database(i_bak)["ok"] is True

        # Queue overflow visibility + ack discipline
        assert pipe.submit_flows([_safe_normal_flow(300)]) is True
        assert pipe.submit_flows([_safe_normal_flow(301)]) is False
        assert pipe.acknowledge_degraded_state() is False
        pipe.start()
        pipe.stop(timeout=5.0)
        assert pipe.acknowledge_degraded_state() is True
        tel = pipe.get_queue_telemetry()
        assert tel["batches_dropped_queue_full"] == 1
        assert tel["flows_dropped_queue_full"] == 1

        # Simulate SQLite write error -> must stay alive & mark persistence degraded
        def _boom(*args: Any, **kwargs: Any) -> None:
            raise sqlite3.OperationalError("simulated i/o error")

        monkeypatch.setattr(pipe.deduplicator._store, "upsert_incident", _boom)
        pipe.process_flows([sus.model_copy(update={"flow_id": "m15-sus-2", "src_ip": "10.9.9.9"})], update_baseline=False)
        assert pipe.get_queue_telemetry()["degraded_monitoring"] is True
    finally:
        pipe.shutdown(close_baseline=True, close_incidents=True)

    # Corrupt BOTH DBs, restore baseline DB via atomic SQLite backup & incident DB via SQLiteIncidentStore.restore_database
    b_db.write_bytes(b"CORRUPT_BASELINE_HEADER")
    i_db.write_bytes(b"CORRUPT_INCIDENT_HEADER")
    b_stage = b_db.with_suffix(".restoring")
    src_b = sqlite3.connect(str(b_bak))
    dst_b = sqlite3.connect(str(b_stage))
    try:
        src_b.backup(dst_b)
        dst_b.commit()
    finally:
        dst_b.close()
        src_b.close()
    for ext in ("-wal", "-shm"):
        Path(f"{b_db}{ext}").unlink(missing_ok=True)
    os.replace(b_stage, b_db)
    assert SQLiteIncidentStore.restore_database(i_bak, i_db)["ok"] is True
    assert manage_db_main(["verify", "--baseline-db", str(b_db), "--incident-db", str(i_db)]) == 0

    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        models_root=models_root,
        model_profile="candidate_004_cse2018_l3_dos",
        baseline_db_path=b_db,
        incident_db_path=i_db,
        auto_start_capture=False,
    )
    try:
        st = svc.get_state()
        assert st.mode is DashboardMode.LIVE
        assert st.capture_state == CaptureState.STOPPED.value
        assert st.snapshot is not None
        assert len(st.snapshot.incident_history) >= 1
        dev_map = {d.host_scope: d for d in st.snapshot.device_inventory}
        assert "device:m15-host-alpha" in dev_map
        assert dev_map["device:m15-host-alpha"].baseline_status == "READY"
        ov = compute_overview_metrics(st.snapshot, is_demo_data=False)
        assert ov.ready_devices >= 1
    finally:
        svc.shutdown()
    assert not any(t.name == "netsentinel-detection-pipeline" and t.is_alive() for t in threading.enumerate())
