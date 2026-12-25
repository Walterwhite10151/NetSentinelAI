"""M9 regression tests: queue recovery/acknowledgment, concurrent counter integrity,
sub-attack operational accounting, and 4-mode startup resilience.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, compute_overview_metrics
from detection.contracts import FlowMetadata, ProcessedFlowBatch, RawNetworkFlow
from detection.detection_engine import DetectionEngine
from detection.evaluation import evaluate_operational_flows
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelIntegrityError, ModelManager, SchemaValidationError
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from tests.helpers.synthetic_data import generate_synthetic_flows


def _sample_flow(idx: int, *, src_ip: str = "10.0.0.5", dst_port: int = 443, identity_status: str = "verified_syn_no_mac", src_mac: str | None = None) -> RawNetworkFlow:
    t0 = datetime(2026, 3, 2, 18, 0, 0, tzinfo=timezone.utc)
    return RawNetworkFlow(
        flow_id=f"m9-flow-{idx}",
        timestamp_utc=t0 + timedelta(milliseconds=idx),
        src_ip=src_ip,
        dst_ip="93.184.216.34",
        src_port=40000 + (idx % 20000),
        dst_port=dst_port,
        protocol="TCP",
        flow_duration_ms=25.0,
        total_fwd_packets=3,
        total_bwd_packets=2,
        total_fwd_bytes=240,
        total_bwd_bytes=300,
        fwd_pkt_len_mean=80.0,
        bwd_pkt_len_mean=150.0,
        pkt_len_min=60.0,
        pkt_len_max=180.0,
        syn_count=1,
        ack_count=4,
        fin_count=2,
        identity_status=identity_status,
        src_mac=src_mac,
    )


def test_m9_degraded_monitoring_recovery_and_acknowledgment(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Degraded warning refuses ack while active, marks RECOVERED after drain, and clears cleanly on ack."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m9_rec.db", min_warmup_flows=20)
    gate = threading.Event()

    class _ControlledSlowEngine(DetectionEngine):
        def analyze_batch(self, batch, metadata=None, update_baseline=True):
            if not gate.is_set():
                time.sleep(0.08)
            return super().analyze_batch(batch, metadata=metadata, update_baseline=update_baseline)

    eng = _ControlledSlowEngine(model_manager=trained_model_manager, baseline_tracker=bt, explain_mode="none")
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        detection_engine=eng,
        max_pending_batches=2,
        auto_discover_models=False,
    )
    dash = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
    dash.attach_pipeline(pipe)

    pipe.start()
    dropped = 0
    for b in range(10):
        ok = pipe.submit_flows([_sample_flow(b * 2), _sample_flow(b * 2 + 1)])
        if not ok:
            dropped += 1
    assert dropped > 0

    tel_active = pipe.get_queue_telemetry()
    assert tel_active["active_overload"] is True
    assert tel_active["degraded_monitoring"] is True
    assert tel_active["recovered_since_overflow"] is False
    # Cannot dismiss degraded warning while queue overload is still active
    assert pipe.acknowledge_degraded_state() is False

    # Let worker drain fast and process a healthy follow-up batch cleanly
    gate.set()
    pipe._pending_queue.join()
    assert pipe.submit_flows([_sample_flow(999)], block=True, timeout=2.0) is True
    pipe._pending_queue.join()

    tel_rec = pipe.get_queue_telemetry()
    assert tel_rec["pending_batches"] == 0
    assert tel_rec["active_overload"] is False
    assert tel_rec["recovered_since_overflow"] is True
    assert tel_rec["can_acknowledge_degraded"] is True
    assert tel_rec["degraded_monitoring"] is True
    assert any("RECOVERED" in r for r in tel_rec["degraded_reasons"])

    state_before_ack = dash.get_state()
    ov_before = compute_overview_metrics(state_before_ack.snapshot, is_demo_data=False)
    assert ov_before.recovered_since_overflow is True
    assert ov_before.active_overload is False

    # Acknowledge after recovery -> banner clears while cumulative counters remain preserved
    state_after_ack = dash.acknowledge_degraded_monitoring()
    tel_ack = pipe.get_queue_telemetry()
    assert tel_ack["degraded_monitoring"] is False
    assert tel_ack["batches_dropped_queue_full"] == dropped
    assert tel_ack["flows_dropped_queue_full"] == dropped * 2
    assert not any("DEGRADED MONITORING" in w for w in state_after_ack.warnings)

    pipe.stop(timeout=3.0)
    bt.close()


def test_m9_concurrent_multi_producer_counter_conservation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Queue counters must remain exact under concurrent multi-producer submissions and bounded drops."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m9_conc.db", min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        max_pending_batches=4,
        auto_discover_models=False,
    )
    pipe.start()
    lock = threading.Lock()
    client_accepted = [0]
    client_dropped = [0]

    def worker(tid: int) -> None:
        for i in range(10):
            ok = pipe.submit_flows([_sample_flow(tid * 100 + i * 2), _sample_flow(tid * 100 + i * 2 + 1)])
            with lock:
                if ok:
                    client_accepted[0] += 1
                else:
                    client_dropped[0] += 1

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    pipe.stop(timeout=5.0)
    tel = pipe.get_queue_telemetry()
    assert tel["pending_batches"] == 0
    assert tel["batches_submitted"] == 40
    assert tel["batches_processed"] == client_accepted[0]
    assert tel["batches_dropped_queue_full"] == client_dropped[0]
    assert tel["flows_submitted"] == 80
    assert tel["flows_processed"] + tel["flows_dropped_queue_full"] == 80
    bt.close()


def test_m9_collector_packet_drop_surfaces_in_dashboard_warnings(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Collector-level packet drops before flow emission must surface explicitly in dashboard warnings."""
    class _DroppingCollector:
        is_running = False
        def start(self, interface=None):
            pass
        def stop(self):
            pass
        def collect_batch(self, max_flows=100, timeout_sec=1.0):
            return []
        def get_metrics(self):
            return {"packets_captured": 100, "packets_dropped_queue_full": 15, "capture_errors": 0}

    bt = LocalBaselineTracker(db_path=tmp_path / "m9_coldrop.db", min_warmup_flows=20)
    pipe = NetSentinelPipeline(
        collector=_DroppingCollector(),
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        auto_discover_models=False,
    )
    dash = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
    dash.attach_pipeline(pipe)
    state = dash.get_state()
    assert any("COLLECTOR OVERFLOW" in w and "15" in w for w in state.warnings)
    bt.close()


def test_m9_startup_resilience_all_four_modes(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Verify startup with valid bundle, no model, incompatible bundle, and capture permission error."""
    bundle_dir = tmp_path / "valid_bundle"
    trained_model_manager.save_bundle(bundle_dir)

    # 1. Valid bundle
    bt1 = LocalBaselineTracker(db_path=tmp_path / "s1.db", min_warmup_flows=20)
    pipe1 = NetSentinelPipeline(model_bundle_dir=bundle_dir, baseline_tracker=bt1, auto_discover_models=False)
    assert pipe1.ml_available is True
    assert pipe1.get_dashboard_snapshot().passive_only is True
    bt1.close()

    # 2. Missing model -> safe baseline-only mode
    missing_dir = tmp_path / "no_model_here"
    missing_dir.mkdir()
    bt2 = LocalBaselineTracker(db_path=tmp_path / "s2.db", min_warmup_flows=20)
    pipe2 = NetSentinelPipeline(model_bundle_dir=missing_dir, baseline_tracker=bt2, auto_discover_models=False)
    assert pipe2.ml_available is False
    assert pipe2.model_load_error is not None
    out2 = pipe2.process_flows([_sample_flow(1)])
    assert out2.report is not None and out2.ml_available is False
    assert out2.snapshot.model_evidence_summary.bundle_version == "unavailable-baseline-only"
    bt2.close()

    # 3. Incompatible model bundle -> rejected by ModelManager, clean fallback on pipeline
    bad_dir = tmp_path / "bad_bundle"
    bad_dir.mkdir()
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest["schema_hash"] = "0" * 64
    (bad_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    try:
        ModelManager.load_bundle(bad_dir, verify_checksums=False)
        raise AssertionError("Expected incompatible bundle schema hash to fail.")
    except (ModelIntegrityError, SchemaValidationError):
        pass
    bt3 = LocalBaselineTracker(db_path=tmp_path / "s3.db", min_warmup_flows=20)
    pipe3 = NetSentinelPipeline(model_bundle_dir=bad_dir, baseline_tracker=bt3, auto_discover_models=False)
    assert pipe3.ml_available is False
    assert pipe3.model_load_error is not None
    bt3.close()

    # 4. No network capture permissions -> clear error state, no crash, no DEMO fallback
    from types import SimpleNamespace

    class _DeniedCollector:
        config = SimpleNamespace(interface=None)
        is_running = False
        def start(self, interface=None):
            raise PermissionError("Npcap/raw capture requires elevated privileges.")
        def stop(self):
            pass
        def collect_batch(self, max_flows=100, timeout_sec=1.0):
            return []
        def get_metrics(self):
            return {"packets_captured": 0, "packets_dropped_queue_full": 0, "capture_errors": 1}

    bt4 = LocalBaselineTracker(db_path=tmp_path / "s4.db", min_warmup_flows=20)
    pipe4 = NetSentinelPipeline(
        collector=_DeniedCollector(),
        model_bundle_dir=bundle_dir,
        baseline_tracker=bt4,
        auto_discover_models=False,
    )
    dash4 = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe4, auto_start_capture=False)
    dash4.attach_pipeline(pipe4)
    state4 = dash4.start_live_capture()
    assert state4.mode is DashboardMode.LIVE
    assert state4.capture_state == "error"
    assert state4.capture_error and "elevated privileges" in state4.capture_error
    assert any("Live capture error" in w for w in state4.warnings)
    pipe4.shutdown()
    bt4.close()


def test_m9_operational_eval_conserves_subattacks_and_normal_separately(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Verify exact flow-count conservation when reporting GoldenEye, Slowloris, and Normal separately."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m9_eval.db", min_warmup_flows=20)
    de = DetectionEngine(model_manager=trained_model_manager, baseline_tracker=bt, explain_mode="none")
    df, y = generate_synthetic_flows(n_per_class=10, seed=99)
    dos_rows = df[y == "DOS_DDOS"].iloc[:4]
    norm_rows = df[y == "NORMAL"].iloc[:3]

    feat_cols = list(CANONICAL_FEATURE_NAMES)
    metas = [FlowMetadata(flow_id=f"d-{i}") for i in range(4)] + [FlowMetadata(flow_id=f"n-{i}") for i in range(3)]
    feats = [dos_rows[feat_cols].iloc[i].tolist() for i in range(4)] + [
        norm_rows[feat_cols].iloc[i].tolist() for i in range(3)
    ]
    res = de.analyze_batch(ProcessedFlowBatch(records=metas, features=feats)).results
    full_rep = evaluate_operational_flows(
        scenario_name="mixed_dos_normal",
        true_labels=["DOS_DDOS"] * 4 + ["NORMAL"] * 3,
        results=res,
        excluded_labels=["NORMAL"],
    )
    assert full_rep.total_flows == 8
    ge_rep = evaluate_operational_flows(scenario_name="goldeneye_sub", true_labels=["DOS_DDOS"] * 2, results=res[:2])
    sl_rep = evaluate_operational_flows(scenario_name="slowloris_sub", true_labels=["DOS_DDOS"] * 2, results=res[2:4])
    norm_rep = evaluate_operational_flows(
        scenario_name="normal_sub",
        true_labels=["NORMAL"] * 3,
        results=res[4:7],
        excluded_labels=["NORMAL"],
    )
    assert ge_rep.total_flows + sl_rep.total_flows + norm_rep.total_flows == full_rep.total_flows
    bt.close()


def test_m9_mac_derived_identity_never_verified_and_passive_only(tmp_path: Path):
    """MAC observation alone must classify under MAC-derived, never verified devices, with passive_only=True."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m9_id.db", min_warmup_flows=20)
    pipe = NetSentinelPipeline(baseline_tracker=bt, auto_discover_models=False)
    mac_flow = _sample_flow(10, identity_status="unspecified", dst_port=443).model_copy(
        update={"verified_mac": "00:11:22:33:44:55"}
    )
    out = pipe.process_flows([mac_flow])
    assert out.snapshot.passive_only is True
    assert out.report is not None
    assert out.report.results[0].baseline_context.identity_source == "mac_derived"
    ov = compute_overview_metrics(out.snapshot, is_demo_data=False)
    assert ov.mac_derived_devices == 1
    assert ov.verified_devices == 0
    bt.close()
