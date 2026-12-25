"""M8 regression tests for evaluation conservation, DoS miss accounting, queue telemetry, and degraded monitoring."""

from __future__ import annotations

import logging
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
from detection.model_manager import ModelManager
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from detection.session_context import SessionContextTracker
from tests.helpers.synthetic_data import generate_synthetic_flows


def _idx(name: str) -> int:
    return CANONICAL_FEATURE_NAMES.index(name)


def _sample_row(cls_name: str, seed: int = 2026) -> list[float]:
    df, y = generate_synthetic_flows(n_per_class=25, seed=seed)
    row = df[y == cls_name].iloc[-1]
    return [float(row[c]) for c in CANONICAL_FEATURE_NAMES]


def _one_pkt_ack(fin: bool = False, rst: bool = False) -> list[float]:
    vec = [0.0] * len(CANONICAL_FEATURE_NAMES)
    vec[_idx("total_fwd_packets")] = 1.0
    vec[_idx("total_bwd_packets")] = 0.0
    vec[_idx("total_fwd_bytes")] = 40.0
    vec[_idx("fwd_packet_len_mean")] = 40.0
    vec[_idx("packet_len_min")] = 40.0
    vec[_idx("packet_len_max")] = 40.0
    vec[_idx("ack_flag_ratio")] = 1.0
    vec[_idx("fin_flag_ratio")] = 1.0 if fin else 0.0
    vec[_idx("rst_flag_ratio")] = 1.0 if rst else 0.0
    vec[_idx("is_tcp")] = 1.0
    vec[_idx("src_unique_dst_ports_window")] = 1.0
    return vec


def test_operational_evaluation_conservation_and_origin_separation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Evaluation must conserve every flow in N and separate direct ML from session-inherited correlations."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m8_eval.db", min_warmup_flows=20)
    sct = SessionContextTracker(max_sessions=100, context_ttl_seconds=10.0)
    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        session_context_tracker=sct,
        explain_mode="none",
    )

    t0 = datetime(2026, 3, 2, 15, 0, 0, tzinfo=timezone.utc)
    atk_vec = _sample_row("BRUTE_FORCE")
    norm_vec = _sample_row("NORMAL")
    tail_vec = _one_pkt_ack(fin=True)

    m_atk = FlowMetadata(
        flow_id="atk-parent",
        timestamp_utc=t0,
        src_ip="172.31.69.29",
        dst_ip="18.219.211.138",
        src_port=51000,
        dst_port=8080,
        protocol="TCP",
        identity_status="verified_syn_no_mac",
    )
    m_atk_tail = FlowMetadata(
        flow_id="atk-tail",
        timestamp_utc=t0 + timedelta(milliseconds=float(atk_vec[_idx("flow_duration_ms")]) + 2.0),
        src_ip="18.219.211.138",
        dst_ip="172.31.69.29",
        src_port=8080,
        dst_port=51000,
        protocol="TCP",
        identity_status="unverified_midstream",
    )
    m_norm = FlowMetadata(
        flow_id="norm-parent",
        timestamp_utc=t0 + timedelta(seconds=1),
        src_ip="172.31.69.29",
        dst_ip="93.184.216.34",
        src_port=51001,
        dst_port=443,
        protocol="TCP",
        identity_status="verified_syn_no_mac",
    )
    m_unpaired_norm = FlowMetadata(
        flow_id="norm-orphan",
        timestamp_utc=t0 + timedelta(seconds=2),
        src_ip="93.184.216.34",
        dst_ip="172.31.69.29",
        src_port=443,
        dst_port=51999,
        protocol="TCP",
        identity_status="unverified_midstream",
    )

    rep = engine.analyze_batch(
        ProcessedFlowBatch(
            records=[m_atk, m_atk_tail, m_norm, m_unpaired_norm],
            features=[atk_vec, tail_vec, norm_vec, tail_vec],
        ),
        update_baseline=True,
    )
    results = rep.results
    assert results[0].decision_breakdown.detection_origin == "direct_ml"
    assert results[1].decision_breakdown.detection_origin == "session_context_inherited"
    assert results[3].decision_breakdown.detection_origin == "uncertain_missing_context"
    assert results[3].verdict is Verdict.UNCERTAIN_REVIEW

    eval_rep = evaluate_operational_flows(
        scenario_name="m8_conservation_test",
        true_labels=["BOTNET", "BOTNET", "NORMAL", "NORMAL"],
        results=results,
        excluded_labels=["DOS_DDOS"],
    )
    # Strict conservation: all 5 flows accounted for (4 analyzed + 1 excluded)
    assert eval_rep.total_flows == 5
    assert eval_rep.tp_total == 2
    assert eval_rep.tp_direct_ml == 1
    assert eval_rep.tp_session_inherited == 1
    assert eval_rep.excluded_on_positive == 1
    assert eval_rep.tn_resolved == 1
    assert eval_rep.negative_non_normal_abstain == 1
    # Direct ML recall excludes session-inherited tails and counts excluded positive as miss: 1 / 3
    assert eval_rep.direct_ml_recall == round(1 / 3, 6)
    # Operational recall counts 2 / 3 (NOT 2 / 2!)
    assert eval_rep.operational_recall == round(2 / 3, 6)
    # Conventional recall only looks at resolved non-excluded predictions (2 / 2 = 1.0) and explicitly reports excluded=2
    assert eval_rep.conventional_evaluated_count == 3
    assert eval_rep.conventional_excluded_abstain_count == 2
    assert eval_rep.conventional_recall == 1.0
    bt.close()


def test_queue_overflow_telemetry_degraded_monitoring_and_safe_shutdown(
    trained_model_manager: ModelManager, tmp_path: Path, caplog
):
    """Queue overflow must log loudly, populate complete telemetry, trigger DEGRADED MONITORING in dashboard, and drain safely."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m8_queue.db", min_warmup_flows=20)

    class _SlowEngine(DetectionEngine):
        def analyze_batch(self, batch, metadata=None, update_baseline=True):
            time.sleep(0.08)
            return super().analyze_batch(batch, metadata=metadata, update_baseline=update_baseline)

    slow_engine = _SlowEngine(model_manager=trained_model_manager, baseline_tracker=bt, explain_mode="none")
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        detection_engine=slow_engine,
        max_pending_batches=2,
        auto_discover_models=False,
    )
    dash = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
    dash.attach_pipeline(pipe)

    t0 = datetime(2026, 3, 2, 16, 0, 0, tzinfo=timezone.utc)
    mk_flow = lambda idx: RawNetworkFlow(
        flow_id=f"qflow-{idx}",
        timestamp_utc=t0 + timedelta(milliseconds=idx),
        src_ip="10.0.0.5",
        dst_ip="93.184.216.34",
        src_port=40000 + idx,
        dst_port=443,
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
        identity_status="verified_syn_no_mac",
    )

    caplog.set_level(logging.WARNING, logger="detection.pipeline")
    pipe.start()
    accepted = 0
    dropped = 0
    for b_idx in range(10):
        batch = [mk_flow(b_idx * 2), mk_flow(b_idx * 2 + 1)]
        if pipe.submit_flows(batch):
            accepted += 1
        else:
            dropped += 1

    assert dropped > 0
    assert accepted >= 2
    assert any("monitoring DEGRADED" in rec.message for rec in caplog.records)

    tel_before_stop = pipe.get_queue_telemetry()
    assert tel_before_stop["batches_submitted"] == 10
    assert tel_before_stop["flows_submitted"] == 20
    assert tel_before_stop["batches_dropped_queue_full"] == dropped
    assert tel_before_stop["flows_dropped_queue_full"] == dropped * 2
    assert tel_before_stop["queue_high_water_mark"] == 2
    assert tel_before_stop["degraded_monitoring"] is True
    assert any("Bounded queue overflow" in r for r in tel_before_stop["degraded_reasons"])

    state = dash.get_state()
    assert state.snapshot is not None
    assert any("DEGRADED MONITORING" in w for w in state.warnings)
    overview = compute_overview_metrics(state.snapshot, is_demo_data=False)
    assert overview.degraded_monitoring is True
    assert overview.dropped_batches == dropped
    assert overview.dropped_flows == dropped * 2
    assert overview.queue_high_water_mark == 2

    pipe.stop(timeout=3.0)
    tel_after_stop = pipe.get_queue_telemetry()
    assert tel_after_stop["pending_batches"] == 0
    assert tel_after_stop["batches_processed"] == accepted
    assert tel_after_stop["flows_processed"] == accepted * 2
    assert pipe._worker_thread is None
    bt.close()


def test_dos_baseline_poisoning_and_alert_origin_preservation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Session-correlated attacks must preserve detection_origin in alerts and never poison baselines."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m8_poison.db", min_warmup_flows=5)
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        auto_discover_models=False,
    )
    t0 = datetime(2026, 3, 2, 17, 0, 0, tzinfo=timezone.utc)
    norm_vec = _sample_row("NORMAL")
    warm_batch = ProcessedFlowBatch(
        records=[
            FlowMetadata(
                flow_id=f"w-{i}",
                timestamp_utc=t0 + timedelta(seconds=i),
                src_ip="10.2.0.5",
                dst_ip="93.184.216.34",
                src_port=52000 + i,
                dst_port=443,
                protocol="TCP",
                device_id="host-m8",
                identity_status="configured",
            )
            for i in range(6)
        ],
        features=[norm_vec] * 6,
    )
    pipe.detection_engine.analyze_batch(warm_batch, update_baseline=True)
    obs_before = bt.get_scope_summary("device:host-m8")["observed_flows"]

    dos_vec = _sample_row("BRUTE_FORCE")
    dos_dur = float(dos_vec[_idx("flow_duration_ms")])
    tail_vec = _one_pkt_ack(fin=True)
    m0 = FlowMetadata(
        flow_id="dos-p0",
        timestamp_utc=t0 + timedelta(seconds=20),
        src_ip="10.2.0.5",
        dst_ip="18.219.211.138",
        src_port=52100,
        dst_port=80,
        protocol="TCP",
        device_id="host-m8",
        identity_status="configured",
    )
    m1 = FlowMetadata(
        flow_id="dos-tail",
        timestamp_utc=t0 + timedelta(seconds=20, milliseconds=dos_dur + 2.0),
        src_ip="18.219.211.138",
        dst_ip="10.2.0.5",
        src_port=80,
        dst_port=52100,
        protocol="TCP",
        identity_status="unverified_midstream",
    )
    rep = pipe.detection_engine.analyze_batch(
        ProcessedFlowBatch(records=[m0, m1], features=[dos_vec, tail_vec]),
        update_baseline=True,
    )
    r0, r1 = rep.results[0], rep.results[1]
    assert r0.verdict is Verdict.MALICIOUS
    assert r1.verdict is Verdict.MALICIOUS
    assert r0.baseline_context.updated_baseline is False
    assert r1.baseline_context.updated_baseline is False
    assert bt.get_scope_summary("device:host-m8")["observed_flows"] == obs_before

    alert_tail = pipe._build_alert(
        result=r1,
        raw_flow=None,
        meta=m1,
        ml_available=True,
        interface_name="eth0",
    )
    assert alert_tail.supervised_evidence["detection_origin"] == "session_context_inherited"
    pipe.stop(timeout=2.0)
    bt.close()
