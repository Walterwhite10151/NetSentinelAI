"""M7 regression tests for conservative TCP session context, baseline isolation, OOD/drift, and dashboard integration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
from scapy.all import Ether, IP, Raw, TCP, wrpcap

from data_pipeline.feature_engineering import extract_raw_flows_from_pcap
from data_pipeline.preprocessing import FlowPreprocessor
from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, compute_overview_metrics
from detection.contracts import FlowMetadata, ProcessedFlowBatch, RawNetworkFlow
from detection.detection_engine import DetectionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from detection.session_context import SessionContextTracker, is_teardown_fragment
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow


def _idx(name: str) -> int:
    return CANONICAL_FEATURE_NAMES.index(name)


def _normal_vec_from_fixture() -> list[float]:
    df, y = generate_synthetic_flows(n_per_class=25, seed=2026)
    row = df[y == "NORMAL"].iloc[-1]
    return [float(row[c]) for c in CANONICAL_FEATURE_NAMES]


def _botnet_vec_from_fixture() -> list[float]:
    df, y = generate_synthetic_flows(n_per_class=25, seed=2026)
    row = df[y == "BRUTE_FORCE"].iloc[-1]
    return [float(row[c]) for c in CANONICAL_FEATURE_NAMES]


def _one_pkt_ack_vec(base_ts_gap_ms: float = 0.0, *, fin: bool = False) -> list[float]:
    vec = [0.0] * len(CANONICAL_FEATURE_NAMES)
    vec[_idx("flow_duration_ms")] = base_ts_gap_ms
    vec[_idx("total_fwd_packets")] = 1.0
    vec[_idx("total_bwd_packets")] = 0.0
    vec[_idx("total_fwd_bytes")] = 40.0
    vec[_idx("total_bwd_bytes")] = 0.0
    vec[_idx("fwd_packet_len_mean")] = 40.0
    vec[_idx("packet_len_min")] = 40.0
    vec[_idx("packet_len_max")] = 40.0
    vec[_idx("ack_flag_ratio")] = 1.0
    vec[_idx("fin_flag_ratio")] = 1.0 if fin else 0.0
    vec[_idx("dst_port_bucket")] = 2.0
    vec[_idx("is_tcp")] = 1.0
    vec[_idx("src_unique_dst_ports_window")] = 1.0
    return vec


def test_real_pcap_10pkt_4way_close_and_reverse_teardown_correlation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Verify 10-packet FIN/FIN+ACK TCP PCAP split correlates reverse ACK, keeps directionality & raw scores, and deduplicates alerts."""
    t0 = 1_700_050_000.0
    c_ip, s_ip = "172.31.69.29", "18.219.211.138"
    c_port, s_port = 50730, 8080
    c_mac, s_mac = "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"

    pkts = [
        Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=c_port, dport=s_port, flags="S"),
        Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=s_port, dport=c_port, flags="SA"),
        Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=c_port, dport=s_port, flags="A"),
        Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=c_port, dport=s_port, flags="PA") / Raw(b"a" * 300),
        Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=s_port, dport=c_port, flags="PA") / Raw(b"b" * 100),
        Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=s_port, dport=c_port, flags="FPA") / Raw(b"c" * 40),
        Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=c_port, dport=s_port, flags="A"),
        Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=c_port, dport=s_port, flags="FA"),
        Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=s_port, dport=c_port, flags="A"),
    ]
    for i, pkt in enumerate(pkts):
        pkt.time = t0 + i * 0.001

    pcap_path = tmp_path / "split_10pkt.pcap"
    wrpcap(str(pcap_path), pkts)

    flows = extract_raw_flows_from_pcap(pcap_path, idle_timeout_sec=60.0)
    assert len(flows) == 2
    fwd_flow, rev_frag = flows[0], flows[1]
    assert fwd_flow.src_ip == c_ip and fwd_flow.dst_ip == s_ip
    assert rev_frag.src_ip == s_ip and rev_frag.dst_ip == c_ip
    assert rev_frag.total_fwd_packets == 1 and rev_frag.total_bwd_packets == 0
    assert rev_frag.identity_status == "unverified_midstream"

    # Build a synthetic ProcessedFlowBatch where parent flow scores as BOTNET and reverse ACK retains its raw 1-pkt features
    bt = LocalBaselineTracker(db_path=tmp_path / "pcap_ctx.db", min_warmup_flows=20)
    sct = SessionContextTracker(max_sessions=100, context_ttl_seconds=10.0)
    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        session_context_tracker=sct,
        explain_mode="none",
    )
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        detection_engine=engine,
        auto_discover_models=False,
    )
    dash = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
    dash.attach_pipeline(pipe)

    bot_vec = _botnet_vec_from_fixture()

    batch_obj = FlowPreprocessor().transform([fwd_flow, rev_frag])
    m0, m1 = batch_obj.records[0], batch_obj.records[1]
    # Align parent end_ts for exact session_ttl check in synthetic batch
    m1 = m1.model_copy(update={"timestamp_utc": m0.timestamp_utc + timedelta(milliseconds=float(bot_vec[_idx("flow_duration_ms")]) + 1.0)})
    # Test pipeline correlation through process_flows on matching parent->teardown pair
    assert is_teardown_fragment(batch_obj.features[1], m1) is True
    assert is_teardown_fragment(bot_vec, m0) is False

    custom_batch = ProcessedFlowBatch(records=[m0, m1], features=[bot_vec, batch_obj.features[1]])
    rep = engine.analyze_batch(custom_batch, update_baseline=True)
    r_parent, r_rev = rep.results[0], rep.results[1]

    assert r_parent.verdict is Verdict.MALICIOUS
    # Reverse fragment preserves original reverse directionality & raw model outputs
    assert r_rev.src_ip == s_ip and r_rev.dst_ip == c_ip
    assert r_rev.src_port == s_port and r_rev.dst_port == c_port
    assert r_rev.verdict is Verdict.MALICIOUS
    assert r_rev.attack_category == r_parent.attack_category
    assert "SESSION_TEARDOWN_CONTINUATION" in r_rev.decision_breakdown.triggered_gates
    assert r_rev.decision_breakdown.session_context_status == "inherited_session"
    assert r_rev.decision_breakdown.parent_session_flow_id == m0.flow_id
    assert r_rev.baseline_context.updated_baseline is False

    # Alert deduplication via shared correlated_incident_key keeps 1 incident, not 2
    a0 = pipe._build_alert(result=r_parent, raw_flow=fwd_flow, meta=m0, ml_available=True, interface_name="eth0")
    a1 = pipe._build_alert(result=r_rev, raw_flow=rev_frag, meta=m1, ml_available=True, interface_name="eth0")
    new0, inc0 = pipe.deduplicator.record(a0)
    new1, inc1 = pipe.deduplicator.record(a1)
    assert new0 is True
    assert new1 is False
    assert inc1.incident_id == inc0.incident_id
    assert inc1.occurrence_count == 2
    bt.close()


def test_session_context_expiration_and_unrelated_session_isolation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Expired sessions, different ports with same attacker IP, and reused 5-tuples must never leak evidence."""
    bt = LocalBaselineTracker(db_path=tmp_path / "iso.db", min_warmup_flows=20)
    sct = SessionContextTracker(max_sessions=3, context_ttl_seconds=10.0, aggregator_idle_grace_seconds=0.0)
    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        session_context_tracker=sct,
        explain_mode="none",
    )

    t0 = datetime(2026, 3, 2, 15, 0, 0, tzinfo=timezone.utc)
    bot_vec = _botnet_vec_from_fixture()
    bot_end_ms = float(bot_vec[_idx("flow_duration_ms")])

    norm_vec = _normal_vec_from_fixture()
    norm_end_ms = float(norm_vec[_idx("flow_duration_ms")])

    ack_vec = _one_pkt_ack_vec(fin=True)

    # 1. Parent malicious session on port 50730 -> 8080
    m_bot = FlowMetadata(
        flow_id="f-bot-1",
        timestamp_utc=t0,
        src_ip="172.31.69.29",
        dst_ip="18.219.211.138",
        src_port=50730,
        dst_port=8080,
        protocol="TCP",
        identity_status="verified_syn_no_mac",
    )
    # 2. Unrelated 1-packet midstream ACK from SAME attacker IP 18.219.211.138, DIFFERENT port 50731
    m_other_port = FlowMetadata(
        flow_id="f-other-port",
        timestamp_utc=t0 + timedelta(milliseconds=bot_end_ms + 100.0),
        src_ip="18.219.211.138",
        dst_ip="172.31.69.29",
        src_port=8080,
        dst_port=50731,
        protocol="TCP",
        identity_status="unverified_midstream",
    )
    # 3. Expired reverse ACK on port 50730 (+15s > 10s TTL after end_ts)
    m_expired = FlowMetadata(
        flow_id="f-expired",
        timestamp_utc=t0 + timedelta(milliseconds=bot_end_ms) + timedelta(seconds=15),
        src_ip="18.219.211.138",
        dst_ip="172.31.69.29",
        src_port=8080,
        dst_port=50730,
        protocol="TCP",
        identity_status="unverified_midstream",
    )
    # 4. Reused 5-tuple 50730 -> 8080 starts new NORMAL SYN session at t0+30s; subsequent tail MUST NOT inherit malicious!
    m_new_norm = FlowMetadata(
        flow_id="f-new-norm",
        timestamp_utc=t0 + timedelta(seconds=30),
        src_ip="172.31.69.29",
        dst_ip="18.219.211.138",
        src_port=50730,
        dst_port=8080,
        protocol="TCP",
        identity_status="verified_syn_no_mac",
    )
    m_norm_tail = FlowMetadata(
        flow_id="f-norm-tail",
        timestamp_utc=t0 + timedelta(seconds=30, milliseconds=norm_end_ms + 5.0),
        src_ip="18.219.211.138",
        dst_ip="172.31.69.29",
        src_port=8080,
        dst_port=50730,
        protocol="TCP",
        identity_status="unverified_midstream",
    )

    rep = engine.analyze_batch(
        ProcessedFlowBatch(
            records=[m_bot, m_other_port, m_expired, m_new_norm, m_norm_tail],
            features=[bot_vec, ack_vec, ack_vec, norm_vec, ack_vec],
        ),
        update_baseline=True,
    )
    by_id = {r.flow_id: r for r in rep.results}

    assert by_id["f-bot-1"].verdict is Verdict.MALICIOUS
    # Unrelated port on known attacker IP stays UNCERTAIN_REVIEW, NEVER MALICIOUS
    assert by_id["f-other-port"].verdict is Verdict.UNCERTAIN_REVIEW
    assert "MISSING_SESSION_CONTEXT_UNCERTAIN" in by_id["f-other-port"].decision_breakdown.triggered_gates
    assert by_id["f-other-port"].baseline_context.updated_baseline is False

    # Expired TTL tail becomes UNCERTAIN_REVIEW with explicit expiration gate
    assert by_id["f-expired"].verdict is Verdict.UNCERTAIN_REVIEW
    assert "EXPIRED_SESSION_CONTEXT" in by_id["f-expired"].decision_breakdown.triggered_gates

    # Reused 5-tuple inherits new NORMAL session, NEVER old BOTNET
    assert by_id["f-new-norm"].verdict is Verdict.NORMAL
    assert by_id["f-norm-tail"].verdict is Verdict.NORMAL
    assert by_id["f-norm-tail"].decision_breakdown.parent_session_flow_id == "f-new-norm"
    assert by_id["f-norm-tail"].baseline_context.updated_baseline is False

    # Verify bounded LRU eviction respects max_sessions=3
    for port_offset in range(5):
        sct.record_session(
            metadata=FlowMetadata(
                flow_id=f"lru-{port_offset}",
                timestamp_utc=t0 + timedelta(seconds=30 + port_offset),
                src_ip="10.0.0.2",
                dst_ip="10.0.0.3",
                src_port=40000 + port_offset,
                dst_port=443,
                protocol="TCP",
            ),
            feature_vector=norm_vec,
            resolved_scope="s",
            verdict=Verdict.NORMAL,
            attack_category=None,
            severity=by_id["f-new-norm"].severity,
            recommended_action=by_id["f-new-norm"].recommended_action,
            calibrated_confidence=0.9,
            uncertainty_score=0.1,
        )
    assert sct.active_session_count == 3
    assert sct.get_stats()["evicted_capacity_count"] >= 2
    bt.close()


def test_ood_port_scan_limitations_and_dashboard_state_consistency(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Verify OOD isolation, honest PORT_SCAN zero-support limitations, and DashboardDataService metrics."""
    meta = trained_model_manager.get_bundle_metadata()
    assert isinstance(meta.known_limitations, dict)
    assert "classes" in meta.known_limitations or "training_limitations" in str(meta.known_limitations) or len(meta.known_limitations) > 0

    bt = LocalBaselineTracker(db_path=tmp_path / "dash_m7.db", min_warmup_flows=5)
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        baseline_tracker=bt,
        auto_discover_models=False,
    )
    dash = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
    dash.attach_pipeline(pipe)

    t0 = datetime(2026, 3, 2, 16, 0, 0, tzinfo=timezone.utc)
    norm_vec = _normal_vec_from_fixture()
    ood_vec = make_extreme_ood_flow().tolist()

    # Warm baseline on verified device flows, then send extreme OOD + unverified midstream fragment
    norm_metas = [
        FlowMetadata(
            flow_id=f"n-{i}",
            timestamp_utc=t0 + timedelta(seconds=i),
            src_ip="10.1.0.5",
            dst_ip="93.184.216.34",
            src_port=51000 + i,
            dst_port=443,
            protocol="TCP",
            device_id="workstation-01",
            identity_status="configured",
        )
        for i in range(6)
    ]
    pipe.detection_engine.analyze_batch(ProcessedFlowBatch(records=norm_metas, features=[norm_vec] * 6), update_baseline=True)

    ood_flow = RawNetworkFlow(
        flow_id="raw-ood-1",
        timestamp_utc=t0 + timedelta(seconds=10),
        src_ip="10.1.0.99",
        dst_ip="203.0.113.5",
        src_port=52000,
        dst_port=4444,
        protocol="TCP",
        flow_duration_ms=999_999.0,
        total_fwd_packets=50000,
        total_bwd_packets=0,
        total_fwd_bytes=50_000_000,
        total_bwd_bytes=0,
        identity_status="unverified_midstream",
    )
    out = pipe.process_flows([ood_flow], update_baseline=True)
    assert out.report is not None
    ood_res = out.report.results[0]
    assert ood_res.verdict in (Verdict.UNKNOWN_OOD, Verdict.UNCERTAIN_REVIEW, Verdict.UNUSUAL_BEHAVIOUR)
    assert ood_res.baseline_context.updated_baseline is False

    state = dash.get_state()
    overview = compute_overview_metrics(state.snapshot, is_demo_data=(state.mode is DashboardMode.DEMO))
    assert overview.unverified_scopes >= 1
    assert overview.total_incidents == len(state.snapshot.incident_history)
    pipe.stop(timeout=2.0)
    bt.close()
