"""M10 regression tests: host-disjoint enforcement, prefit validation calibration,
cold-start baseline robustness, anti-poisoning, and dashboard warmup visibility.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier

from dashboard.service import compute_overview_metrics
from detection.contracts import FlowMetadata, RawNetworkFlow
from detection.detection_engine import DetectionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from detection.session_context import SessionContextTracker
from training.calibration import fit_prefit_calibrated_classifier
from training.dataset_preparer import DatasetPreparationConfig, ReproducibleDatasetPreparer
from tests.helpers.synthetic_data import generate_synthetic_flows


def _flow(
    fid: str,
    *,
    ts: datetime,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "93.184.216.34",
    src_port: int = 45000,
    dst_port: int = 443,
    protocol: str = "TCP",
    dur_ms: float = 40.0,
    fwd_pkts: int = 3,
    bwd_pkts: int = 2,
    fwd_bytes: int = 300,
    bwd_bytes: int = 400,
) -> RawNetworkFlow:
    return RawNetworkFlow(
        flow_id=fid,
        timestamp_utc=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        flow_duration_ms=dur_ms,
        total_fwd_packets=fwd_pkts,
        total_bwd_packets=bwd_pkts,
        total_fwd_bytes=fwd_bytes,
        total_bwd_bytes=bwd_bytes,
        fwd_pkt_len_mean=fwd_bytes / max(fwd_pkts, 1),
        bwd_pkt_len_mean=bwd_bytes / max(bwd_pkts, 1),
        pkt_len_min=60.0,
        pkt_len_max=300.0,
        syn_count=1 if protocol == "TCP" else 0,
        ack_count=3 if protocol == "TCP" else 0,
        fin_count=1 if protocol == "TCP" else 0,
        identity_status="verified_syn_no_mac",
    )


def test_m10_host_disjoint_enforcement_and_overlap_audit(tmp_path: Path):
    """enforce_host_disjoint=True must pass on disjoint hosts and reject any cross-split overlap."""
    t0 = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    flows: list[RawNetworkFlow] = []
    labels: list[str] = []
    hosts: list[str] = []
    roles: list[str] = []
    role_map = {"host-A": "train", "host-B": "val", "host-C": "test"}

    for h_idx, h_name in enumerate(("host-A", "host-B", "host-C")):
        src_ip = f"10.10.{h_idx + 1}.5"
        for k in range(12):
            lbl = "Bot" if k % 3 == 0 else "Benign"
            flows.append(
                _flow(
                    f"{h_name}-{k}",
                    ts=t0 + timedelta(seconds=h_idx * 100 + k),
                    src_ip=src_ip,
                    dst_ip="198.51.100.20" if lbl == "Bot" else "93.184.216.34",
                    src_port=40000 + h_idx * 100 + k,
                    fwd_bytes=500 + h_idx * 30 + k,
                )
            )
            labels.append(lbl)
            hosts.append(h_name)
            roles.append(role_map[h_name])

    prep = ReproducibleDatasetPreparer(
        config=DatasetPreparationConfig(
            dataset_identity="m10_hd_ok",
            dataset_profile="pcap_replay",
            require_l3_byte_parity=True,
            enforce_host_disjoint=True,
        )
    )
    art = prep.prepare_from_flows(
        flows=flows,
        output_dir=tmp_path / "ok_hd",
        labels=labels,
        host_groups=hosts,
        split_roles=roles,
        is_synthetic_fixture=True,
    )
    assert art.host_overlap_report["is_host_disjoint"] is True
    assert art.host_overlap_report["train_test_overlap"] == []
    assert art.host_overlap_report["subtype_by_host"]["test"] == {"host-C": {"Benign": 8, "Bot": 4}}

    # Inject overlapping host between train and test -> MUST fail loudly
    bad_roles = list(roles)
    bad_roles[0] = "test"
    with pytest.raises(ValueError, match="Host-disjoint split required"):
        prep.prepare_from_flows(
            flows=flows,
            output_dir=tmp_path / "bad_hd",
            labels=labels,
            host_groups=hosts,
            split_roles=bad_roles,
            is_synthetic_fixture=True,
        )


def test_m10_prefit_calibration_preserves_frozen_trees_without_test_leakage():
    """Prefit validation calibration must freeze base RF trees and record exact provenance."""
    df, labels = generate_synthetic_flows(n_per_class=40, seed=19)
    X = df[list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
    y_bin = np.asarray([0 if lbl == "NORMAL" else 1 for lbl in labels], dtype=np.int64)

    n = len(X)
    n_tr = int(n * 0.6)
    n_cal = int(n * 0.8)
    X_tr, y_tr = X[:n_tr], y_bin[:n_tr]
    X_cal, y_cal = X[n_tr:n_cal], y_bin[n_tr:n_cal]
    X_eval = X[n_cal:]

    base_rf = RandomForestClassifier(n_estimators=20, max_depth=8, random_state=42)
    base_rf.fit(X_tr, y_tr)
    raw_before = base_rf.predict_proba(X_eval).copy()

    cal_sig = fit_prefit_calibrated_classifier(base_rf, X_cal, y_cal, method="sigmoid")
    cal_iso = fit_prefit_calibrated_classifier(base_rf, X_cal, y_cal, method="isotonic")

    # Base estimator remains frozen & untouched
    assert np.allclose(base_rf.predict_proba(X_eval), raw_before)
    assert cal_sig.netsentinel_calibration_info_["applied_method"] == "prefit_sigmoid"
    assert cal_iso.netsentinel_calibration_info_["applied_method"] == "prefit_isotonic"
    assert cal_sig.netsentinel_calibration_info_["is_calibrated"] is True
    p_sig = cal_sig.predict_proba(X_eval)[:, 1]
    assert np.all((p_sig >= 0.0) & (p_sig <= 1.0)) and np.all(np.isfinite(p_sig))


def test_m10_cold_start_multi_peer_enterprise_avoids_dst_ip_lock(tmp_path: Path):
    """Balanced multi-peer clients (>10 peers or non-dominant top share) must not lock into unseen_dst_ip storms."""
    tracker = LocalBaselineTracker(db_path=tmp_path / "cold_start.db", min_warmup_flows=24)
    t0 = datetime(2026, 4, 2, 12, 0, 0, tzinfo=timezone.utc)
    idx_map = {n: i for i, n in enumerate(CANONICAL_FEATURE_NAMES)}

    def _vec(pkt_rate: float = 20.0) -> np.ndarray:
        v = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
        v[idx_map["flow_duration_ms"]] = 200.0
        v[idx_map["total_fwd_packets"]] = 4.0
        v[idx_map["total_bwd_packets"]] = 4.0
        v[idx_map["total_fwd_bytes"]] = 320.0
        v[idx_map["total_bwd_bytes"]] = 480.0
        v[idx_map["flow_bytes_per_sec"]] = 4000.0
        v[idx_map["flow_packets_per_sec"]] = pkt_rate
        v[idx_map["fwd_packet_len_mean"]] = 80.0
        v[idx_map["bwd_packet_len_mean"]] = 120.0
        v[idx_map["packet_len_min"]] = 60.0
        v[idx_map["packet_len_max"]] = 150.0
        v[idx_map["is_tcp"]] = 1.0
        return v

    try:
        # Warm up enterprise client across 12 evenly distributed peers (top share ~8.3% < 50%, 12 > 10 peers)
        for i in range(24):
            meta = FlowMetadata(
                flow_id=f"ent-{i}",
                src_ip="172.31.69.13",
                dst_ip=f"198.51.100.{(i % 12) + 1}",
                src_port=50000 + i,
                dst_port=443,
                protocol="TCP",
                device_id="ent-ws-13",
                timestamp_utc=t0 + timedelta(seconds=i),
            )
            tracker.update_if_safe(_vec(pkt_rate=20.0 + (i % 5)), "device:ent-ws-13", Verdict.NORMAL, 0.1, 0.3, now_utc=meta.timestamp_utc, metadata=meta)

        # Contacting 13th HTTPS peer with moderate TCP pkt_rate variation (35 pkt/s) must NOT trigger unseen_dst_ip lock
        new_peer = FlowMetadata(
            flow_id="ent-new",
            src_ip="172.31.69.13",
            dst_ip="198.51.100.99",
            src_port=51000,
            dst_port=443,
            protocol="TCP",
            device_id="ent-ws-13",
            timestamp_utc=t0 + timedelta(seconds=30),
        )
        assess = tracker.assess_flow(_vec(pkt_rate=40.0), host_scope="device:ent-ws-13", now_utc=new_peer.timestamp_utc, metadata=new_peer)
        assert assess.is_anomalous_drift is False
        assert not any(c.startswith("unseen_dst_ip:") for c in assess.categorical_anomalies)
    finally:
        tracker.close()


def test_m10_stabilization_window_and_anti_poisoning(tmp_path: Path):
    """Stabilization suppresses mild 1-feature numeric jitter while catching sudden jumps and blocking poisoning."""
    tracker = LocalBaselineTracker(
        db_path=tmp_path / "stab.db",
        min_warmup_flows=6,
        drift_z_threshold=3.0,
        min_drifted_features=1,
        stabilization_flows=10,
    )
    t0 = datetime(2026, 4, 2, 13, 0, 0, tzinfo=timezone.utc)
    idx_map = {n: i for i, n in enumerate(CANONICAL_FEATURE_NAMES)}
    base = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
    base[idx_map["flow_duration_ms"]] = 200.0
    base[idx_map["total_fwd_bytes"]] = 1000.0
    base[idx_map["is_tcp"]] = 1.0

    mild_single = base.copy()
    mild_single[idx_map["total_fwd_bytes"]] = 1200.0  # ~4 sigma on single feature (< 4.5 = 1.5*3.0)

    sudden_jump = base.copy()
    sudden_jump[idx_map["total_fwd_bytes"]] = 50000.0
    sudden_jump[idx_map["total_bwd_bytes"]] = 80000.0
    sudden_jump[idx_map["src_unique_dst_ports_window"]] = 200.0

    try:
        for i in range(6):
            assert tracker.update_if_safe(base, "device:s1", Verdict.NORMAL, 0.1, 0.3, now_utc=t0 + timedelta(seconds=i))

        # During stabilizing window [6, 16), mild 1-feature numeric wiggle is suppressed calmly
        res_mild = tracker.assess_flow(mild_single, host_scope="device:s1", now_utc=t0 + timedelta(seconds=10))
        assert res_mild.baseline_status == "READY"
        assert res_mild.is_anomalous_drift is False
        assert "stabilizing" in res_mild.note

        # Multi-feature attack jump during stabilizing window STILL fires immediately
        res_jump = tracker.assess_flow(sudden_jump, host_scope="device:s1", now_utc=t0 + timedelta(seconds=11))
        assert res_jump.is_anomalous_drift is True

        # Contamination checks: MALICIOUS / UNCERTAIN_REVIEW / UNKNOWN_OOD / UNUSUAL_BEHAVIOUR never update baseline
        for bad_verdict in (Verdict.MALICIOUS, Verdict.UNCERTAIN_REVIEW, Verdict.UNKNOWN_OOD, Verdict.UNUSUAL_BEHAVIOUR):
            assert tracker.update_if_safe(base, "device:s1", bad_verdict, 0.1, 0.3, now_utc=t0 + timedelta(seconds=12)) is False
        assert tracker.get_scope_summary("device:s1")["observed_flows"] == 6
    finally:
        tracker.close()


def test_m10_dashboard_surfaces_cold_start_warming_and_session_isolation(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Overview metrics expose warming_up vs ready baselines and sessions stay isolated across unrelated hosts."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m10_dash.db", min_warmup_flows=20)
    sct = SessionContextTracker(max_sessions=50, context_ttl_seconds=10.0)
    de = DetectionEngine(model_manager=trained_model_manager, baseline_tracker=bt, session_context_tracker=sct, explain_mode="none")
    pipe = NetSentinelPipeline(model_manager=trained_model_manager, baseline_tracker=bt, detection_engine=de, auto_discover_models=False)

    t0 = datetime(2026, 4, 2, 14, 0, 0, tzinfo=timezone.utc)
    # Process a flow -> device starts WARMING_UP; verify OverviewMetrics reflects warming_up_devices clearly
    pipe.process_flows([_flow("d-1", ts=t0, src_ip="10.0.0.10")], update_baseline=True)
    snap = pipe.get_dashboard_snapshot()
    assert snap.passive_only is True
    ov = compute_overview_metrics(snap, is_demo_data=False)
    if snap.device_inventory:
        assert ov.warming_up_devices == sum(1 for d in snap.device_inventory if d.baseline_status != "READY")
        assert ov.ready_devices == sum(1 for d in snap.device_inventory if d.baseline_status == "READY")

    # Unrelated host B never inherits session context from host A
    ctx, status, _ = sct.lookup_teardown_context(
        metadata=FlowMetadata(
            flow_id="unrelated",
            src_ip="198.51.100.77",
            dst_ip="10.0.0.99",
            src_port=443,
            dst_port=51234,
            protocol="TCP",
            timestamp_utc=t0 + timedelta(seconds=1),
        )
    )
    assert ctx is None and status == "not_found"
    bt.close()
