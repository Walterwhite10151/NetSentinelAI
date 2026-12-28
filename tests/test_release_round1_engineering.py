"""Round 1 engineering regression tests: M16 remediation, ModelSelectionPolicy, and cross-platform/deployment wiring."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np

from agent.network_collector import CollectorConfig, NetworkCollector
from agent.platform_adapter import InterfaceInfo, ParsedPacket, PlatformAdapter
from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService
from detection.contracts import (
    BaselineAssessment,
    DecisionPolicy,
    FlowMetadata,
    ModelBundleMetadata,
    ModelValidationMetrics,
    ProcessedFlowBatch,
)
from detection.decision_engine import DecisionEngine
from detection.detection_engine import DetectionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager, RawModelPredictions
from detection.model_selection import (
    AdaptiveModelSelector,
    HostEnvironmentProfile,
    ModelSelectionPolicy,
)
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, RecommendedAction, Severity, Verdict
from detection.session_context import SessionContextTracker
from scripts.start_netsentinel import main as launcher_main


def _idx(name: str) -> int:
    return CANONICAL_FEATURE_NAMES.index(name)


def _norm_baseline() -> BaselineAssessment:
    return BaselineAssessment(
        host_scope="device:test-host",
        baseline_status="READY",
        observed_flows=50,
        warmup_required_flows=20,
        is_anomalous_drift=False,
        max_drift_z_score=0.2,
    )


def test_m16_uncalibrated_estimator_guard_prevents_rf_only_malicious():
    """Uncalibrated RF alone pushing weighted binary prob past 0.22 must abstain to UNCERTAIN_REVIEW."""
    probs = np.full(len(CANONICAL_CLASSES), 0.166666, dtype=np.float64)
    engine = DecisionEngine(
        DecisionPolicy(
            rf_binary_weight=0.45,
            xgb_binary_weight=0.55,
            attack_threshold=0.22,
            review_threshold=0.10,
            multiclass_attack_threshold=0.22,
            max_binary_disagreement=0.95,
            uncalibrated_estimator_guard=True,
        )
    )
    out = engine.evaluate_flow(
        rf_binary_prob=0.92,
        xgb_binary_prob=0.05,
        rf_multiclass_probs=probs,
        xgb_multiclass_probs=probs,
        isolation_forest_score=0.20,
        ood_distance=1.5,
        ood_out_of_range_ratio=0.0,
        baseline_assessment=_norm_baseline(),
        calibration_status={
            "rf_binary": {"calibrated": False, "method": "uncalibrated_fallback"},
            "xgb_binary": {"calibrated": True, "method": "sigmoid"},
        },
        selection_metadata={"selected_model_id": "candidate_004", "selection_mode": "manual_override"},
    )
    assert out.verdict is Verdict.UNCERTAIN_REVIEW
    assert "UNCALIBRATED_ESTIMATOR_ABSTENTION" in out.decision_breakdown.triggered_gates
    assert out.decision_breakdown.selected_model_id == "candidate_004"
    assert len(out.decision_breakdown.investigation_guidance) >= 1


def test_m16_ood_override_requires_high_confidence_and_tags_rsc_coalescing():
    """Moderate OOD with unconvincing binary prob + >1514B RSC packet stays UNKNOWN_OOD and tags RSC."""
    rf_m = np.array([0.05, 0.70, 0.05, 0.05, 0.10, 0.05], dtype=np.float64)
    engine = DecisionEngine(
        DecisionPolicy(
            attack_threshold=0.22,
            review_threshold=0.10,
            multiclass_attack_threshold=0.25,
            ood_distance_threshold=5.5,
            ood_out_of_range_ratio_threshold=0.20,
            ood_override_min_binary_prob=0.70,
        )
    )
    out = engine.evaluate_flow(
        rf_binary_prob=0.45,
        xgb_binary_prob=0.42,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=rf_m,
        isolation_forest_score=0.92,
        ood_distance=6.8,
        ood_out_of_range_ratio=0.05,
        baseline_assessment=_norm_baseline(),
        packet_len_max=4380.0,
        rsc_coalesced=True,
    )
    assert out.verdict is Verdict.UNKNOWN_OOD
    assert "OOD_TRAFFIC_GATE" in out.decision_breakdown.triggered_gates
    assert "NIC_SEGMENT_COALESCING_DETECTED" in out.decision_breakdown.triggered_gates
    assert any("segment coalescing" in tip.lower() or "rsc" in tip.lower() for tip in out.decision_breakdown.investigation_guidance)

    out_ext = engine.evaluate_flow(
        rf_binary_prob=0.45,
        xgb_binary_prob=0.42,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=rf_m,
        isolation_forest_score=0.92,
        ood_distance=9.2,
        ood_out_of_range_ratio=0.05,
        baseline_assessment=_norm_baseline(),
        packet_len_max=4380.0,
        rsc_coalesced=True,
    )
    assert out_ext.verdict is Verdict.UNKNOWN_OOD
    assert "EXTREME_OOD_OVERRIDE" in out_ext.decision_breakdown.triggered_gates
    assert "NIC_SEGMENT_COALESCING_DETECTED" in out_ext.decision_breakdown.triggered_gates


def test_m16_teardown_escalation_guard_holds_ambiguous_parent(tmp_path: Path):
    """Low-confidence ambiguous UNKNOWN_ATTACK parent must NOT escalate 1-pkt RST stub into MALICIOUS."""
    t0 = datetime(2026, 3, 2, 15, 0, 0, tzinfo=timezone.utc)
    tracker = SessionContextTracker(max_sessions=50, context_ttl_seconds=30.0)
    bt = LocalBaselineTracker(db_path=tmp_path / "guard.db", min_warmup_flows=20)
    try:
        m_parent = FlowMetadata(
            flow_id="parent-ambig",
            timestamp_utc=t0,
            src_ip="192.168.1.10",
            dst_ip="142.250.1.10",
            src_port=55555,
            dst_port=443,
            protocol="TCP",
            identity_status="verified_syn_no_mac",
        )
        vec_parent = [0.0] * len(CANONICAL_FEATURE_NAMES)
        vec_parent[_idx("total_fwd_packets")] = 6.0
        vec_parent[_idx("total_bwd_packets")] = 4.0
        vec_parent[_idx("fin_flag_ratio")] = 0.2
        vec_parent[_idx("is_tcp")] = 1.0
        tracker.record_session(
            metadata=m_parent,
            feature_vector=vec_parent,
            resolved_scope="device:laptop-1",
            verdict=Verdict.MALICIOUS,
            attack_category="UNKNOWN_ATTACK",
            severity=Severity.MEDIUM,
            recommended_action=RecommendedAction.ANALYST_REVIEW,
            calibrated_confidence=0.45,
            uncertainty_score=0.55,
        )
        # Verify DetectionEngine respects ambiguity guard via mocked raw predictions
        class _StubMM:
            bundle_version = "2.0.0-stub"
            bundle_dir = None
            calibration_status = {"rf_binary": {"calibrated": True}, "xgb_binary": {"calibrated": True}}
            decision_policy = DecisionPolicy()

            def predict_raw(self, X, check_bounds=False):
                n = len(X)
                probs = np.zeros((n, len(CANONICAL_CLASSES)), dtype=np.float64)
                probs[:, 1] = 0.5
                probs[:, 0] = 0.5
                return RawModelPredictions(
                    rf_binary_prob=np.full(n, 0.30),
                    xgb_binary_prob=np.full(n, 0.30),
                    rf_multiclass_probs=probs,
                    xgb_multiclass_probs=probs,
                    isolation_forest_score=np.full(n, 0.25),
                    ood_distance=np.full(n, 1.5),
                    ood_out_of_range_ratio=np.zeros(n),
                )

            def get_bundle_metadata(self):
                return ModelBundleMetadata(bundle_version=self.bundle_version)

        det = DetectionEngine(
            model_manager=_StubMM(),  # type: ignore[arg-type]
            baseline_tracker=bt,
            session_context_tracker=tracker,
            explain_mode="none",
        )
        rst_vec = [0.0] * len(CANONICAL_FEATURE_NAMES)
        rst_vec[_idx("total_fwd_packets")] = 1.0
        rst_vec[_idx("total_fwd_bytes")] = 40.0
        rst_vec[_idx("fwd_packet_len_mean")] = 40.0
        rst_vec[_idx("packet_len_min")] = 40.0
        rst_vec[_idx("packet_len_max")] = 40.0
        rst_vec[_idx("ack_flag_ratio")] = 1.0
        rst_vec[_idx("rst_flag_ratio")] = 1.0
        rst_vec[_idx("is_tcp")] = 1.0
        rst_vec[_idx("src_unique_dst_ports_window")] = 1.0
        rst_meta = FlowMetadata(
            flow_id="rst-child",
            timestamp_utc=t0 + timedelta(seconds=1),
            src_ip="142.250.1.10",
            dst_ip="192.168.1.10",
            src_port=443,
            dst_port=55555,
            protocol="TCP",
            identity_status="unverified_midstream",
        )
        rep = det.analyze_batch(ProcessedFlowBatch(records=[rst_meta], features=[rst_vec]), update_baseline=False)
        r = rep.results[0]
        assert r.verdict is Verdict.UNCERTAIN_REVIEW
        assert "TEARDOWN_ESCALATION_GUARD" in r.decision_breakdown.triggered_gates
        assert r.decision_breakdown.session_context_status == "guarded_teardown_review"
    finally:
        bt.close()


def test_adaptive_model_selector_provenance_calibration_and_fallbacks(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """ModelSelectionPolicy deterministically filters L4/unvalidated, penalizes uncalibrated, obeys manual/RAM fallbacks."""
    models_root = tmp_path / "models_v2"

    # Preserve session fixture cleanly while exporting L3 validated/calibrated/unvalidated variants
    orig_bs = trained_model_manager.byte_semantics
    orig_fd = dict(trained_model_manager.feature_definition)
    orig_tp = dict(trained_model_manager.training_provenance)
    orig_vm = dict(trained_model_manager.validation_metrics)
    try:
        trained_model_manager.byte_semantics = "l3_ip_total"
        trained_model_manager.feature_definition = {**orig_fd, "byte_semantics": "l3_ip_total"}
        trained_model_manager.training_provenance = {**orig_tp, "dataset_source": "cse2018_l3_test"}
        trained_model_manager.validation_metrics = {
            "xgb_binary": ModelValidationMetrics(
                model_name="xgb_binary",
                pr_auc=0.998,
                roc_auc=0.999,
                f1_macro=0.995,
                brier_score=0.004,
                expected_calibration_error=0.009,
            )
        }

        # Bundle A: Validated L3 + calibrated
        dir_cal = models_root / "cand_cal_l3"
        trained_model_manager.save_bundle(dir_cal)

        # Bundle B: L4 mismatch -> must be disqualified
        dir_l4 = models_root / "cand_l4_bad"
        trained_model_manager.save_bundle(dir_l4)
        m_l4 = json.loads((dir_l4 / "manifest.json").read_text(encoding="utf-8"))
        m_l4["byte_semantics"] = "l4_payload_only"
        m_l4["feature_definition"]["byte_semantics"] = "l4_payload_only"
        (dir_l4 / "manifest.json").write_text(json.dumps(m_l4, indent=2), encoding="utf-8")

        # Bundle C: Unvalidated -> must NEVER be auto-promoted
        dir_unval = models_root / "cand_unvalidated"
        trained_model_manager.save_bundle(dir_unval)
        m_uv = json.loads((dir_unval / "manifest.json").read_text(encoding="utf-8"))
        m_uv["validation_metrics"] = {}
        (dir_unval / "manifest.json").write_text(json.dumps(m_uv, indent=2), encoding="utf-8")

        # Bundle D: Partially uncalibrated rf_binary -> penalized below cand_cal_l3
        dir_uncal = models_root / "cand_uncal_rf"
        trained_model_manager.save_bundle(dir_uncal)
        m_uc = json.loads((dir_uncal / "manifest.json").read_text(encoding="utf-8"))
        m_uc["calibration_status"]["rf_binary"] = {"calibrated": False, "method": "uncalibrated_fallback"}
        (dir_uncal / "manifest.json").write_text(json.dumps(m_uc, indent=2), encoding="utf-8")
    finally:
        trained_model_manager.byte_semantics = orig_bs
        trained_model_manager.feature_definition = orig_fd
        trained_model_manager.training_provenance = orig_tp
        trained_model_manager.validation_metrics = orig_vm

    env_ep = HostEnvironmentProfile(
        os_name="Windows",
        deployment_mode="endpoint",
        available_ram_mb=4096.0,
        is_wifi_interface=True,
        rsc_coalescing_observed=True,
    )
    mm1, dec1 = AdaptiveModelSelector.select_and_load(
        search_roots=[models_root],
        policy=ModelSelectionPolicy(deployment_mode="endpoint"),
        environment=env_ep,
    )
    mm2, dec2 = AdaptiveModelSelector.select_and_load(
        search_roots=[models_root],
        policy=ModelSelectionPolicy(deployment_mode="endpoint"),
        environment=env_ep,
    )
    assert mm1 is not None and mm2 is not None
    assert dec1.selected_profile_id == "cand_cal_l3"
    assert dec2.selected_profile_id == "cand_cal_l3"
    assert dec1.selection_mode == "adaptive"
    assert dec1.sticky_within_session is True

    by_id = {c.profile_id: c for c in dec1.candidates_evaluated}
    assert by_id["cand_l4_bad"].eligible is False
    assert by_id["cand_unvalidated"].eligible is False
    assert by_id["cand_cal_l3"].score > by_id["cand_uncal_rf"].score

    # Pipeline wiring propagates selection decision
    bt = LocalBaselineTracker(db_path=tmp_path / "sel_pipe.db", min_warmup_flows=5)
    try:
        pipe = NetSentinelPipeline(
            baseline_tracker=bt,
            model_search_roots=[models_root],
            auto_discover_models=True,
            deployment_mode="endpoint",
            strict_feature_parity=True,
        )
        assert pipe.ml_available is True
        snap = pipe.get_dashboard_snapshot()
        assert snap.pipeline_health["model_selection"]["selected_profile_id"] == "cand_cal_l3"
        assert pipe.model_manager.get_bundle_metadata().selection_decision["selected_profile_id"] == "cand_cal_l3"
    finally:
        bt.close()

    # RAM floor triggers safe baseline-only fallback
    env_low_ram = HostEnvironmentProfile(os_name="Linux", deployment_mode="endpoint", available_ram_mb=128.0)
    mm_low, dec_low = AdaptiveModelSelector.select_and_load(
        search_roots=[models_root],
        policy=ModelSelectionPolicy(min_available_ram_for_ml_mb=256.0),
        environment=env_low_ram,
    )
    assert mm_low is None
    assert dec_low.fallback_to_baseline_only is True

    # Manual override refuses auto-swap on L4 incompatibility
    mm_man, dec_man = AdaptiveModelSelector.select_and_load(
        search_roots=[models_root],
        policy=ModelSelectionPolicy(selection_mode="manual_override", manual_profile_or_dir="cand_l4_bad"),
        environment=env_ep,
    )
    assert mm_man is None
    assert dec_man.fallback_to_baseline_only is True
    assert dec_man.selected_profile_id == "cand_l4_bad"


def test_cross_platform_environment_rsc_collector_and_deployment_wiring(tmp_path: Path):
    """Windows/Linux/macOS privilege & visibility checks, RSC packet tracking, and sensor topology wiring."""
    for os_name, iface in (("windows", "Wi-Fi"), ("linux", "eth0"), ("macos", "en0")):
        adapter = PlatformAdapter(os_name=os_name)
        adapter.list_interfaces = lambda _i=iface: [  # type: ignore[method-assign]
            InterfaceInfo(name=_i, description="Test NIC", addresses=("192.168.1.10",), is_up=True)
        ]
        ep = adapter.check_capture_environment(interface=iface, deployment_mode="endpoint")
        ns = adapter.check_capture_environment(interface=iface, deployment_mode="network_sensor", promiscuous=True)
        assert ep["os_name"] == os_name
        assert ep["discovered_interfaces"] == [iface]
        assert ep["selected_interface"] == iface
        assert "privilege_likely_sufficient" in ep
        assert ep["deployment_mode"] == "endpoint"
        assert ns["deployment_mode"] == "network_sensor"
        assert ns["promiscuous"] is True
        vis = str(ns["visibility_limitation"]).lower()
        assert "span" in vis or "mirror" in vis or "tap" in vis

    # Collector RSC packet detection (>1514 bytes on non-loopback) & deployment metadata
    coll = NetworkCollector(
        config=CollectorConfig(
            interface="Wi-Fi",
            promiscuous=True,
            deployment_mode="network_sensor",
            capture_topology="span_mirror",
        )
    )
    coll.ingest_packet(
        ParsedPacket(
            timestamp=1700000000.0,
            src_ip="192.168.1.25",
            dst_ip="93.184.216.34",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            ip_len=4380,
            ack=True,
            psh=True,
            interface_name="Wi-Fi",
        )
    )
    metrics = coll.get_metrics()
    assert metrics.rsc_coalesced_packets == 1
    assert metrics.rsc_coalescing_detected is True
    assert metrics.deployment_mode == "network_sensor"
    assert metrics.capture_topology == "span_mirror"
    assert metrics.promiscuous is True

    # CLI preflight supports network_sensor topology without launching UI
    rc = launcher_main(
        [
            "--mode",
            "demo",
            "--deployment-mode",
            "network_sensor",
            "--topology",
            "span_mirror",
            "--baseline-db",
            str(tmp_path / "b.db"),
            "--incident-db",
            str(tmp_path / "i.db"),
            "--check-only",
        ]
    )
    assert rc == 0

    svc = DashboardDataService(
        mode=DashboardMode.DEMO,
        deployment_mode="network_sensor",
        capture_topology="network_tap",
        promiscuous=True,
    )
    assert svc.deployment_mode == "network_sensor"
    assert svc.capture_topology == "network_tap"
    assert svc.promiscuous is True
