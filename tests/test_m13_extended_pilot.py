"""M13 extended pilot regression tests: multi-device isolation, reconnection, Model Insights UI, and soak runner."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, classify_device_identity
from detection.contracts import DeviceProfileSummary, FlowMetadata
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from scripts.run_extended_pilot import collect_checkpoint, run_extended_session


def _norm_vec(base_bytes: float = 420.0, dur_ms: float = 120.0) -> np.ndarray:
    vec = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
    idx = {name: i for i, name in enumerate(CANONICAL_FEATURE_NAMES)}
    vec[idx["flow_duration_ms"]] = dur_ms
    vec[idx["total_fwd_packets"]] = 4.0
    vec[idx["total_bwd_packets"]] = 4.0
    vec[idx["total_fwd_bytes"]] = base_bytes
    vec[idx["total_bwd_bytes"]] = base_bytes * 2.0
    vec[idx["flow_bytes_per_sec"]] = (base_bytes * 3.0) / max(dur_ms / 1000.0, 0.001)
    vec[idx["flow_packets_per_sec"]] = 8.0 / max(dur_ms / 1000.0, 0.001)
    vec[idx["fwd_packet_len_mean"]] = base_bytes / 4.0
    vec[idx["bwd_packet_len_mean"]] = (base_bytes * 2.0) / 4.0
    vec[idx["packet_len_min"]] = 60.0
    vec[idx["packet_len_max"]] = 320.0
    vec[idx["flow_iat_mean_ms"]] = dur_ms / 8.0
    vec[idx["fwd_iat_mean_ms"]] = dur_ms / 4.0
    vec[idx["bwd_iat_mean_ms"]] = dur_ms / 4.0
    vec[idx["ack_flag_ratio"]] = 0.85
    vec[idx["is_tcp"]] = 1.0
    vec[idx["src_unique_dst_ports_window"]] = 1.0
    return vec


def test_m13_multi_device_isolation_warmup_and_persistence(tmp_path: Path) -> None:
    """Verify multi-device scopes stay strictly isolated across warm-up, anti-poisoning, shift, and restart."""
    db_path = tmp_path / "m13_multi_dev.db"
    bt = LocalBaselineTracker(db_path=db_path, min_warmup_flows=20, min_warmup_seconds=0.0)
    try:
        bt.register_device_alias("ip:10.0.0.10", "dev_alpha", identity_type="device_id")
        bt.register_device_alias("ip:10.0.0.20", "dev_beta", identity_type="device_id")

        meta_a = FlowMetadata(
            flow_id="f-a",
            timestamp_utc=datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc),
            src_ip="10.0.0.10",
            dst_ip="93.184.216.34",
            src_port=51000,
            dst_port=443,
            protocol="TCP",
            device_id="dev_alpha",
            identity_status="configured",
            host_scope="dev_alpha",
        )
        meta_b = FlowMetadata(
            flow_id="f-b",
            timestamp_utc=datetime(2026, 12, 27, 10, 0, 1, tzinfo=timezone.utc),
            src_ip="10.0.0.20",
            dst_ip="1.1.1.1",
            src_port=52000,
            dst_port=443,
            protocol="TCP",
            device_id="dev_beta",
            identity_status="configured",
            host_scope="dev_beta",
        )

        # Warm dev_alpha to READY (22 NORMAL flows) and keep dev_beta WARMING_UP (5 flows)
        bt.update_batch_if_safe(
            [(_norm_vec(400.0), "dev_alpha", Verdict.NORMAL, 0.05, 0.2, meta_a.timestamp_utc, meta_a) for _ in range(22)]
            + [(_norm_vec(900.0), "dev_beta", Verdict.NORMAL, 0.05, 0.2, meta_b.timestamp_utc, meta_b) for _ in range(5)]
        )

        sum_a = bt.get_scope_summary("dev_alpha")
        sum_b = bt.get_scope_summary("dev_beta")
        assert sum_a is not None and sum_a["observed_flows"] == 22
        assert sum_b is not None and sum_b["observed_flows"] == 5

        # Anti-poisoning: MALICIOUS & UNCERTAIN_REVIEW flows must NOT increment dev_alpha or dev_beta
        bt.update_batch_if_safe(
            [
                (_norm_vec(50000.0), "dev_alpha", Verdict.MALICIOUS, 0.9, 5.0, meta_a.timestamp_utc, meta_a),
                (_norm_vec(50000.0), "dev_alpha", Verdict.UNCERTAIN_REVIEW, 0.5, 2.0, meta_a.timestamp_utc, meta_a),
                (_norm_vec(50000.0), "dev_beta", Verdict.UNKNOWN_OOD, 0.8, 30.0, meta_b.timestamp_utc, meta_b),
            ]
        )
        assert bt.get_scope_summary("dev_alpha")["observed_flows"] == 22
        assert bt.get_scope_summary("dev_beta")["observed_flows"] == 5

        # Distribution shift on dev_alpha triggers drift ONLY on dev_alpha, leaving dev_beta WARMING_UP
        assess_a_shift = bt.assess_flow(
            _norm_vec(base_bytes=120000.0, dur_ms=10.0),
            host_scope="dev_alpha",
            metadata=meta_a,
        )
        assess_b_clean = bt.assess_flow(_norm_vec(900.0), host_scope="dev_beta", metadata=meta_b)
        assert assess_a_shift.baseline_status == "READY"
        assert assess_a_shift.is_anomalous_drift is True
        assert assess_b_clean.baseline_status == "WARMING_UP"
        assert assess_b_clean.is_anomalous_drift is False
    finally:
        bt.close()

    # Restart persistence check
    bt2 = LocalBaselineTracker(db_path=db_path, min_warmup_flows=20, min_warmup_seconds=0.0)
    try:
        assert bt2.get_scope_summary("dev_alpha")["observed_flows"] == 22
        assert bt2.get_scope_summary("dev_beta")["observed_flows"] == 5
        metrics = bt2.verify_integrity()
        assert metrics["ok"] is True
    finally:
        bt2.close()


def test_m13_device_reconnection_and_identity_instability(tmp_path: Path) -> None:
    """Verify DHCP IP rebinding reconnection, conflict guard, MAC isolation, and non-verified MAC status."""
    bt = LocalBaselineTracker(db_path=tmp_path / "m13_rebind.db", min_warmup_flows=5, min_warmup_seconds=0.0)
    try:
        bt.register_device_alias("ip:10.0.0.10", "dev_alpha", identity_type="device_id")
        bt.update_batch_if_safe(
            [
                (
                    _norm_vec(500.0),
                    "dev_alpha",
                    Verdict.NORMAL,
                    0.05,
                    0.2,
                    None,
                    FlowMetadata(flow_id=f"r-{i}", src_ip="10.0.0.10", dst_ip="8.8.8.8", dst_port=443, protocol="TCP"),
                )
                for i in range(6)
            ]
        )
        # Reconnect under a new DHCP IP lease
        bt.rebind_device_ip(
            "dev_alpha",
            new_src_ip="10.0.0.77",
            old_src_ip="10.0.0.10",
            src_mac="aa:bb:cc:11:22:33",
        )
        scope, id_src = bt.resolve_scope_for_metadata(
            FlowMetadata(flow_id="reconn", src_ip="10.0.0.77", dst_ip="8.8.8.8", dst_port=443, protocol="TCP")
        )
        assert scope == "dev_alpha"
        assert bt.get_scope_summary("dev_alpha")["observed_flows"] == 6

        # Conflicting registration without allow_reassign flags ambiguity rather than stealing
        conflict_status = bt.register_device_alias(
            "ip:10.0.0.77", "dev_rogue", identity_type="dhcp_lease", allow_reassign=False
        )
        assert conflict_status == "ambiguous"

        # Randomized peer MAC stays an isolated scope and never attains verified physical ownership
        mac_cls = classify_device_identity(
            DeviceProfileSummary(
                host_scope="mac:de:ad:be:ef:00:99",
                device_id="mac:de:ad:be:ef:00:99",
                identity_source="mac_derived",
                baseline_status="WARMING_UP",
                observed_flows=1,
                warmup_required_flows=200,
            )
        )
        assert mac_cls.tier == "MAC_DERIVED"
        assert mac_cls.is_verified_device is False
    finally:
        bt.close()


def test_m13_model_insights_clears_stale_uncalibrated_slots_and_renders_003_004_005(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify ModelManager provenance cleanup and AppTest switching across 003, 004, and 005."""
    models_root = tmp_path / "models_v2"
    for pid in (
        "candidate_003_cse2018_l3",
        "candidate_004_cse2018_l3_dos",
        "candidate_005_cse2018_l3_cal",
    ):
        trained_model_manager.save_bundle(models_root / pid)

    # Inject stale legacy key + oversized calibration payload matching M12 C005 manifest structure
    c005_manifest_path = models_root / "candidate_005_cse2018_l3_cal" / "manifest.json"
    c005_manifest = json.loads(c005_manifest_path.read_text(encoding="utf-8"))
    c005_manifest["bundle_version"] = "2.0.0-cse2018-l3-cal-005"
    c005_manifest["dataset_provenance"]["uncalibrated_slots"] = ["rf_binary"]
    c005_manifest["dataset_provenance"]["calibration_results"] = {"bins": [float(i) for i in range(1000)]}
    c005_manifest_path.write_text(json.dumps(c005_manifest, indent=2), encoding="utf-8")

    mm005 = ModelManager.load_bundle(models_root / "candidate_005_cse2018_l3_cal")
    assert mm005.training_provenance.get("all_supervised_calibrated") is True
    assert "uncalibrated_slots" not in mm005.training_provenance

    monkeypatch.setenv("NETSENTINEL_MODE", "LIVE")
    monkeypatch.setenv("NETSENTINEL_AUTO_CAPTURE", "0")
    monkeypatch.setenv("NETSENTINEL_MODELS_ROOT", str(models_root))
    monkeypatch.setenv("NETSENTINEL_MODEL_PROFILE", "candidate_004_cse2018_l3_dos")
    monkeypatch.setenv("NETSENTINEL_BASELINE_DB", str(tmp_path / "b.db"))
    monkeypatch.setenv("NETSENTINEL_INCIDENT_DB", str(tmp_path / "i.db"))

    app_file = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")
    at = AppTest.from_file(app_file, default_timeout=20)
    try:
        at.run()
        assert not at.exception
        at.sidebar.radio[1].set_value("Model Insights").run()
        assert not at.exception

        for pid in ("candidate_005_cse2018_l3_cal", "candidate_003_cse2018_l3"):
            at.sidebar.selectbox(key="live_model_profile_select").set_value(pid).run()
            assert not at.exception
            assert len(at.dataframe) >= 2
    finally:
        if "dashboard_service" in at.session_state:
            at.session_state["dashboard_service"].shutdown()


def test_m13_extended_pilot_runner_collects_telemetry_and_refuses_bad_nic(tmp_path: Path) -> None:
    """Verify extended pilot runner refuses invalid interface without DEMO fallback and collects checkpoint."""
    with pytest.raises(RuntimeError, match="preflight failed"):
        run_extended_session(
            interface="NoSuchNIC_M13",
            models_root=None,
            model_profile="baseline-only",
            output_dir=tmp_path / "out_err",
            duration_seconds=5.0,
        )

    svc = DashboardDataService(mode=DashboardMode.DEMO, auto_start_capture=False)
    try:
        cp = collect_checkpoint(
            svc,
            elapsed_sec=1.0,
            cpu_sec_cum=0.1,
            baseline_db_path=tmp_path / "missing_b.db",
            incident_db_path=tmp_path / "missing_i.db",
        )
        assert cp["elapsed_sec"] == 1.0
        assert "verified_devices" in cp
        assert "baselines_ready" in cp
        assert "memory_mb" in cp
    finally:
        svc.shutdown()
