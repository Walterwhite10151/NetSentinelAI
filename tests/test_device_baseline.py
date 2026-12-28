"""Comprehensive per-device behavioural baseline tests (Task E — all 12 scenarios)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from data_pipeline.feature_engineering import FeatureEngineer
from detection.contracts import DecisionPolicy, FlowMetadata, RawNetworkFlow
from detection.decision_engine import DecisionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, Verdict


def _make_profile_vector(
    *,
    duration_ms: float,
    fwd_pkts: float,
    bwd_pkts: float,
    fwd_bytes: float,
    bwd_bytes: float,
    dst_port_bucket: float,
    is_tcp: float,
    is_udp: float,
    unique_ports: float,
) -> np.ndarray:
    """Build a valid canonical 28-feature vector representing a device traffic profile."""
    vec = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
    idx = {name: i for i, name in enumerate(CANONICAL_FEATURE_NAMES)}
    dur_s = max(duration_ms / 1000.0, 1e-3)
    vec[idx["flow_duration_ms"]] = duration_ms
    vec[idx["total_fwd_packets"]] = fwd_pkts
    vec[idx["total_bwd_packets"]] = bwd_pkts
    vec[idx["total_fwd_bytes"]] = fwd_bytes
    vec[idx["total_bwd_bytes"]] = bwd_bytes
    vec[idx["flow_bytes_per_sec"]] = (fwd_bytes + bwd_bytes) / dur_s
    vec[idx["flow_packets_per_sec"]] = (fwd_pkts + bwd_pkts) / dur_s
    vec[idx["fwd_packet_len_mean"]] = fwd_bytes / max(fwd_pkts, 1.0)
    vec[idx["fwd_packet_len_std"]] = 8.0
    vec[idx["bwd_packet_len_mean"]] = bwd_bytes / max(bwd_pkts, 1.0)
    vec[idx["bwd_packet_len_std"]] = 10.0
    vec[idx["packet_len_min"]] = 60.0
    vec[idx["packet_len_max"]] = max(vec[idx["fwd_packet_len_mean"]], vec[idx["bwd_packet_len_mean"]], 64.0)
    vec[idx["flow_iat_mean_ms"]] = 25.0
    vec[idx["flow_iat_std_ms"]] = 5.0
    vec[idx["fwd_iat_mean_ms"]] = 25.0
    vec[idx["bwd_iat_mean_ms"]] = 25.0
    vec[idx["syn_flag_ratio"]] = 0.2 if is_tcp else 0.0
    vec[idx["ack_flag_ratio"]] = 0.6 if is_tcp else 0.0
    vec[idx["fin_flag_ratio"]] = 0.1 if is_tcp else 0.0
    vec[idx["rst_flag_ratio"]] = 0.0
    vec[idx["psh_flag_ratio"]] = 0.3 if is_tcp else 0.0
    vec[idx["down_up_ratio"]] = bwd_bytes / max(fwd_bytes, 1.0)
    vec[idx["dst_port_bucket"]] = dst_port_bucket
    vec[idx["is_tcp"]] = is_tcp
    vec[idx["is_udp"]] = is_udp
    vec[idx["is_icmp"]] = 0.0
    vec[idx["src_unique_dst_ports_window"]] = unique_ports
    return vec


def test_two_devices_isolated_profiles_and_no_cross_contamination(tmp_path: Path):
    """Scenarios 1 & 2: Two devices learn distinct normal profiles without contaminating each other."""
    tracker = LocalBaselineTracker(db_path=tmp_path / "devices.db", min_warmup_flows=8, drift_z_threshold=3.5)
    t0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    rng = np.random.default_rng(42)

    iot_base = _make_profile_vector(
        duration_ms=40.0, fwd_pkts=2.0, bwd_pkts=2.0, fwd_bytes=120.0, bwd_bytes=140.0,
        dst_port_bucket=1.0, is_tcp=0.0, is_udp=1.0, unique_ports=1.0,
    )
    workstation_base = _make_profile_vector(
        duration_ms=1200.0, fwd_pkts=24.0, bwd_pkts=32.0, fwd_bytes=3600.0, bwd_bytes=18000.0,
        dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0, unique_ports=4.0,
    )

    try:
        for i in range(10):
            ts = t0 + timedelta(seconds=i * 5)
            v_iot = iot_base.copy()
            v_iot[0] += float(rng.normal(0.0, 1.0))
            v_ws = workstation_base.copy()
            v_ws[0] += float(rng.normal(0.0, 10.0))

            assert tracker.update_if_safe(v_iot, "device:iot-cam-01", Verdict.NORMAL, 0.1, 0.5, now_utc=ts)
            assert tracker.update_if_safe(v_ws, "device:ws-eng-02", Verdict.NORMAL, 0.1, 0.5, now_utc=ts)

        # Normal traffic stays normal on its own device
        assert not tracker.assess_flow(iot_base, host_scope="device:iot-cam-01", now_utc=t0 + timedelta(minutes=2)).is_anomalous_drift
        assert not tracker.assess_flow(workstation_base, host_scope="device:ws-eng-02", now_utc=t0 + timedelta(minutes=2)).is_anomalous_drift

        # Workstation profile observed on IoT camera MUST trigger device deviation (no cross-contamination!)
        cross_check = tracker.assess_flow(workstation_base, host_scope="device:iot-cam-01", now_utc=t0 + timedelta(minutes=2))
        assert cross_check.baseline_status == "READY"
        assert cross_check.is_anomalous_drift is True
        assert cross_check.host_scope == "device:iot-cam-01"
    finally:
        tracker.close()


def test_warmup_age_and_sample_count_tracking(tmp_path: Path):
    """Scenario 3: Configurable flow + time warm-up tracks age & count and suppresses alerts during warm-up."""
    tracker = LocalBaselineTracker(
        db_path=tmp_path / "warmup.db", min_warmup_flows=5, min_warmup_seconds=30.0
    )
    t0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    normal = _make_profile_vector(
        duration_ms=200.0, fwd_pkts=6.0, bwd_pkts=6.0, fwd_bytes=600.0, bwd_bytes=1200.0,
        dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0, unique_ports=2.0,
    )
    shifted = normal.copy()
    shifted[1] = 250.0  # Massive packet spike

    try:
        for i in range(5):
            tracker.update_if_safe(normal, "device:d1", Verdict.NORMAL, 0.1, 0.5, now_utc=t0 + timedelta(seconds=i * 2))

        early = tracker.assess_flow(shifted, host_scope="device:d1", now_utc=t0 + timedelta(seconds=15))
        assert early.baseline_status == "WARMING_UP"
        assert early.anomaly_pattern == "warming_up"
        assert early.is_anomalous_drift is False
        assert early.observed_flows == 5
        assert early.baseline_age_seconds >= 14.9

        ready = tracker.assess_flow(shifted, host_scope="device:d1", now_utc=t0 + timedelta(seconds=40))
        assert ready.baseline_status == "READY"
        assert ready.is_anomalous_drift is True
        assert ready.baseline_age_seconds >= 39.9
    finally:
        tracker.close()


def test_one_off_vs_repeated_vs_sudden_shift_and_decision_integration(tmp_path: Path):
    """Scenarios 4 & 5: Distinguish one-off unusual flow from repeated anomalies & sudden shifts, without marking as attack alone."""
    tracker = LocalBaselineTracker(
        db_path=tmp_path / "patterns.db",
        min_warmup_flows=6,
        drift_z_threshold=3.0,
        min_drifted_features=1,
        repeated_anomaly_threshold=3,
        anomaly_window_seconds=300.0,
        sudden_shift_min_features=3,
    )
    t0 = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    base = _make_profile_vector(
        duration_ms=300.0, fwd_pkts=8.0, bwd_pkts=8.0, fwd_bytes=900.0, bwd_bytes=1600.0,
        dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0, unique_ports=2.0,
    )
    moderate_unusual = base.copy()
    moderate_unusual[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] = 1125.0  # Moderate 1-feature deviation (~5 sigma)

    sudden_jump = base.copy()
    sudden_jump[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] = 50000.0
    sudden_jump[CANONICAL_FEATURE_NAMES.index("total_bwd_bytes")] = 90000.0
    sudden_jump[CANONICAL_FEATURE_NAMES.index("src_unique_dst_ports_window")] = 250.0

    de = DecisionEngine(DecisionPolicy())
    n_cls = len(CANONICAL_CLASSES)
    low_probs = np.array([0.92, 0.02, 0.02, 0.02, 0.01, 0.01], dtype=np.float64)

    try:
        for i in range(6):
            tracker.update_if_safe(base, "device:laptop-1", Verdict.NORMAL, 0.1, 0.4, now_utc=t0 + timedelta(seconds=i))

        # 1st unusual flow -> one_off -> DecisionEngine verdict MUST be UNUSUAL_BEHAVIOUR (never MALICIOUS!)
        a1 = tracker.assess_flow(moderate_unusual, host_scope="device:laptop-1", now_utc=t0 + timedelta(seconds=10))
        assert a1.anomaly_pattern == "one_off"
        assert a1.recent_anomaly_count == 1
        out1 = de.evaluate_flow(0.05, 0.05, low_probs, low_probs, 0.25, 0.8, 0.0, a1)
        assert out1.verdict is Verdict.UNUSUAL_BEHAVIOUR

        # 2nd unusual flow -> still < 3 -> one_off; 3rd -> repeated!
        a2 = tracker.assess_flow(moderate_unusual, host_scope="device:laptop-1", now_utc=t0 + timedelta(seconds=20))
        assert a2.recent_anomaly_count == 2
        a3 = tracker.assess_flow(moderate_unusual, host_scope="device:laptop-1", now_utc=t0 + timedelta(seconds=30))
        assert a3.anomaly_pattern == "repeated"
        assert a3.recent_anomaly_count == 3

        # Separate device sees sudden multi-feature jump on 1st occurrence -> sudden_shift
        for i in range(6):
            tracker.update_if_safe(base, "device:server-2", Verdict.NORMAL, 0.1, 0.4, now_utc=t0 + timedelta(seconds=i))
        s1 = tracker.assess_flow(sudden_jump, host_scope="device:server-2", now_utc=t0 + timedelta(seconds=10))
        assert s1.anomaly_pattern == "sudden_shift"
        assert s1.is_anomalous_drift is True
        # Anomalous verdict must NEVER be incorporated into baseline stats
        assert tracker.update_if_safe(sudden_jump, "device:server-2", Verdict.UNUSUAL_BEHAVIOUR, 0.3, 1.0, now_utc=t0 + timedelta(seconds=10)) is False
        assert tracker.get_scope_summary("device:server-2")["observed_flows"] == 6
    finally:
        tracker.close()


def test_gradual_legitimate_drift_vs_malicious_exclusion(tmp_path: Path):
    """Scenarios 6 & 7: Gradual normal EWMA adaptation vs strict exclusion of malicious/high-OOD/high-IF traffic."""
    tracker = LocalBaselineTracker(
        db_path=tmp_path / "drift.db", min_warmup_flows=5, max_sample_count=10, drift_z_threshold=3.5
    )
    t0 = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)
    base = _make_profile_vector(
        duration_ms=200.0, fwd_pkts=6.0, bwd_pkts=6.0, fwd_bytes=800.0, bwd_bytes=1200.0,
        dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0, unique_ports=2.0,
    )
    attack = base.copy()
    attack[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] = 99999.0

    try:
        for i in range(10):
            tracker.update_if_safe(base, "device:dev-ewma", Verdict.NORMAL, 0.1, 0.4, now_utc=t0 + timedelta(seconds=i))

        # Confirmed malicious / high-IF / high-OOD rejected strictly
        assert tracker.update_if_safe(attack, "device:dev-ewma", Verdict.MALICIOUS, 0.1, 0.4, now_utc=t0 + timedelta(seconds=20)) is False
        assert tracker.update_if_safe(base, "device:dev-ewma", Verdict.NORMAL, 0.90, 0.4, now_utc=t0 + timedelta(seconds=21)) is False
        assert tracker.update_if_safe(base, "device:dev-ewma", Verdict.NORMAL, 0.1, 6.0, now_utc=t0 + timedelta(seconds=22)) is False
        assert tracker.get_scope_summary("device:dev-ewma")["observed_flows"] == 10

        # Gradual legitimate shift in bytes (within bounded Winsorization window) adapts smoothly over time
        gradual = base.copy()
        gradual[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] = 1900.0
        for step in range(35):
            assert tracker.update_if_safe(
                gradual, "device:dev-ewma", Verdict.NORMAL, 0.15, 0.5, now_utc=t0 + timedelta(seconds=30 + step)
            )
        post = tracker.assess_flow(gradual, host_scope="device:dev-ewma", now_utc=t0 + timedelta(seconds=70))
        assert post.is_anomalous_drift is False
    finally:
        tracker.close()


def test_persistence_bounded_memory_missing_identity_dhcp_rebind_and_reset(tmp_path: Path):
    """Scenarios 8, 9, 10, 11 & 12: Persistence, bounded scopes, missing identity, DHCP IP change, and reset."""
    db_path = tmp_path / "bounded.db"
    # Anchor relative to current UTC time so default-timestamped FlowMetadata checks never expire across calendar dates.
    t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
    base = _make_profile_vector(
        duration_ms=150.0, fwd_pkts=4.0, bwd_pkts=4.0, fwd_bytes=400.0, bwd_bytes=600.0,
        dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0, unique_ports=1.0,
    )

    tracker = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        # Bounded memory: insert 5 distinct scopes, cap must retain <= 3 newest scopes
        for s_idx in range(5):
            ts = t0 + timedelta(seconds=s_idx * 10)
            for _ in range(3):
                tracker.update_if_safe(base, f"device:scoped-{s_idx}", Verdict.NORMAL, 0.1, 0.3, now_utc=ts)
        scopes = tracker.list_scopes()
        assert len(scopes) == 3
        kept_names = {s["host_scope"] for s in scopes}
        assert kept_names == {"device:scoped-2", "device:scoped-3", "device:scoped-4"}

        # IP address change / DHCP rebind preserves learned device baseline via stable identity / alias
        tracker.rebind_device_ip(
            canonical_scope="device:scoped-4",
            old_src_ip="192.168.1.40",
            new_src_ip="192.168.1.99",
            src_mac="AA:BB:CC:DD:EE:04",
            now_utc=t0 + timedelta(minutes=1),
        )
        # Flow with new DHCP IP + MAC maps cleanly back to device:scoped-4
        meta_mac = FlowMetadata(flow_id="f-mac", src_ip="192.168.1.99", src_mac="aa:bb:cc:dd:ee:04")
        resolved_mac, src_kind = tracker.resolve_scope_for_metadata(meta_mac)
        assert resolved_mac == "device:scoped-4"
        assert src_kind == "mac_address"

        # Flow with only rebound IP maps cleanly via dhcp_rebound_alias
        meta_ip_only = FlowMetadata(flow_id="f-ip", src_ip="192.168.1.99")
        resolved_ip, src_ip_kind = tracker.resolve_scope_for_metadata(meta_ip_only)
        assert resolved_ip == "device:scoped-4"
        assert src_ip_kind == "dhcp_rebound_alias"

        # Missing device identity resolves safely without mixing into named devices
        meta_missing = FlowMetadata(flow_id="f-missing", src_ip="0.0.0.0", host_scope="")
        missing_scope, missing_src = tracker.resolve_scope_for_metadata(meta_missing)
        assert missing_scope == "unidentified_device"
        assert missing_src == "missing_identity_fallback"
    finally:
        tracker.close()

    # Scenario 8: Restart & Persistence across DB reopen + Scenario 12: Reset
    reopened = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        summary = reopened.get_scope_summary("device:scoped-4")
        assert summary is not None
        assert summary["observed_flows"] == 3
        meta_rebound = FlowMetadata(flow_id="f-reopen", src_ip="192.168.1.99")
        resolved_reopen, _ = reopened.resolve_scope_for_metadata(meta_rebound)
        assert resolved_reopen == "device:scoped-4"
        assert reopened.assess_flow(base, host_scope=resolved_reopen, now_utc=t0 + timedelta(minutes=2)).baseline_status == "READY"

        # FeatureEngineer forwards device_id / src_mac without breaking schema
        fe = FeatureEngineer()
        raw = RawNetworkFlow(
            flow_id="raw-dev-1", src_ip="192.168.1.99", dst_ip="8.8.8.8", src_port=51000, dst_port=443,
            protocol="TCP", interface_name="eth0", flow_duration_ms=100.0, total_fwd_packets=2,
            total_bwd_packets=2, total_fwd_bytes=200, total_bwd_bytes=300,
            device_id="scoped-4", src_mac="AA:BB:CC:DD:EE:04",
        )
        _, metas, _ = fe.transform_raw_flows([raw])
        assert metas[0].host_scope == "device:scoped-4"
        assert metas[0].device_id == "scoped-4"

        # Scenario 12: Reset clears only target scope cleanly
        reopened.reset_scope("device:scoped-4")
        assert reopened.get_scope_summary("device:scoped-4") is None
        assert reopened.assess_flow(base, host_scope="device:scoped-4").baseline_status == "WARMING_UP"
        assert reopened.get_scope_summary("device:scoped-3") is not None
    finally:
        reopened.close()
