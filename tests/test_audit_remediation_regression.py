"""Permanent regression suite for audit remediation findings AUD-01..AUD-15."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from agent.flow_aggregator import FlowAggregator
from agent.network_collector import CollectorConfig, NetworkCollector
from agent.platform_adapter import ParsedPacket, PlatformAdapter, parse_scapy_packet
from data_pipeline.feature_engineering import FeatureEngineer
from data_pipeline.preprocessing import FlowPreprocessor
from detection.contracts import BaselineAssessment, DecisionPolicy, FlowMetadata, RawNetworkFlow
from detection.decision_engine import DecisionEngine
from detection.local_baseline import LocalBaselineTracker
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, Verdict
from training.dataset_preparer import DatasetPreparationConfig, ReproducibleDatasetPreparer


def _profile_vec(
    *,
    fwd_bytes: float = 400.0,
    bwd_bytes: float = 600.0,
    dst_port_bucket: float = 0.0,
    is_tcp: float = 1.0,
    is_udp: float = 0.0,
    is_icmp: float = 0.0,
    unique_ports: float = 1.0,
) -> np.ndarray:
    idx = {name: i for i, name in enumerate(CANONICAL_FEATURE_NAMES)}
    v = np.zeros(len(CANONICAL_FEATURE_NAMES), dtype=np.float64)
    v[idx["flow_duration_ms"]] = 150.0
    v[idx["total_fwd_packets"]] = 4.0
    v[idx["total_bwd_packets"]] = 4.0
    v[idx["total_fwd_bytes"]] = fwd_bytes
    v[idx["total_bwd_bytes"]] = bwd_bytes
    v[idx["flow_bytes_per_sec"]] = (fwd_bytes + bwd_bytes) / 0.15
    v[idx["flow_packets_per_sec"]] = 8.0 / 0.15
    v[idx["fwd_packet_len_mean"]] = fwd_bytes / 4.0
    v[idx["fwd_packet_len_std"]] = 5.0
    v[idx["bwd_packet_len_mean"]] = bwd_bytes / 4.0
    v[idx["bwd_packet_len_std"]] = 5.0
    v[idx["packet_len_min"]] = 60.0
    v[idx["packet_len_max"]] = max(fwd_bytes / 4.0, bwd_bytes / 4.0, 60.0)
    v[idx["flow_iat_mean_ms"]] = 20.0
    v[idx["flow_iat_std_ms"]] = 2.0
    v[idx["fwd_iat_mean_ms"]] = 20.0
    v[idx["bwd_iat_mean_ms"]] = 20.0
    v[idx["syn_flag_ratio"]] = 0.25 if is_tcp else 0.0
    v[idx["ack_flag_ratio"]] = 0.50 if is_tcp else 0.0
    v[idx["dst_port_bucket"]] = dst_port_bucket
    v[idx["is_tcp"]] = is_tcp
    v[idx["is_udp"]] = is_udp
    v[idx["is_icmp"]] = is_icmp
    v[idx["src_unique_dst_ports_window"]] = unique_ports
    return v


# ---------------------------------------------------------------------------
# Priority 1 (AUD-01): Live Collector Scapy L2 MAC & Identity Propagation
# ---------------------------------------------------------------------------


def test_aud01_scapy_ethernet_mac_extraction_and_shared_interface_isolation(tmp_path: Path):
    """Real Scapy Ether/IP/IPv6 packets from two devices on eth0 separate into independent MAC baselines."""
    pkt_dev_a_1 = Ether(src="AC:BB:CC:DD:EE:01", dst="00:11:22:33:44:55") / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50001, dport=443, flags="S")
    pkt_dev_a_1.time = 1000.0
    pkt_dev_a_reply = Ether(src="00:11:22:33:44:55", dst="AC:BB:CC:DD:EE:01") / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=443, dport=50001, flags="RA")
    pkt_dev_a_reply.time = 1000.1

    # Device B uses IPv6 + UDP + Locally Administered (randomized) L2 MAC on same eth0
    pkt_dev_b_1 = Ether(src="02:11:22:33:44:99", dst="00:11:22:33:44:55") / IPv6(src="fd00::20", dst="2001:4860:4860::8888") / UDP(sport=51000, dport=53)
    pkt_dev_b_1.time = 1001.0
    pkt_dev_b_2 = Ether(src="02:11:22:33:44:99", dst="00:11:22:33:44:55") / IPv6(src="fd00::20", dst="2001:4860:4860::8888") / UDP(sport=51000, dport=53)
    pkt_dev_b_2.time = 1002.0

    # Raw IP packet without Ethernet L2 header must also parse cleanly
    pkt_l3_only = IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=40000, dport=53)
    pkt_l3_only.time = 1003.0

    parsed_a1 = parse_scapy_packet(pkt_dev_a_1, interface_name="eth0")
    parsed_ar = parse_scapy_packet(pkt_dev_a_reply, interface_name="eth0")
    parsed_b1 = parse_scapy_packet(pkt_dev_b_1, interface_name="eth0")
    parsed_b2 = parse_scapy_packet(pkt_dev_b_2, interface_name="eth0")
    parsed_l3 = parse_scapy_packet(pkt_l3_only, interface_name="eth0")

    assert parsed_a1 is not None and parsed_a1.src_mac == "ac:bb:cc:dd:ee:01"
    assert parsed_b1 is not None and parsed_b1.src_mac == "02:11:22:33:44:99"
    assert parsed_l3 is not None and parsed_l3.src_mac is None

    agg = FlowAggregator(idle_timeout_sec=10.0, close_on_tcp_rst=True)
    flows = []
    for p in (parsed_a1, parsed_ar, parsed_b1, parsed_b2, parsed_l3):
        flows.extend(agg.process_packet(p))
    flows.extend(agg.flush_all())
    assert len(flows) == 3

    _, metas, _ = FeatureEngineer().transform_raw_flows(flows)
    tracker = LocalBaselineTracker(db_path=tmp_path / "mac.db", min_warmup_flows=2)
    try:
        resolved = [tracker.resolve_scope_for_metadata(m) for m in metas]
        assert resolved[0] == ("mac:ac:bb:cc:dd:ee:01", "mac_derived")
        assert resolved[1] == ("mac:02:11:22:33:44:99", "mac_randomized_warning")
        assert resolved[2] == ("eth0", "interface_fallback_unverified")
        assert all(m.interface_name == "eth0" for m in metas)
        assert resolved[0][0] != resolved[1][0]
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 2 (AUD-02): DHCP Alias Resolution, Conflict Guard & Expiry
# ---------------------------------------------------------------------------


def test_aud02_dhcp_alias_reassignment_ambiguity_and_expiry(tmp_path: Path):
    tracker = LocalBaselineTracker(db_path=tmp_path / "alias.db", min_warmup_flows=2, alias_ttl_seconds=300.0)
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    try:
        # 1. Rebind DHCP IP and verify interface_name="eth0" no longer bypasses alias lookup
        tracker.rebind_device_ip(
            "device:laptop-1", new_src_ip="192.168.1.99", old_src_ip="192.168.1.10", now_utc=t0
        )
        m_eth0 = FlowMetadata(
            flow_id="f-dhcp", src_ip="192.168.1.99", host_scope="eth0", interface_name="eth0", timestamp_utc=t0
        )
        assert tracker.resolve_scope_for_metadata(m_eth0) == ("device:laptop-1", "dhcp_rebound_alias")

        # 2. Conflicting claim without allow_reassign=True triggers ambiguous guard instead of silently merging
        status = tracker.register_device_alias(
            "ip:192.168.1.99", "device:tablet-2", identity_type="ip_claim", now_utc=t0 + timedelta(seconds=10), allow_reassign=False
        )
        assert status == "ambiguous"
        assert tracker.resolve_scope_for_metadata(m_eth0, now_utc=t0 + timedelta(seconds=20)) == (
            "ambiguous_ip:192.168.1.99", "ambiguous_alias_conflict"
        )

        # 3. Past TTL -> stale alias expires safely (does not map IP to stale owner)
        later = t0 + timedelta(seconds=400)
        assert tracker.resolve_scope_for_metadata(m_eth0, now_utc=later) == (
            "eth0", "interface_fallback_unverified"
        )
        assert tracker.expire_stale_aliases(now_utc=later) >= 1

        # 4. Unknown identity fallback cleanly separated
        m_unknown = FlowMetadata(flow_id="f-unk", src_ip="0.0.0.0", host_scope="", interface_name="default")
        assert tracker.resolve_scope_for_metadata(m_unknown) == ("unidentified_device", "missing_identity_fallback")
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 3 (AUD-06): SQLite Transaction Safety
# ---------------------------------------------------------------------------


def test_aud06_sqlite_readonly_assess_flow_and_atomic_rollback(tmp_path: Path):
    db_path = tmp_path / "tx.db"
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    base = _profile_vec()
    anom = _profile_vec(fwd_bytes=9000.0)

    tracker = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3, anomaly_window_seconds=60.0)
    try:
        for i in range(3):
            tracker.update_if_safe(base, "dev:tx", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=i))
        assert tracker._conn.in_transaction is False

        # Trigger committed drift observation
        res_anom = tracker.assess_flow(anom, host_scope="dev:tx", now_utc=t0 + timedelta(seconds=10))
        assert res_anom.recent_anomaly_count == 1
        assert tracker._conn.in_transaction is False

        # Read-only assessment past expiry window must NEVER open a write transaction
        res_later = tracker.assess_flow(base, host_scope="dev:tx", now_utc=t0 + timedelta(seconds=120))
        assert res_later.recent_anomaly_count == 0
        assert tracker._conn.in_transaction is False

        # Failed assessment (bad shape) leaves zero open transactions
        with pytest.raises(ValueError):
            tracker.assess_flow(np.zeros(5), host_scope="dev:tx")
        assert tracker._conn.in_transaction is False

        # Bad batch update tuple triggers rollback cleanly
        with pytest.raises(ValueError):
            tracker.update_batch_if_safe([(base, "dev:tx")])  # type: ignore[list-item]
        assert tracker._conn.in_transaction is False
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 4 (AUD-07 & AUD-09): Eviction Resistance & UTC Normalization
# ---------------------------------------------------------------------------


def test_aud07_aud09_eviction_protects_warmed_devices_and_normalizes_utc(tmp_path: Path):
    tracker = LocalBaselineTracker(db_path=tmp_path / "evict_safe.db", min_warmup_flows=4, max_tracked_scopes=3)
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    base = _profile_vec()
    try:
        # One established warmed device (10 flows, older timestamp)
        for i in range(10):
            tracker.update_if_safe(base, "device:established-ws", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=i))

        # Flood with 6 un-warmed transient 1-flow IPs 3 hours later
        for j in range(6):
            tracker.update_if_safe(
                base, f"ip:198.51.100.{j}", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(hours=3, seconds=j)
            )

        scopes = {s["host_scope"] for s in tracker.list_scopes()}
        assert len(scopes) == 3
        assert "device:established-ws" in scopes

        # Naive & non-UTC datetimes normalize cleanly without TypeError
        naive_t = datetime(2026, 12, 24, 10, 5, 0)
        offset_t = datetime(2026, 12, 24, 15, 35, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        a_naive = tracker.assess_flow(base, host_scope="device:established-ws", now_utc=naive_t)
        a_offset = tracker.assess_flow(base, host_scope="device:established-ws", now_utc=offset_t)
        assert a_naive.baseline_status == "READY"
        assert a_offset.baseline_status == "READY"
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 5 (AUD-05): Categorical Protocol, Destination Port & IP Novelty
# ---------------------------------------------------------------------------


def test_aud05_categorical_protocol_port_and_ip_novelty(tmp_path: Path):
    tracker = LocalBaselineTracker(db_path=tmp_path / "cat.db", min_warmup_flows=6, drift_z_threshold=3.5)
    t0 = datetime(2026, 12, 24, 11, 0, 0, tzinfo=timezone.utc)
    udp_dns = _profile_vec(dst_port_bucket=0.0, is_tcp=0.0, is_udp=1.0)
    tcp_ssh = _profile_vec(dst_port_bucket=0.0, is_tcp=1.0, is_udp=0.0)
    udp_8080 = _profile_vec(dst_port_bucket=1.0, is_tcp=0.0, is_udp=1.0)

    try:
        # Warm up fixed IoT device talking exclusively UDP/53 -> 8.8.8.8
        for i in range(6):
            m = FlowMetadata(
                flow_id=f"u-{i}", src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=50000 + i, dst_port=53,
                protocol="UDP", device_id="iot-sensor-1", timestamp_utc=t0 + timedelta(seconds=i)
            )
            tracker.update_if_safe(udp_dns, "device:iot-sensor-1", Verdict.NORMAL, 0.1, 0.2, now_utc=m.timestamp_utc, metadata=m)

        # Switch UDP/53 -> TCP/22 (unseen protocol + unseen well-known port 22)
        m_ssh = FlowMetadata(
            flow_id="ssh-1", src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=50100, dst_port=22,
            protocol="TCP", device_id="iot-sensor-1", timestamp_utc=t0 + timedelta(seconds=30)
        )
        res_ssh = tracker.assess_flow(tcp_ssh, host_scope="device:iot-sensor-1", now_utc=m_ssh.timestamp_utc, metadata=m_ssh)
        assert res_ssh.is_anomalous_drift is True
        assert "unseen_protocol:TCP" in res_ssh.categorical_anomalies
        assert "unseen_dst_port:22" in res_ssh.categorical_anomalies

        # Switch UDP/53 -> UDP/8080 (bucket 0->1 invisible numerically, caught categorically!)
        m_8080 = FlowMetadata(
            flow_id="p8080", src_ip="192.168.1.50", dst_ip="8.8.8.8", src_port=50101, dst_port=8080,
            protocol="UDP", device_id="iot-sensor-1", timestamp_utc=t0 + timedelta(seconds=31)
        )
        res_8080 = tracker.assess_flow(udp_8080, host_scope="device:iot-sensor-1", now_utc=m_8080.timestamp_utc, metadata=m_8080)
        assert res_8080.is_anomalous_drift is True
        assert "unseen_dst_port:8080" in res_8080.categorical_anomalies

        # New destination IP on compact IoT profile flagged
        m_new_ip = FlowMetadata(
            flow_id="newip", src_ip="192.168.1.50", dst_ip="198.51.100.77", src_port=50102, dst_port=53,
            protocol="UDP", device_id="iot-sensor-1", timestamp_utc=t0 + timedelta(seconds=32)
        )
        res_new_ip = tracker.assess_flow(udp_dns, host_scope="device:iot-sensor-1", now_utc=m_new_ip.timestamp_utc, metadata=m_new_ip)
        assert "unseen_dst_ip:198.51.100.77" in res_new_ip.categorical_anomalies

        # High-diversity workstation (>20 dst IPs on TCP/443) does NOT falsely flag unseen dst_ip
        for k in range(25):
            mw = FlowMetadata(
                flow_id=f"w-{k}", src_ip="192.168.1.80", dst_ip=f"104.16.0.{k + 1}", src_port=55000 + k, dst_port=443,
                protocol="TCP", device_id="workstation-web", timestamp_utc=t0 + timedelta(seconds=k)
            )
            tracker.update_if_safe(_profile_vec(), "device:workstation-web", Verdict.NORMAL, 0.1, 0.2, now_utc=mw.timestamp_utc, metadata=mw)
        mw_new = FlowMetadata(
            flow_id="w-new", src_ip="192.168.1.80", dst_ip="104.16.1.200", src_port=56000, dst_port=443,
            protocol="TCP", device_id="workstation-web", timestamp_utc=t0 + timedelta(seconds=40)
        )
        res_ws = tracker.assess_flow(_profile_vec(), host_scope="device:workstation-web", now_utc=mw_new.timestamp_utc, metadata=mw_new)
        assert res_ws.is_anomalous_drift is False
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 6 (AUD-08): Robust Warm-Up Initialization
# ---------------------------------------------------------------------------


def test_aud08_robust_warmup_rejects_first_and_last_outlier_spikes(tmp_path: Path):
    tracker = LocalBaselineTracker(db_path=tmp_path / "warmup_robust.db", min_warmup_flows=8, drift_z_threshold=3.5)
    t0 = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    normal = _profile_vec(fwd_bytes=400.0)
    spike = _profile_vec(fwd_bytes=10_000_000.0)
    moderate_anom = _profile_vec(fwd_bytes=10_000.0)

    try:
        # Case 1: Extreme flow #1 followed by 7 normal flows
        tracker.update_if_safe(spike, "dev:first-spike", Verdict.NORMAL, 0.1, 0.2, now_utc=t0)
        for i in range(7):
            tracker.update_if_safe(normal, "dev:first-spike", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=i + 1))

        assert tracker.assess_flow(normal, host_scope="dev:first-spike", now_utc=t0 + timedelta(seconds=20)).is_anomalous_drift is False
        assert tracker.assess_flow(moderate_anom, host_scope="dev:first-spike", now_utc=t0 + timedelta(seconds=20)).is_anomalous_drift is True

        # Case 2: Extreme final warm-up flow (#8) + rejected suspicious flow mixed in
        for i in range(7):
            tracker.update_if_safe(normal, "dev:last-spike", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=i))
        assert tracker.update_if_safe(spike, "dev:last-spike", Verdict.MALICIOUS, 0.1, 0.2, now_utc=t0 + timedelta(seconds=7)) is False
        tracker.update_if_safe(spike, "dev:last-spike", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=8))

        assert tracker.assess_flow(normal, host_scope="dev:last-spike", now_utc=t0 + timedelta(seconds=20)).is_anomalous_drift is False
        assert tracker.assess_flow(moderate_anom, host_scope="dev:last-spike", now_utc=t0 + timedelta(seconds=20)).is_anomalous_drift is True
    finally:
        tracker.close()


# ---------------------------------------------------------------------------
# Priority 7 (AUD-11 & AUD-12): Dataset Embargo & Train-Only Scaling
# ---------------------------------------------------------------------------


def _write_scaled_test_csv(path: Path, n_rows: int = 30) -> None:
    t0 = datetime(2026, 7, 3, 9, 0, 0, tzinfo=timezone.utc)
    rows = []
    for i in range(n_rows):
        # Val/test rows (i >= 18) deliberately have 100x larger bytes to prove zero scaling leakage into train
        mult = 100.0 if i >= 18 else 1.0
        fwd_bytes = int((200 + i * 5) * mult)
        rows.append({
            "Source IP": "10.0.0.2", "Source Port": 40000 + i, "Destination IP": "10.0.0.1", "Destination Port": 443,
            "Protocol": 6, "Timestamp": (t0 + timedelta(seconds=i)).strftime("%d/%m/%Y %H:%M:%S"),
            "Flow Duration": (50000.0 + i * 100.0) * mult, "Total Fwd Packets": 4, "Total Backward Packets": 4,
            "Total Length of Fwd Packets": fwd_bytes, "Total Length of Bwd Packets": 300 + i * 5,
            "Fwd Packet Length Mean": float(fwd_bytes) / 4.0, "Fwd Packet Length Std": 2.0,
            "Bwd Packet Length Mean": 75.0, "Bwd Packet Length Std": 3.0, "Min Packet Length": 40,
            "Max Packet Length": max(100, int(fwd_bytes / 4.0)), "Flow IAT Mean": 1000.0, "Flow IAT Std": 100.0,
            "Fwd IAT Mean": 1000.0, "Bwd IAT Mean": 1000.0, "SYN Flag Count": 1, "ACK Flag Count": 4,
            "FIN Flag Count": 1, "RST Flag Count": 0, "PSH Flag Count": 1, "Label": "BENIGN",
        })
    pd.DataFrame(rows).to_csv(path, index=False)


def test_aud11_aud12_embargo_enforcement_and_train_only_standard_scaling(tmp_path: Path):
    csv_path = tmp_path / "cic_scale.csv"
    _write_scaled_test_csv(csv_path, n_rows=30)

    # 1. Row embargo=5 on m=30 MUST carve 10 boundary rows cleanly (never 0!)
    out_none = tmp_path / "prep_none"
    art_none = ReproducibleDatasetPreparer(
        DatasetPreparationConfig(dataset_profile="cic_ids2017_traffic_labelling", embargo_rows=5, scaling_strategy="none")
    ).prepare(csv_path, out_none, is_synthetic_fixture=True)
    assert art_none.row_funnel["dropped_embargo_rows"] == 10
    assert art_none.row_funnel["split_rows"] == {"train": 14, "val": 3, "test": 3}

    # Verify strict_embargo raises when stratum too small
    tiny_csv = tmp_path / "tiny.csv"
    _write_scaled_test_csv(tiny_csv, n_rows=8)
    with pytest.raises(ValueError, match="strict_embargo"):
        ReproducibleDatasetPreparer(
            DatasetPreparationConfig(
                dataset_profile="cic_ids2017_traffic_labelling", embargo_rows=5, strict_embargo=True
            )
        ).prepare(tiny_csv, tmp_path / "prep_fail", is_synthetic_fixture=True)

    # 2. scaling_strategy="standard" MUST work and MUST fit ONLY on train (unaffected by 100x val/test rows!)
    out_std = tmp_path / "prep_std"
    art_std = ReproducibleDatasetPreparer(
        DatasetPreparationConfig(dataset_profile="cic_ids2017_traffic_labelling", embargo_rows=5, scaling_strategy="standard")
    ).prepare(csv_path, out_std, is_synthetic_fixture=True)

    train_unscaled = np.load(art_none.train_npz_path)["X"]
    prep_bundle = json.loads(Path(art_std.preprocessor_path).read_text(encoding="utf-8"))
    idx_bytes = CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")
    assert prep_bundle["payload"]["fitted_stats"]["means"][idx_bytes] == pytest.approx(
        float(np.mean(train_unscaled[:, idx_bytes])), rel=1e-6
    )
    # Double-check train scaled matrix has ~0 mean (whereas val/test are massive positive values >> 10)
    train_scaled = np.load(art_std.train_npz_path)["X"]
    test_scaled = np.load(art_std.test_npz_path)["X"]
    assert abs(float(np.mean(train_scaled[:, idx_bytes]))) < 1e-9
    assert float(np.mean(test_scaled[:, idx_bytes])) > 50.0


# ---------------------------------------------------------------------------
# Priority 8 (AUD-14 & AUD-15): Decision Engine Pattern Escalation & Gate Attribution
# ---------------------------------------------------------------------------


def test_aud14_aud15_decision_engine_patterns_and_simultaneous_gate3_drift():
    engine = DecisionEngine(DecisionPolicy())
    p_norm = np.array([0.92, 0.02, 0.02, 0.02, 0.01, 0.01])
    p_dos = np.array([0.05, 0.85, 0.03, 0.03, 0.02, 0.02])

    ba_one = BaselineAssessment(
        host_scope="dev:1", baseline_status="READY", observed_flows=100, warmup_required_flows=20,
        is_anomalous_drift=True, max_drift_z_score=4.5, drifted_features=["total_fwd_bytes"],
        anomaly_pattern="one_off", recent_anomaly_count=1, identity_source="mac_derived",
    )
    ba_rep = ba_one.model_copy(update={"anomaly_pattern": "repeated", "recent_anomaly_count": 4})
    ba_sud = ba_one.model_copy(update={"anomaly_pattern": "sudden_shift", "categorical_anomalies": ["unseen_protocol:TCP"]})
    ba_norm = BaselineAssessment(host_scope="dev:1", baseline_status="READY", observed_flows=100, warmup_required_flows=20)

    out_one = engine.evaluate_flow(0.05, 0.05, p_norm, p_norm, 0.2, 0.5, 0.0, ba_one)
    out_rep = engine.evaluate_flow(0.05, 0.05, p_norm, p_norm, 0.2, 0.5, 0.0, ba_rep)
    out_sud = engine.evaluate_flow(0.05, 0.05, p_norm, p_norm, 0.2, 0.5, 0.0, ba_sud)
    out_gate3 = engine.evaluate_flow(0.82, 0.08, p_dos, p_norm, 0.25, 0.5, 0.0, ba_rep)
    out_atk = engine.evaluate_flow(0.95, 0.94, p_dos, p_dos, 0.3, 0.5, 0.0, ba_norm)

    assert out_one.verdict is Verdict.UNUSUAL_BEHAVIOUR and out_one.severity.value == "LOW"
    assert out_rep.verdict is Verdict.UNUSUAL_BEHAVIOUR and out_rep.severity.value == "MEDIUM"
    assert out_rep.recommended_action.value == "ANALYST_REVIEW"
    assert out_sud.verdict is Verdict.UNUSUAL_BEHAVIOUR and out_sud.severity.value == "MEDIUM"

    # Gate 3 + local drift preserves BOTH triggered gates
    assert "UNCERTAIN_OR_DISAGREEMENT_GATE" in out_gate3.decision_breakdown.triggered_gates
    assert "LOCAL_BASELINE_DRIFT" in out_gate3.decision_breakdown.triggered_gates
    assert any("unseen_protocol:TCP" in r for r in out_sud.decision_breakdown.reasons)

    # Normal baseline never suppresses high-confidence attack
    assert out_atk.verdict is Verdict.MALICIOUS
