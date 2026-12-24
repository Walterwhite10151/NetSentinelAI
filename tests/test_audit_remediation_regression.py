"""Permanent regression suite for audit remediation findings AUD-01..AUD-15."""

from __future__ import annotations

import json
import sqlite3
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
        assert resolved[2] == ("eth0", "unverified_stateless_fallback")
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


# ---------------------------------------------------------------------------
# Priority 1 Independent Review Fix: Mid-Stream & Direction Identity Tests
# ---------------------------------------------------------------------------


def test_p1_midstream_synack_and_reverse_first_flow_identity(tmp_path: Path):
    """Verify server-first SYN-ACK, mid-stream ACK, and subsequent client packet attribution."""
    server_mac = "00:11:22:33:44:55"
    client_mac = "AC:BB:CC:DD:EE:02"
    client_mac_norm = "ac:bb:cc:dd:ee:02"
    server_mac_norm = "00:11:22:33:44:55"

    fe = FeatureEngineer()
    tracker = LocalBaselineTracker(db_path=tmp_path / "p1_midstream.db", min_warmup_flows=2)

    try:
        # Case A: Client SYN observed first -> client MAC verified
        p_syn = parse_scapy_packet(
            _scapy_tcp(100.0, client_mac, server_mac, "192.168.1.20", "93.184.216.34", 51001, 443, "S"),
            interface_name="eth0",
        )
        p_syn_fin = parse_scapy_packet(
            _scapy_tcp(100.1, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51001, "R"),
            interface_name="eth0",
        )
        assert p_syn is not None and p_syn_fin is not None
        agg_a = FlowAggregator()
        flows_a = agg_a.process_packet(p_syn) + agg_a.process_packet(p_syn_fin)
        assert len(flows_a) == 1
        assert flows_a[0].src_mac == client_mac_norm
        assert flows_a[0].dst_mac == server_mac_norm
        assert flows_a[0].verified_mac == client_mac_norm
        assert flows_a[0].identity_status == "verified_syn"

        # Case B: Server SYN+ACK observed FIRST -> server MAC rejected; client MAC recovered
        p_synack_first = parse_scapy_packet(
            _scapy_tcp(200.0, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51002, "SA"),
            interface_name="eth0",
        )
        p_client_ack = parse_scapy_packet(
            _scapy_tcp(200.1, client_mac, server_mac, "192.168.1.20", "93.184.216.34", 51002, 443, "RA"),
            interface_name="eth0",
        )
        assert p_synack_first is not None and p_client_ack is not None
        agg_b = FlowAggregator()
        flows_b = agg_b.process_packet(p_synack_first) + agg_b.process_packet(p_client_ack)
        assert len(flows_b) == 1
        # Canonical orientation flips server->client SYN+ACK into client->server with client MAC
        assert flows_b[0].src_mac == client_mac_norm
        assert flows_b[0].dst_mac == server_mac_norm
        assert flows_b[0].src_ip == "192.168.1.20"
        assert flows_b[0].dst_ip == "93.184.216.34"
        assert flows_b[0].verified_mac == client_mac_norm
        assert flows_b[0].identity_status == "verified_synack_reversed"

        # Case C: Mid-stream server reply (PSH+ACK) first, followed by client ACK (NO SYN anywhere)
        p_mid_srv = parse_scapy_packet(
            _scapy_tcp(300.0, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51003, "PA"),
            interface_name="eth0",
        )
        p_mid_cli = parse_scapy_packet(
            _scapy_tcp(300.1, client_mac, server_mac, "192.168.1.20", "93.184.216.34", 51003, 443, "RA"),
            interface_name="eth0",
        )
        assert p_mid_srv is not None and p_mid_cli is not None
        agg_c = FlowAggregator()
        flows_c = agg_c.process_packet(p_mid_srv) + agg_c.process_packet(p_mid_cli)
        assert len(flows_c) == 1
        assert flows_c[0].src_mac == server_mac_norm
        assert flows_c[0].dst_mac == client_mac_norm
        assert flows_c[0].verified_mac is None
        assert flows_c[0].identity_status == "unverified_midstream"

        # Case D: Reverse-first non-SYN packet followed later by client pure SYN recovers client MAC
        p_rev_ack = parse_scapy_packet(
            _scapy_tcp(400.0, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51004, "A"),
            interface_name="eth0",
        )
        p_late_syn = parse_scapy_packet(
            _scapy_tcp(400.1, client_mac, server_mac, "192.168.1.20", "93.184.216.34", 51004, 443, "S"),
            interface_name="eth0",
        )
        p_late_rst = parse_scapy_packet(
            _scapy_tcp(400.2, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51004, "R"),
            interface_name="eth0",
        )
        assert p_rev_ack is not None and p_late_syn is not None and p_late_rst is not None
        agg_d = FlowAggregator()
        flows_d = agg_d.process_packet(p_rev_ack) + agg_d.process_packet(p_late_syn) + agg_d.process_packet(p_late_rst)
        assert len(flows_d) == 1
        assert flows_d[0].verified_mac == client_mac_norm
        assert flows_d[0].identity_status == "verified_syn_reversed"

        # Case E: Explicit configured device_id overrides even mid-stream unverified packet direction
        p_cfg_srv = parse_scapy_packet(
            _scapy_tcp(500.0, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51005, "PA"),
            interface_name="eth0",
            device_id="workstation-02",
        )
        p_cfg_rst = parse_scapy_packet(
            _scapy_tcp(500.1, server_mac, client_mac, "93.184.216.34", "192.168.1.20", 443, 51005, "R"),
            interface_name="eth0",
        )
        assert p_cfg_srv is not None and p_cfg_rst is not None
        agg_e = FlowAggregator()
        flows_e = agg_e.process_packet(p_cfg_srv) + agg_e.process_packet(p_cfg_rst)
        assert len(flows_e) == 1
        assert flows_e[0].identity_status == "configured"

        # Case F: Unsolicited inbound UDP stays unverified; matched DNS req+resp and P2P checks
        p_udp_reply = parse_scapy_packet(
            Ether(src=server_mac, dst=client_mac) / IP(src="8.8.8.8", dst="192.168.1.20") / UDP(sport=53, dport=52000),
            interface_name="eth0",
        )
        p_udp_p2p = parse_scapy_packet(
            Ether(src=server_mac, dst=client_mac) / IP(src="192.168.1.50", dst="192.168.1.20") / UDP(sport=52001, dport=52002),
            interface_name="eth0",
        )
        assert p_udp_reply is not None and p_udp_p2p is not None
        agg_f = FlowAggregator()
        agg_f.process_packet(p_udp_reply)
        agg_f.process_packet(p_udp_p2p)
        flows_f = agg_f.flush_all()

        # Verify scope resolution across all captured flows
        all_flows = flows_a + flows_b + flows_c + flows_d + flows_e + flows_f
        _, metas, _ = fe.transform_raw_flows(all_flows)
        scopes = [tracker.resolve_scope_for_metadata(m) for m in metas]

        assert scopes[0] == (f"mac:{client_mac_norm}", "mac_derived")  # Case A SYN
        assert scopes[1] == (f"mac:{client_mac_norm}", "mac_derived")  # Case B SYN+ACK reversed
        assert scopes[2] == ("eth0", "unverified_midstream_fallback")  # Case C unverified
        assert scopes[3] == (f"mac:{client_mac_norm}", "mac_derived")  # Case D reverse+SYN
        assert scopes[4] == ("device:workstation-02", "configured_device_id")  # Case E configured
        assert scopes[5] == ("eth0", "unverified_stateless_fallback")  # Case F unsolicited UDP stays unverified
        assert scopes[6] == ("eth0", "unverified_stateless_fallback")  # Case F ambiguous P2P

        # With explicit local_macs configured on FlowAggregator, even symmetric local inbound gets client MAC!
        agg_local = FlowAggregator(local_macs={client_mac_norm})
        local_flows = agg_local.process_packet(p_mid_srv) + agg_local.process_packet(p_mid_cli)
        local_flows.extend(agg_local.flush_all())
        local_flow = local_flows[0]
        assert local_flow.verified_mac == client_mac_norm
        assert local_flow.identity_status == "verified_local_inbound"
    finally:
        tracker.close()


def _scapy_tcp(ts: float, smac: str, dmac: str, sip: str, dip: str, sport: int, dport: int, flags: str):
    pkt = Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = ts
    return pkt


# ---------------------------------------------------------------------------
# Priority 2 Independent Review Fix: Protected-Scope Eviction & Capacity Tests
# ---------------------------------------------------------------------------


def test_p2_protected_scopes_never_evicted_across_overflow_and_reopen(tmp_path: Path):
    """Verify protected scopes are NEVER evicted even when exceeding max_tracked_scopes."""
    db_path = tmp_path / "protected_evict.db"
    t0 = datetime(2026, 12, 24, 14, 0, 0, tzinfo=timezone.utc)
    base = _profile_vec()

    tracker = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        # 1. One warmed protected scope under transient flooding (5 unprotected 1-flow floods)
        for i in range(4):
            tracker.update_if_safe(base, "dev:pinned-1", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(seconds=i))
        tracker.pin_scope("dev:pinned-1", now_utc=t0)
        for j in range(5):
            tracker.update_if_safe(
                base, f"ip:transient-{j}", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(minutes=1, seconds=j)
            )
        assert tracker.get_scope_summary("dev:pinned-1") is not None
        assert tracker.get_capacity_status()["tracked_scopes"] == 3

        # 2. Multiple protected scopes with enough unprotected victims
        tracker.pin_scope("dev:pinned-2", now_utc=t0 + timedelta(minutes=2))
        tracker.update_if_safe(base, "dev:pinned-2", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(minutes=2))
        tracker.update_if_safe(base, "dev:unprot-new", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(minutes=3))
        assert tracker.get_scope_summary("dev:pinned-1") is not None
        assert tracker.get_scope_summary("dev:pinned-2") is not None

        # 3 & 4. Protected scopes exceeding max_tracked_scopes (all 5 scopes protected > cap=3!)
        for idx in range(3, 6):
            scope = f"dev:pinned-{idx}"
            tracker.pin_scope(scope, now_utc=t0 + timedelta(minutes=4 + idx))
        batch_all_protected = [
            (base, f"dev:pinned-{idx}", Verdict.NORMAL, 0.1, 0.2, t0 + timedelta(minutes=10))
            for idx in range(1, 6)
        ]
        # Must evict only unprotected victims; zero protected scopes evicted!
        tracker.update_batch_if_safe(batch_all_protected, protected_scopes={"dev:unprot-extra"})
        cap = tracker.get_capacity_status()
        assert cap["capacity_pressure_active"] is True
        assert cap["evictions_deferred"] >= 1
        assert cap["note"] is not None and "Capacity pressure" in cap["note"]
        for idx in range(1, 6):
            assert tracker.get_scope_summary(f"dev:pinned-{idx}") is not None

        # 5. Repeated updates to already-pinned scopes keep zero evictions & zero deferred inflation
        prev_performed = cap["evictions_performed"]
        tracker.update_batch_if_safe(batch_all_protected)
        assert tracker.get_capacity_status()["evictions_performed"] == prev_performed
        assert tracker.get_capacity_status()["evictions_deferred"] == cap["evictions_deferred"]
        assert tracker.get_capacity_status()["current_deferred_excess"] == 2
    finally:
        tracker.close()

    # 6. Persistence & SQLite reopen preserves pinned/protected state and evicts once unpinned
    reopened = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        assert reopened.get_capacity_status()["pinned_scopes"] == 5
        for idx in range(1, 6):
            assert reopened.get_scope_summary(f"dev:pinned-{idx}") is not None

        reopened.unpin_scope("dev:pinned-4")
        reopened.unpin_scope("dev:pinned-5")
        reopened.update_if_safe(base, "dev:pinned-1", Verdict.NORMAL, 0.1, 0.2, now_utc=t0 + timedelta(minutes=20))
        assert reopened.get_scope_summary("dev:pinned-4") is None
        assert reopened.get_scope_summary("dev:pinned-5") is None
        assert reopened.get_scope_summary("dev:pinned-1") is not None
        assert reopened.get_capacity_status()["capacity_pressure_active"] is False
    finally:
        reopened.close()


# ---------------------------------------------------------------------------
# Second Audit Remediation Regression Tests (SEC-01 .. SEC-08)
# ---------------------------------------------------------------------------


def _scapy_tcp_len(
    ts: float, smac: str, dmac: str, sip: str, dip: str, sport: int, dport: int, flags: str, payload_len: int = 20
):
    pkt = Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip, len=40 + payload_len) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = ts
    return parse_scapy_packet(pkt, interface_name="eth0")


def test_sec01_reverse_first_orientation_window_and_downstream_baseline(tmp_path: Path):
    """SEC-01: SYN-ACK first and delayed SYN reorient all endpoints/counters & avoid false drift."""
    cli_mac = "aa:bb:cc:dd:ee:01"
    srv_mac = "00:11:22:33:44:55"
    fe = FeatureEngineer()
    tracker = LocalBaselineTracker(db_path=tmp_path / "sec01.db", min_warmup_flows=3)
    agg = FlowAggregator(idle_timeout_sec=10.0)
    try:
        # Warm baseline on 4 normal SYN-first client HTTPS flows
        warm_flows: list[RawNetworkFlow] = []
        for i in range(4):
            sp = 51000 + i
            warm_flows.extend(agg.process_packet(_scapy_tcp_len(10.0 + i, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", sp, 443, "S", 100)))
            warm_flows.extend(agg.process_packet(_scapy_tcp_len(10.05 + i, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, sp, "SA", 500)))
            warm_flows.extend(agg.process_packet(_scapy_tcp_len(10.1 + i, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", sp, 443, "R", 0)))
        mat_w, metas_w, _ = fe.transform_raw_flows(warm_flows)
        for idx, m in enumerate(metas_w):
            sc, _ = tracker.resolve_scope_for_metadata(m)
            tracker.update_if_safe(mat_w[idx], sc, Verdict.NORMAL, 0.1, 0.1, m.timestamp_utc, metadata=m)

        # Identical HTTPS connections observed SYN+ACK FIRST (5 flows across ephemeral ports)
        rev_flows: list[RawNetworkFlow] = []
        for k in range(5):
            sp = 52000 + k
            rev_flows.extend(agg.process_packet(_scapy_tcp_len(20.0 + k, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, sp, "SA", 500)))
            rev_flows.extend(agg.process_packet(_scapy_tcp_len(20.05 + k, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", sp, 443, "A", 100)))
            rev_flows.extend(agg.process_packet(_scapy_tcp_len(20.1 + k, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", sp, 443, "R", 0)))
        assert len(rev_flows) == 5
        for rf in rev_flows:
            assert rf.src_ip == "192.168.1.10"
            assert rf.dst_ip == "93.184.216.34"
            assert rf.dst_port == 443
            assert rf.src_mac == cli_mac and rf.dst_mac == srv_mac
            assert rf.total_fwd_packets == 2 and rf.total_bwd_packets == 1
            assert rf.total_fwd_bytes == 180 and rf.total_bwd_bytes == 540
            assert rf.src_unique_dst_ports_window == 1

        # Server must NEVER accumulate ephemeral destination ports in WindowAggregator
        assert agg.window_aggregator.get_unique_port_count("93.184.216.34", now=25.0) == 1
        assert agg.window_aggregator.get_unique_port_count("192.168.1.10", now=25.0) == 1

        mat_r, metas_r, _ = fe.transform_raw_flows(rev_flows)
        for idx, mr in enumerate(metas_r):
            sc, prov = tracker.resolve_scope_for_metadata(mr)
            ba = tracker.assess_flow(mat_r[idx], sc, mr.timestamp_utc, identity_source=prov, record_drift_event=False, metadata=mr)
            assert ba.is_anomalous_drift is False
            assert ba.categorical_anomalies == []

        # Multi-packet server replies before delayed client SYN reorients cleanly without double counting
        agg.process_packet(_scapy_tcp_len(40.0, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, 53000, "PA", 200))
        agg.process_packet(_scapy_tcp_len(40.1, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, 53000, "PA", 300))
        # While midstream & unconfirmed, server window must stay clean
        assert agg.window_aggregator.get_unique_port_count("93.184.216.34", now=40.1) == 1
        agg.process_packet(_scapy_tcp_len(40.2, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", 53000, 443, "S", 60))
        late_flows = agg.process_packet(_scapy_tcp_len(40.3, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, 53000, "RA", 0))
        assert len(late_flows) == 1
        lf = late_flows[0]
        assert lf.src_ip == "192.168.1.10" and lf.dst_ip == "93.184.216.34"
        assert lf.dst_port == 443
        assert lf.total_fwd_packets == 1 and lf.total_bwd_packets == 3
        assert lf.verified_mac == cli_mac
        assert lf.identity_status == "verified_syn_reversed"
        assert agg.window_aggregator.get_unique_port_count("93.184.216.34", now=40.3) == 1

        # Negative case: mid-stream flow with NO handshake remains unverified and resets after timeout
        agg.process_packet(_scapy_tcp_len(60.0, srv_mac, cli_mac, "93.184.216.34", "192.168.1.10", 443, 53001, "PA", 120))
        mid = agg.process_packet(_scapy_tcp_len(75.0, cli_mac, srv_mac, "192.168.1.10", "93.184.216.34", 53001, 443, "S", 20))
        assert len(mid) == 1
        assert mid[0].identity_status == "unverified_midstream" and mid[0].verified_mac is None
        recreated = agg.flush_all()
        assert len(recreated) == 1 and recreated[0].identity_status == "verified_syn"
    finally:
        tracker.close()


def test_sec02_batch_capacity_bypass_blocked_across_pinned_scenarios(tmp_path: Path):
    """SEC-02: Large batches of 500 transient scopes cannot bypass max_tracked_scopes."""
    t0 = datetime(2026, 12, 24, 15, 0, 0, tzinfo=timezone.utc)
    base = _profile_vec()

    # 1. cap=3, 0 pinned + Batch-500 -> stays <= 3
    t_zero = LocalBaselineTracker(db_path=tmp_path / "sec02_0.db", min_warmup_flows=3, max_tracked_scopes=3)
    try:
        batch_500 = [(base, f"ip:b0-{k}", Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(seconds=k)) for k in range(500)]
        t_zero.update_batch_if_safe(batch_500)
        cap0 = t_zero.get_capacity_status()
        assert cap0["tracked_scopes"] == 3
        assert cap0["evictions_performed"] == 497
    finally:
        t_zero.close()

    # 2. cap=3, 1 pinned + Batch-500 -> pinned survives, total == 3
    t_one = LocalBaselineTracker(db_path=tmp_path / "sec02_1.db", min_warmup_flows=3, max_tracked_scopes=3)
    try:
        t_one.pin_scope("dev:pinned-only", t0)
        t_one.update_if_safe(base, "dev:pinned-only", Verdict.NORMAL, 0.1, 0.1, t0)
        t_one.update_batch_if_safe([(base, f"ip:b1-{k}", Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(seconds=k)) for k in range(500)])
        assert t_one.get_capacity_status()["tracked_scopes"] == 3
        assert t_one.get_scope_summary("dev:pinned-only") is not None
    finally:
        t_one.close()

    # 3. cap=3, 5 pinned + repeated Batch-500 + sequential + reopen -> strictly 5 pinned scopes!
    db5 = tmp_path / "sec02_5.db"
    t_five = LocalBaselineTracker(db_path=db5, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        for i in range(5):
            sc = f"dev:pinned-{i}"
            t_five.pin_scope(sc, t0)
            t_five.update_if_safe(base, sc, Verdict.NORMAL, 0.1, 0.1, t0)
        for round_idx in range(2):
            t_five.update_batch_if_safe(
                [(base, f"ip:r{round_idx}-{k}", Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(minutes=round_idx, seconds=k)) for k in range(500)]
            )
            assert t_five.get_capacity_status()["tracked_scopes"] == 5
        for j in range(10):
            t_five.update_if_safe(base, f"ip:seq-{j}", Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(minutes=5, seconds=j))
        cap5 = t_five.get_capacity_status()
        assert cap5["tracked_scopes"] == 5
        assert cap5["pinned_scopes"] == 5
        assert cap5["evictions_performed"] == 1010
        assert cap5["current_deferred_excess"] == 2
    finally:
        t_five.close()

    reopened = LocalBaselineTracker(db_path=db5, min_warmup_flows=3, max_tracked_scopes=3)
    try:
        assert reopened.get_capacity_status()["tracked_scopes"] == 5
        assert reopened.get_capacity_status()["pinned_scopes"] == 5
    finally:
        reopened.close()


def test_sec03_mac_normalization_across_collector_and_aggregator():
    """SEC-03: Equivalent MAC formats normalize cleanly; invalid/multicast entries are rejected."""
    srv_mac = "00:11:22:33:44:55"
    cli_mac_colon = "aa:bb:cc:dd:ee:01"
    for fmt in ("AA-BB-CC-DD-EE-01", "aa:bb:cc:dd:ee:01", "AABBCCDDEE01", " aabb.ccdd.ee01 "):
        cfg = CollectorConfig(local_macs=(fmt,))
        assert cfg.local_macs == (cli_mac_colon,)
        agg = FlowAggregator(local_macs=(fmt,))
        assert agg.local_macs == frozenset({cli_mac_colon})
        pkt_in = _scapy_tcp_len(1.0, srv_mac, cli_mac_colon, "93.184.216.34", "192.168.1.10", 443, 55000, "PA")
        agg.process_packet(pkt_in)
        flow = agg.flush_all()[0]
        assert flow.identity_status == "verified_local_inbound"
        assert flow.verified_mac == cli_mac_colon

    for bad in ("not-a-mac", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "   "):
        with pytest.raises(ValueError):
            CollectorConfig(local_macs=(bad,))
        with pytest.raises(ValueError):
            FlowAggregator(local_macs=(bad,))


def test_sec04_configured_device_identity_vs_verified_mac(tmp_path: Path):
    """SEC-04: Never merge unknown endpoints under default_device_id or promote unverified IDs."""
    srv_mac = "00:11:22:33:44:55"
    cli_1 = "aa:bb:cc:dd:ee:01"
    cli_2 = "aa:bb:cc:dd:ee:02"
    other_mac = "aa:bb:cc:dd:ee:99"

    fe = FeatureEngineer()
    tracker = LocalBaselineTracker(db_path=tmp_path / "sec04.db", min_warmup_flows=2)
    try:
        # Collector with default_device_id ONLY (no local_macs or device_mac_map):
        agg_def = FlowAggregator(default_device_id="sensor-host")
        assert agg_def.default_device_id == "sensor-host"

        # 1. Default ID, no local_macs, unknown client SYN -> must NOT inherit sensor-host
        agg_def.process_packet(_scapy_tcp_len(1.0, cli_1, srv_mac, "192.168.1.10", "93.184.216.34", 56001, 443, "S"))
        # 2. Default ID, no local_macs, reverse-first SYN+ACK from second client -> isolated under cli_2
        agg_def.process_packet(_scapy_tcp_len(2.0, srv_mac, cli_2, "93.184.216.34", "192.168.1.11", 443, 56002, "SA"))
        # 3. Unknown midstream endpoint with default_device_id -> unverified, never inherits sensor-host
        agg_def.process_packet(_scapy_tcp_len(3.0, srv_mac, other_mac, "93.184.216.34", "192.168.1.99", 443, 56003, "PA"))
        def_flows = agg_def.flush_all()
        f_syn, f_sa, f_mid = def_flows[0], def_flows[1], def_flows[2]

        assert f_syn.device_id is None and f_syn.verified_mac == cli_1 and f_syn.identity_status == "verified_syn"
        assert f_sa.device_id is None and f_sa.verified_mac == cli_2 and f_sa.identity_status == "verified_synack_reversed"
        assert f_mid.device_id is None and f_mid.verified_mac is None and f_mid.identity_status == "unverified_midstream"

        _, def_metas, _ = fe.transform_raw_flows(def_flows)
        def_scopes = [tracker.resolve_scope_for_metadata(m) for m in def_metas]
        assert def_scopes[0] == (f"mac:{cli_1}", "mac_randomized_warning")
        assert def_scopes[1] == (f"mac:{cli_2}", "mac_randomized_warning")
        assert def_scopes[0][0] != def_scopes[1][0]
        assert def_scopes[2] == ("eth0", "unverified_midstream_fallback")
        assert all(s != "device:sensor-host" for s, _ in def_scopes)

        # 4. Explicit single local_macs + default_device_id binds matched endpoint only; unlisted stays isolated
        agg_single = FlowAggregator(default_device_id="sensor-host", local_macs=(cli_1,))
        agg_single.process_packet(_scapy_tcp_len(4.0, srv_mac, cli_1, "93.184.216.34", "192.168.1.10", 443, 56004, "PA"))
        agg_single.process_packet(_scapy_tcp_len(4.1, srv_mac, cli_2, "93.184.216.34", "192.168.1.11", 443, 56005, "PA"))
        f_s = agg_single.flush_all()
        assert f_s[0].device_id == "sensor-host" and f_s[0].verified_mac == cli_1 and f_s[0].identity_status == "configured"
        assert f_s[1].device_id is None and f_s[1].verified_mac is None and f_s[1].identity_status == "unverified_midstream"

        # 5. Multiple local_macs + default_device_id must NOT merge distinct endpoints
        agg_multi = FlowAggregator(default_device_id="shared-gateway", local_macs=(cli_1, cli_2))
        agg_multi.process_packet(_scapy_tcp_len(5.0, cli_1, srv_mac, "192.168.1.10", "93.184.216.34", 56006, 443, "PA"))
        agg_multi.process_packet(_scapy_tcp_len(5.1, srv_mac, cli_2, "93.184.216.34", "192.168.1.11", 443, 56007, "PA"))
        fm_multi = agg_multi.flush_all()
        assert fm_multi[0].device_id is None and fm_multi[0].verified_mac == cli_1
        assert fm_multi[1].device_id is None and fm_multi[1].verified_mac == cli_2

        # 6. Explicit device_mac_map maps each endpoint MAC cleanly while leaving unknown unlisted
        agg_map = FlowAggregator(
            default_device_id="ignored-default",
            device_mac_map={"AA-BB-CC-DD-EE-01": "ws-01", "AABBCCDDEE02": "ws-02"},
        )
        agg_map.process_packet(_scapy_tcp_len(6.0, cli_1, srv_mac, "192.168.1.10", "93.184.216.34", 56008, 443, "PA"))
        agg_map.process_packet(_scapy_tcp_len(6.1, srv_mac, cli_2, "93.184.216.34", "192.168.1.11", 443, 56009, "PA"))
        agg_map.process_packet(_scapy_tcp_len(6.2, srv_mac, other_mac, "93.184.216.34", "192.168.1.99", 443, 56010, "PA"))
        fm_map = agg_map.flush_all()

        # 7. Explicit packet-level device_id preserves device identity without trusting server MAC
        pkt_explicit = _scapy_tcp_len(7.0, srv_mac, cli_1, "93.184.216.34", "192.168.1.10", 443, 56011, "PA")
        assert pkt_explicit is not None
        pkt_explicit_with_id = ParsedPacket(
            timestamp=pkt_explicit.timestamp,
            src_ip=pkt_explicit.src_ip,
            dst_ip=pkt_explicit.dst_ip,
            src_port=pkt_explicit.src_port,
            dst_port=pkt_explicit.dst_port,
            protocol=pkt_explicit.protocol,
            ip_len=pkt_explicit.ip_len,
            ack=pkt_explicit.ack,
            psh=pkt_explicit.psh,
            interface_name=pkt_explicit.interface_name,
            src_mac=pkt_explicit.src_mac,
            dst_mac=pkt_explicit.dst_mac,
            device_id="explicit-endpoint-9",
        )
        agg_def.process_packet(pkt_explicit_with_id)
        f_pkt_dev = agg_def.flush_all()[0]
        assert f_pkt_dev.device_id == "explicit-endpoint-9" and f_pkt_dev.verified_mac is None and f_pkt_dev.identity_status == "configured"

        # 8. FeatureEngineer & LocalBaselineTracker refuse to promote an unverified device_id into a trusted device scope
        synthetic_unverified = f_mid.model_copy(
            update={
                "flow_id": "unv-dev-flow",
                "device_id": "sensor-host",
                "src_mac": srv_mac,
                "identity_status": "configured_unverified_endpoint",
            }
        )

        check_flows = fm_map + [f_pkt_dev, synthetic_unverified]
        _, metas_end, _ = fe.transform_raw_flows(check_flows)
        scopes_end = [tracker.resolve_scope_for_metadata(m) for m in metas_end]
        assert metas_end[0].host_scope == "device:ws-01" and scopes_end[0] == ("device:ws-01", "configured_device_id")
        assert metas_end[1].host_scope == "device:ws-02" and scopes_end[1] == ("device:ws-02", "configured_device_id")
        assert metas_end[2].host_scope == "eth0" and scopes_end[2] == ("eth0", "unverified_midstream_fallback")
        assert metas_end[3].host_scope == "device:explicit-endpoint-9" and scopes_end[3] == ("device:explicit-endpoint-9", "configured_device_id")
        assert metas_end[4].host_scope == "eth0" and scopes_end[4] == ("eth0", "interface_fallback_unverified")
    finally:
        tracker.close()


def test_sec05_capacity_telemetry_no_inflation_on_pinned_updates(tmp_path: Path):
    """SEC-05: Repeated normal updates to already-pinned scopes do not inflate evictions_deferred."""
    t0 = datetime(2026, 12, 24, 15, 30, 0, tzinfo=timezone.utc)
    base = _profile_vec()
    tracker = LocalBaselineTracker(db_path=tmp_path / "sec05.db", min_warmup_flows=3, max_tracked_scopes=3)
    try:
        for i in range(5):
            sc = f"dev:pinned-{i}"
            tracker.pin_scope(sc, t0)
            tracker.update_if_safe(base, sc, Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(seconds=i))
        cap_before = tracker.get_capacity_status()
        assert cap_before["capacity_pressure_active"] is True
        assert cap_before["current_deferred_excess"] == 2
        assert cap_before["evictions_deferred"] == 2

        for k in range(50):
            tracker.update_if_safe(base, "dev:pinned-0", Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(minutes=1, seconds=k))
        cap_after = tracker.get_capacity_status()
        assert cap_after["evictions_deferred"] == cap_before["evictions_deferred"]
        assert cap_after["current_deferred_excess"] == 2
    finally:
        tracker.close()


def test_sec06_simultaneous_tcp_syn_and_retransmissions():
    """SEC-06: Retransmissions preserve initiator; opposite-direction simultaneous SYN flags ambiguity."""
    mac_a = "aa:bb:cc:dd:ee:01"
    mac_b = "aa:bb:cc:dd:ee:99"
    srv = "00:11:22:33:44:55"

    # Same-direction SYN retransmission preserves mac_a
    agg = FlowAggregator()
    agg.process_packet(_scapy_tcp_len(1.0, mac_a, srv, "192.168.1.10", "93.184.216.34", 57001, 443, "S"))
    agg.process_packet(_scapy_tcp_len(1.2, mac_a, srv, "192.168.1.10", "93.184.216.34", 57001, 443, "S"))
    f_retx = agg.flush_all()[0]
    assert f_retx.identity_status == "verified_syn" and f_retx.verified_mac == mac_a and f_retx.syn_count == 2

    # SYN+ACK retransmission preserves client MAC
    agg.process_packet(_scapy_tcp_len(2.0, srv, mac_a, "93.184.216.34", "192.168.1.10", 443, 57002, "SA"))
    agg.process_packet(_scapy_tcp_len(2.2, srv, mac_a, "93.184.216.34", "192.168.1.10", 443, 57002, "SA"))
    f_saret = agg.flush_all()[0]
    assert f_saret.identity_status == "verified_synack_reversed" and f_saret.verified_mac == mac_a

    # Opposite-direction simultaneous SYN flags ambiguity instead of overwriting mac_a with mac_b
    agg.process_packet(_scapy_tcp_len(3.0, mac_a, mac_b, "192.168.1.10", "192.168.1.50", 57003, 57004, "S"))
    agg.process_packet(_scapy_tcp_len(3.01, mac_b, mac_a, "192.168.1.50", "192.168.1.10", 57004, 57003, "S"))
    f_sim = agg.flush_all()[0]
    assert f_sim.identity_status == "ambiguous_simultaneous_syn"
    assert f_sim.verified_mac is None
    assert f_sim.total_fwd_packets == 1 and f_sim.total_bwd_packets == 1

    _, metas, _ = FeatureEngineer().transform_raw_flows([f_sim])
    assert metas[0].host_scope == "eth0"


def test_sec07_udp_stateless_identity_and_unsolicited_inbound():
    """SEC-07: Unsolicited inbound UDP/53 stays unverified; matched outbound DNS request+response works."""
    cli = "aa:bb:cc:dd:ee:01"
    srv = "00:11:22:33:44:55"

    def _udp(ts: float, sm: str, dm: str, sip: str, dip: str, sp: int, dp: int, ipv6: bool = False):
        ip_l = IPv6(src=sip, dst=dip) if ipv6 else IP(src=sip, dst=dip)
        pkt = Ether(src=sm, dst=dm) / ip_l / UDP(sport=sp, dport=dp)
        pkt.time = ts
        return parse_scapy_packet(pkt, interface_name="eth0")

    agg = FlowAggregator()
    # 1. Negative: unsolicited inbound UDP from 9.9.9.9:53 MUST stay unverified_stateless
    agg.process_packet(_udp(1.0, srv, cli, "9.9.9.9", "192.168.1.20", 53, 52000))
    # 2. Outbound private-client DNS request + matching response
    agg.process_packet(_udp(2.0, cli, srv, "192.168.1.20", "8.8.8.8", 52001, 53))
    agg.process_packet(_udp(2.02, srv, cli, "8.8.8.8", "192.168.1.20", 53, 52001))
    # 3. Ambiguous / nonstandard / DHCP / test-net / global cases without local_macs
    agg.process_packet(_udp(3.0, cli, srv, "192.168.1.20", "192.168.1.2", 52002, 53))     # priv-to-priv
    agg.process_packet(_udp(4.0, cli, srv, "1.1.1.1", "8.8.8.8", 52003, 53))              # pub-to-pub
    agg.process_packet(_udp(5.0, cli, srv, "203.0.113.10", "8.8.8.8", 52004, 53))         # RFC5737 TEST-NET
    agg.process_packet(_udp(6.0, cli, srv, "192.168.1.20", "1.1.1.1", 52005, 8443))       # nonstandard port
    agg.process_packet(_udp(7.0, cli, "ff:ff:ff:ff:ff:ff", "0.0.0.0", "255.255.255.255", 68, 67))  # DHCP discover
    agg.process_packet(_udp(8.0, cli, srv, "fd00::20", "2001:4860:4860::8888", 52006, 53, ipv6=True))  # IPv6 ULA DNS
    agg.process_packet(_udp(9.0, cli, srv, "2606:4700:4700::1111", "2001:4860:4860::8888", 52007, 53, ipv6=True))  # IPv6 pub

    flows = agg.flush_all()
    assert flows[0].identity_status == "unverified_stateless" and flows[0].verified_mac is None
    assert flows[1].identity_status == "verified_udp_client" and flows[1].verified_mac == cli and flows[1].total_bwd_packets == 1
    assert flows[2].identity_status == "unverified_stateless" and flows[2].verified_mac is None
    assert flows[3].identity_status == "unverified_stateless" and flows[3].verified_mac is None
    assert flows[4].identity_status == "unverified_stateless" and flows[4].verified_mac is None
    assert flows[5].identity_status == "unverified_stateless" and flows[5].verified_mac is None
    assert flows[6].identity_status == "unverified_stateless" and flows[6].verified_mac is None
    assert flows[7].identity_status == "verified_udp_client" and flows[7].verified_mac == cli
    assert flows[8].identity_status == "unverified_stateless" and flows[8].verified_mac is None


def test_sec08_reset_scope_cleans_all_dependent_aliases(tmp_path: Path):
    """SEC-08: reset_scope deletes all scope rows including device_aliases while preserving others."""
    db_path = tmp_path / "sec08.db"
    t0 = datetime(2026, 12, 24, 16, 0, 0, tzinfo=timezone.utc)
    base = _profile_vec()
    tracker = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3)
    try:
        for sc in ("dev:alpha", "dev:beta"):
            for i in range(3):
                tracker.update_if_safe(base, sc, Verdict.NORMAL, 0.1, 0.1, t0 + timedelta(seconds=i))
        tracker.pin_scope("dev:alpha", t0)
        tracker.register_device_alias("ip:10.0.0.10", "dev:alpha", now_utc=t0)
        tracker.rebind_device_ip("dev:alpha", new_src_ip="10.0.0.11", src_mac="aa:bb:cc:dd:ee:01", now_utc=t0)
        tracker.register_device_alias("ip:10.0.0.20", "dev:beta", now_utc=t0)
        tracker.record_anomaly_observation("dev:alpha", 5.0, 2, now_utc=t0)

        tracker.reset_scope("dev:alpha")
        tracker.reset_scope("dev:alpha")  # Idempotent second reset
    finally:
        tracker.close()

    conn = sqlite3.connect(str(db_path))
    try:
        for tbl, col in [
            ("baseline_scopes", "host_scope"),
            ("baseline_feature_stats", "host_scope"),
            ("device_anomaly_events", "host_scope"),
            ("device_categorical_stats", "host_scope"),
            ("device_warmup_samples", "host_scope"),
            ("protected_scopes", "host_scope"),
            ("device_aliases", "canonical_scope"),
        ]:
            assert conn.execute(f"SELECT COUNT(*) FROM {tbl} WHERE {col} = 'dev:alpha'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM device_aliases WHERE canonical_scope = 'dev:beta'").fetchone()[0] == 1
    finally:
        conn.close()

    reopened = LocalBaselineTracker(db_path=db_path, min_warmup_flows=3)
    try:
        meta_stale = FlowMetadata(flow_id="stale", src_ip="10.0.0.11")
        sc_after, _ = reopened.resolve_scope_for_metadata(meta_stale, allow_ephemeral_ip_fallback=False)
        assert sc_after != "dev:alpha"
        meta_beta = FlowMetadata(flow_id="beta", src_ip="10.0.0.20")
        assert reopened.resolve_scope_for_metadata(meta_beta) == ("dev:beta", "dhcp_rebound_alias")
    finally:
        reopened.close()
