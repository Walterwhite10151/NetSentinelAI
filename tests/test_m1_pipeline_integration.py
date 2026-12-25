"""M1 integration tests: model discovery/provenance, end-to-end pipeline, alerts & dashboard contracts."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import numpy as np
import pytest

from agent.network_collector import CollectorConfig, NetworkCollector
from agent.platform_adapter import InterfaceInfo, ParsedPacket, PlatformAdapter
from data_pipeline.config import PreprocessingConfig
from data_pipeline.preprocessing import FlowPreprocessor
from detection import (
    BatchDetectionReport,
    DashboardSnapshot,
    DeviceProfileSummary,
    IncidentHistoryRecord,
    KNOWN_DATASET_LIMITATIONS,
    LocalBaselineTracker,
    ModelIntegrityError,
    ModelManager,
    NetSentinelPipeline,
    NetworkActivityEvent,
    SchemaValidationError,
    StructuredThreatAlert,
    TrainingConfig,
    Verdict,
)
from detection.dashboard_fixtures import (
    build_sample_activity_events,
    build_sample_alerts,
    build_sample_dashboard_snapshot,
    build_sample_device_profiles,
    build_sample_model_evidence,
)
from detection.contracts import FlowMetadata
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION
from training.artifact_exporter import export_model_bundle
from training.config import ArtifactExportConfig


class _DummyConsumer:
    def __init__(self) -> None:
        self.reports: list[BatchDetectionReport] = []
        self.snapshots: list[DashboardSnapshot] = []

    def publish_report(self, report: BatchDetectionReport) -> None:
        self.reports.append(report)

    def publish_snapshot(self, snapshot: DashboardSnapshot) -> None:
        self.snapshots.append(snapshot)


class _NoopBackend:
    def __init__(self) -> None:
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, interface, on_packet, bpf_filter=None, promiscuous=False, on_error=None) -> None:
        self._running = True

    def stop(self) -> None:
        self._running = False

    def get_stats(self) -> dict[str, int | None]:
        return {"packets_dropped": 0, "ignored_packets": 0}


class _DummyAdapter(PlatformAdapter):
    def __init__(self) -> None:
        super().__init__(os_name="linux")

    def list_interfaces(self) -> list[InterfaceInfo]:
        return [
            InterfaceInfo(name="eth0", description="Test NIC", addresses=("192.168.1.10",), is_up=True)
        ]


def _make_synthetic_bundle(target_root: Path, candidate_name: str, version: str) -> Path:
    rng = np.random.default_rng(7)
    n_per = 15
    X_list = []
    y_list = []
    for cls_idx, cls_name in enumerate(CANONICAL_CLASSES):
        base = rng.uniform(5.0 + cls_idx * 4.0, 8.0 + cls_idx * 4.0, size=(n_per, len(CANONICAL_FEATURE_NAMES)))
        base[:, 24] = 1.0 if cls_name != "NORMAL" else 0.0
        base[:, 25] = 1.0 if cls_name == "NORMAL" else 0.0
        base[:, 26] = 0.0
        base[:, 23] = 0.0 if cls_name != "NORMAL" else 1.0
        base[:, 17:22] = np.clip(base[:, 17:22] / 40.0, 0.0, 1.0)
        base[:, 22] = np.clip(base[:, 22], 0.0, 10.0)
        base[:, 27] = np.clip(np.round(base[:, 27]), 1.0, 20.0)
        X_list.append(base)
        y_list.extend([cls_name] * n_per)

    X = np.vstack(X_list)
    mgr = ModelManager.fit_from_canonical(
        X,
        y_list,
        bundle_version=version,
        config=TrainingConfig(n_estimators_rf=15, n_estimators_xgb=15, calibration_cv=2),
    )
    prep = FlowPreprocessor(config=PreprocessingConfig(scaling_strategy="none"))
    prep.fit(X)
    prep_path = target_root / "_prep.json"
    prep.save(prep_path)

    res = export_model_bundle(
        mgr,
        config=ArtifactExportConfig(
            output_root=str(target_root),
            candidate_name=candidate_name,
            bundle_version=version,
        ),
        companion_reports={
            "training_summary.json": {
                "dataset_source": "synthetic-m1-fixture",
                "byte_semantics": "l4_payload_only (fixture)",
                "generated_at_utc": "2026-12-24T12:00:00+00:00",
            }
        },
        preprocessing_bundle_path=prep_path,
        X_verify_sample=X[:5],
    )
    return Path(res.bundle_dir)


def test_m1_model_discovery_provenance_preprocessing_and_load_failure(tmp_path: Path) -> None:
    """Verify bundle discovery, calibration/provenance retention, preprocessor loading & error safety."""
    models_root = tmp_path / "models" / "v2"
    _make_synthetic_bundle(models_root, "candidate_001", "2.0.0-c1")
    _make_synthetic_bundle(models_root, "candidate_003", "2.0.0-c3")

    discovered = ModelManager.discover_bundles([models_root])
    assert [p.name for p in discovered] == ["candidate_003", "candidate_001"]

    loaded = ModelManager.load_preferred_bundle([models_root])
    meta = loaded.get_bundle_metadata()
    assert meta.bundle_version == "2.0.0-c3"
    assert meta.schema_version == SCHEMA_VERSION
    assert meta.schema_hash == CANONICAL_SCHEMA_HASH
    assert meta.has_preprocessing_bundle is True
    assert meta.calibration_status["rf_binary"]["calibrated"] is True
    assert meta.calibration_status["xgb_multiclass"]["calibrated"] is True
    assert meta.training_provenance["dataset_source"] == "synthetic-m1-fixture"
    assert meta.known_limitations["cic_ids2017_botnet_f1"] == 0.0
    assert meta.known_limitations["feature_28_psi"] == 11.54

    loaded_prep = loaded.load_preprocessor()
    assert loaded_prep is not None and loaded_prep.is_fitted is True

    X_probe = np.ones((2, len(CANONICAL_FEATURE_NAMES)), dtype=np.float64)
    preds = loaded.predict_raw(X_probe)
    assert preds.rf_binary_prob.shape == (2,)
    assert preds.xgb_multiclass_probs.shape == (2, len(CANONICAL_CLASSES))
    assert np.allclose(preds.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)

    # Schema mismatch / invalid classes / tampered preprocessor raise expected errors
    assert ModelManager.discover_bundles([tmp_path / "nonexistent"]) == []
    bad_dir = tmp_path / "broken_bundle"
    bad_dir.mkdir()
    (bad_dir / "manifest.json").write_text(json.dumps({"schema_version": "1.0.0"}), encoding="utf-8")
    with pytest.raises(SchemaValidationError):
        ModelManager.load_bundle(bad_dir)

    bad_cls_dir = tmp_path / "bad_classes_bundle"
    bad_cls_dir.mkdir()
    (bad_cls_dir / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "schema_hash": CANONICAL_SCHEMA_HASH,
                "feature_names": list(CANONICAL_FEATURE_NAMES),
                "classes": ["NORMAL", "WRONG_CLASS"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SchemaValidationError, match="classes mismatch"):
        ModelManager.load_bundle(bad_cls_dir)

    missing_dir = tmp_path / "empty_bundle"
    missing_dir.mkdir()
    with pytest.raises(ModelIntegrityError):
        ModelManager.load_bundle(missing_dir)


def test_m1_end_to_end_pipeline_alerts_dedup_and_dashboard_contracts(tmp_path: Path) -> None:
    """Verify Collector -> Preprocessor -> Baseline -> ML/OOD -> Fusion -> Deduplicated Alerts -> Dashboard."""
    models_root = tmp_path / "models" / "v2"
    bundle_dir = _make_synthetic_bundle(models_root, "candidate_003", "2.0.0-m1")

    base_ts = 1_700_001_000.0
    cli_mac = "ac:bb:cc:dd:ee:01"
    srv_mac = "00:11:22:33:44:55"
    collector = NetworkCollector(
        config=CollectorConfig(interface="eth0", local_macs=(cli_mac,), device_mac_map={cli_mac: "ws-m1"}),
        platform_adapter=_DummyAdapter(),
        backend=_NoopBackend(),
    )
    baseline = LocalBaselineTracker(db_path=tmp_path / "m1_baseline.db", min_warmup_flows=2)
    normal_vec = np.full((len(CANONICAL_FEATURE_NAMES),), 6.5, dtype=np.float64)
    normal_vec[17:22] = 0.2
    normal_vec[22] = 1.0
    normal_vec[23] = 1.0
    normal_vec[24] = 0.0
    normal_vec[25] = 1.0
    normal_vec[26] = 0.0
    normal_vec[27] = 1.0
    assert baseline.update_if_safe(
        normal_vec,
        "device:ws-m1",
        Verdict.NORMAL,
        0.1,
        0.2,
        metadata=FlowMetadata(
            flow_id="seed-norm-ws-m1",
            device_id="ws-m1",
            verified_mac=cli_mac,
            interface_name="eth0",
            host_scope="device:ws-m1",
            identity_status="configured",
        ),
    ) is True
    consumer = _DummyConsumer()

    pipeline = NetSentinelPipeline(
        collector=collector,
        baseline_tracker=baseline,
        model_bundle_dir=bundle_dir,
        dashboard_consumers=[consumer],
        dedup_window_seconds=120.0,
        max_pending_batches=2,
    )
    try:
        assert pipeline.ml_available is True

        collector.start()
        try:
            # Wait for queue or ingest_packet synchronously after stop: use flush/collect cleanly
            pass
        finally:
            collector.stop()
        # Ingest after stop -> processed synchronously into _flow_queue (RST closes flows)
        for offset in (0.0, 2.0):
            collector.ingest_packet(
                ParsedPacket(
                    timestamp=base_ts + offset,
                    src_ip="192.168.1.10",
                    dst_ip="93.184.216.34",
                    src_port=55000 + int(offset),
                    dst_port=443,
                    protocol="TCP",
                    ip_len=120,
                    syn=True,
                    interface_name="eth0",
                    src_mac=cli_mac,
                    dst_mac=srv_mac,
                )
            )
            collector.ingest_packet(
                ParsedPacket(
                    timestamp=base_ts + offset + 0.05,
                    src_ip="93.184.216.34",
                    dst_ip="192.168.1.10",
                    src_port=443,
                    dst_port=55000 + int(offset),
                    protocol="TCP",
                    ip_len=600,
                    rst=True,
                    ack=True,
                    interface_name="eth0",
                    src_mac=srv_mac,
                    dst_mac=cli_mac,
                )
            )
        flows = collector.collect_batch(max_flows=10, timeout_sec=0.1) + collector.flush(enqueue=False)
        assert len(flows) == 2

        out1 = pipeline.process_flows([flows[0]])
        out2 = pipeline.process_flows([flows[1]])
        assert out1.report is not None and out1.ml_available is True
        assert len(out1.activity_events) == 1
        evt = out1.activity_events[0]
        assert evt.device_id == "ws-m1"
        assert evt.verified_mac == cli_mac
        assert evt.host_scope == "device:ws-m1"
        assert consumer.snapshots and consumer.reports

        # Non-blocking background queue drops cleanly when saturated without crashing
        assert pipeline.submit_flows([flows[0]]) is True
        assert pipeline.submit_flows([flows[1]]) is True
        assert pipeline.submit_flows([flows[0]]) is False  # queue maxsize=2
        pipeline.start()
        deadline = time.monotonic() + 2.0
        while pipeline._pending_queue.qsize() > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        pipeline.stop()

        snap = pipeline.get_dashboard_snapshot()
        assert isinstance(snap, DashboardSnapshot)
        assert snap.passive_only is True
        assert snap.pipeline_health["batches_dropped_queue_full"] >= 1
        assert len(snap.device_inventory) >= 1
        ws_profiles = [d for d in snap.device_inventory if d.host_scope == "device:ws-m1"]
        assert len(ws_profiles) == 1
        # Anti-poisoning guard: flagged OOD flows must not increment ws-m1's normal baseline count.
        assert ws_profiles[0].observed_flows == 1
        assert snap.model_evidence_summary is not None
        assert snap.model_evidence_summary.known_limitations == KNOWN_DATASET_LIMITATIONS
        assert out1.new_alerts and out2.updated_incidents
        # Repeated identical dst/verdict flows deduplicate into incident history.
        assert out2.updated_incidents[0].occurrence_count >= 2
    finally:
        baseline.close()


def test_m1_pipeline_degrades_gracefully_without_model_bundle(tmp_path: Path) -> None:
    """Missing/broken model bundle must not crash collector and must use honest baseline-only verdicts."""
    baseline = LocalBaselineTracker(db_path=tmp_path / "m1_noml.db", min_warmup_flows=3)
    collector = NetworkCollector(
        config=CollectorConfig(interface="eth0"),
        platform_adapter=_DummyAdapter(),
        backend=_NoopBackend(),
    )
    collector.start()
    collector.stop()
    pipeline = NetSentinelPipeline(
        collector=collector,
        baseline_tracker=baseline,
        model_bundle_dir=tmp_path / "missing_bundle_dir",
    )
    try:
        assert pipeline.ml_available is False
        assert pipeline.model_load_error is not None

        # Warm normal baseline using collector packets
        cli_mac = "ac:bb:cc:dd:ee:02"
        srv_mac = "00:11:22:33:44:55"
        for i in range(4):
            collector.ingest_packet(
                ParsedPacket(
                    timestamp=100.0 + i,
                    src_ip="192.168.1.25",
                    dst_ip="93.184.216.34",
                    src_port=52000 + i,
                    dst_port=443,
                    protocol="TCP",
                    ip_len=120,
                    syn=True,
                    interface_name="eth0",
                    src_mac=cli_mac,
                    dst_mac=srv_mac,
                )
            )
            collector.ingest_packet(
                ParsedPacket(
                    timestamp=100.1 + i,
                    src_ip="93.184.216.34",
                    dst_ip="192.168.1.25",
                    src_port=443,
                    dst_port=52000 + i,
                    protocol="TCP",
                    ip_len=500,
                    rst=True,
                    ack=True,
                    interface_name="eth0",
                    src_mac=srv_mac,
                    dst_mac=cli_mac,
                )
            )
        warm_flows = collector.collect_batch(max_flows=10, timeout_sec=0.1) + collector.flush(enqueue=False)
        assert len(warm_flows) == 4
        for wf in warm_flows:
            out_w = pipeline.process_flows([wf])
            assert out_w.ml_available is False
            assert out_w.report is not None and out_w.report.results[0].verdict is Verdict.NORMAL

        # Sudden behavioral shift collected directly via pipeline.collect_and_analyze_once()
        collector.ingest_packet(
            ParsedPacket(
                timestamp=200.0,
                src_ip="192.168.1.25",
                dst_ip="203.0.113.99",
                src_port=52999,
                dst_port=22,
                protocol="TCP",
                ip_len=60000,
                syn=True,
                rst=True,
                interface_name="eth0",
                src_mac=cli_mac,
                dst_mac=srv_mac,
            )
        )
        out_a = pipeline.collect_and_analyze_once(max_flows=10, timeout_sec=0.1)
        assert out_a.report is not None
        res_a = out_a.report.results[0]
        assert res_a.verdict is Verdict.UNUSUAL_BEHAVIOUR
        assert "ML_UNAVAILABLE_BASELINE_ONLY" in res_a.decision_breakdown.triggered_gates
        assert len(out_a.new_alerts) == 1
        alert = out_a.new_alerts[0]
        assert alert.supervised_evidence["available"] is False
        assert alert.ood_evidence["available"] is False
        assert alert.verified_mac == cli_mac
    finally:
        baseline.close()


def test_m1_dashboard_fixtures_conform_to_contracts() -> None:
    """Validate Divy's reusable mock dashboard fixtures match Pydantic contracts cleanly."""
    snap = build_sample_dashboard_snapshot()
    assert isinstance(snap, DashboardSnapshot)
    assert all(isinstance(e, NetworkActivityEvent) for e in build_sample_activity_events())
    assert all(isinstance(d, DeviceProfileSummary) for d in build_sample_device_profiles())
    assert all(isinstance(a, StructuredThreatAlert) for a in build_sample_alerts())
    assert all(isinstance(inc, IncidentHistoryRecord) for inc in snap.incident_history)
    ev = build_sample_model_evidence()
    assert ev.known_limitations["cic_ids2017_botnet_f1"] == 0.0
    assert snap.passive_only is True


def test_pcap_replay_to_pipeline_feature_parity_and_byte_mismatch_warning(tmp_path: Path) -> None:
    """Verify real PCAP parsing -> FlowAggregator -> FeatureEngineer -> NetSentinelPipeline parity."""
    from scapy.all import IP, TCP, Ether, wrpcap  # type: ignore[import-untyped]
    from data_pipeline.feature_engineering import extract_raw_flows_from_pcap

    pcap_path = tmp_path / "sample_traffic.pcap"
    cli_mac = "ac:bb:cc:dd:ee:11"
    srv_mac = "00:11:22:33:44:99"
    pkts = [
        Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51000, dport=443, flags="S") / b"hello",
        Ether(src=srv_mac, dst=cli_mac) / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=443, dport=51000, flags="SA") / b"world!",
        Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51000, dport=443, flags="R"),
    ]
    pkts[0].time = 1700000100.00
    pkts[1].time = 1700000100.02
    pkts[2].time = 1700000100.04
    wrpcap(str(pcap_path), pkts)

    flows = extract_raw_flows_from_pcap(pcap_path)
    assert len(flows) == 1
    flow = flows[0]
    assert flow.protocol == "TCP"
    # L3 IP total lengths: packet 0 = 20+20+5=45, packet 2 = 20+20=40 -> fwd=85; packet 1 = 20+20+6=46 -> bwd=46
    assert flow.total_fwd_bytes == 85
    assert flow.total_bwd_bytes == 46
    assert flow.verified_mac == cli_mac

    models_root = tmp_path / "models" / "v2"
    bundle_dir = _make_synthetic_bundle(models_root, "candidate_003", "2.0.0-pcap-test")
    baseline = LocalBaselineTracker(db_path=tmp_path / "pcap_baseline.db", min_warmup_flows=2)
    pipeline = NetSentinelPipeline(
        baseline_tracker=baseline,
        model_bundle_dir=bundle_dir,
    )
    try:
        out = pipeline.process_flows(flows)
        assert out.report is not None
        assert out.snapshot is not None
        # Synthetic bundle declares l4_payload_only -> parity warning must be surfaced honestly
        parity = out.snapshot.pipeline_health["feature_parity"]
        assert parity["parity_status"] == "byte_semantics_mismatch"
        assert parity["live_byte_semantics"] == "l3_ip_total"
        assert any("byte-semantics mismatch" in w.lower() for w in out.warnings)
    finally:
        baseline.close()
