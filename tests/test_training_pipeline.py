"""Unit tests for dataset preparation checks, leakage auditing, and full training pipeline."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION, SchemaValidationError, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_loader import (
    audit_dataframe_leakage,
    audit_feature_matrix,
    load_prepared_splits,
)
from training.split_manager import audit_cross_split_leakage
from training.trainer import ModelSuiteTrainer
from training.training_pipeline import TrainingPipeline


def _save_synthetic_prepared_dir(root: Path, n_per_class: int = 30, seed: int = 17) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    df, y = generate_synthetic_flows(n_per_class=n_per_class, seed=seed)
    X = validate_feature_dataframe(df)
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_ids = np.array([class_to_id[lbl] for lbl in y], dtype=np.int64)

    n = len(X)
    n_tr = int(0.70 * n)
    n_va = int(0.85 * n)
    for name, sl in (("train", slice(0, n_tr)), ("val", slice(n_tr, n_va)), ("test", slice(n_va, n))):
        np.savez_compressed(
            root / f"{name}.npz",
            X=X[sl],
            y_label=np.asarray(y[sl], dtype=str),
            y_id=y_ids[sl],
            feature_names=np.asarray(CANONICAL_FEATURE_NAMES, dtype=str),
            schema_version=np.array([SCHEMA_VERSION], dtype=str),
            schema_hash=np.array([CANONICAL_SCHEMA_HASH], dtype=str),
        )
    import json

    (root / "dataset_manifest.json").write_text(
        json.dumps(
            {
                "dataset_source": "synthetic_unit_test_fixture",
                "byte_semantics": "l3_ip_total",
                "schema_version": SCHEMA_VERSION,
                "schema_hash": CANONICAL_SCHEMA_HASH,
            }
        ),
        encoding="utf-8",
    )
    return root


def test_dataset_audit_and_leakage_detection():
    df, y = generate_synthetic_flows(n_per_class=8, seed=12)
    X = validate_feature_dataframe(df)
    # Inject exact duplicate with contradictory label
    X_dup = np.vstack([X, X[0:1]])
    y_dup = np.append(y, "WEB_ATTACK" if y[0] != "WEB_ATTACK" else "NORMAL")
    rep = audit_feature_matrix(X_dup, y_dup, split_name="dup_check")
    assert rep.exact_duplicate_rows == 1
    assert rep.contradictory_duplicate_groups == 1

    flagged = audit_dataframe_leakage(["flow_duration_ms", "src_ip", "Label", "timestamp_utc"])
    assert set(flagged) == {"src_ip", "Label", "timestamp_utc"}

    lk = audit_cross_split_leakage(X[:20], X[19:30], X[30:], train_indices=range(20), val_indices=range(19, 30), test_indices=range(30, len(X)))
    assert lk.is_index_disjoint is False
    assert lk.train_val_index_overlap == 1
    assert lk.train_val_feature_duplicates >= 1


def test_loader_rejects_non_canonical_labels(tmp_path: Path):
    prep = _save_synthetic_prepared_dir(tmp_path / "bad_labels", n_per_class=10)
    with np.load(prep / "train.npz", allow_pickle=False) as arc:
        data = {k: arc[k] for k in arc.files}
    y_bad = data["y_label"].copy()
    y_bad[0] = "UNKNOWN"
    data["y_label"] = y_bad
    np.savez_compressed(prep / "train.npz", **data)
    with pytest.raises(SchemaValidationError, match="Non-canonical labels"):
        load_prepared_splits(prep)


def test_end_to_end_training_pipeline_and_missing_class_support(tmp_path: Path):
    prep = _save_synthetic_prepared_dir(tmp_path / "prep", n_per_class=28, seed=23)
    cfg = TrainingPipelineConfig(
        model_training=ModelTrainingConfig(
            random_state=42,
            n_jobs=1,
            rf_n_estimators=20,
            rf_max_depth=10,
            xgb_n_estimators=20,
            xgb_max_depth=4,
            calibration_cv=2,
            compare_calibration_methods=True,
        ),
        search=ModelSearchConfig(enabled=True, max_candidates_per_model=2),
        threshold=ThresholdOptimizationConfig(threshold_grid_step=0.05),
        evaluation=EvaluationConfig(run_decision_engine_eval=True, max_decision_engine_eval_rows=200),
        export=ArtifactExportConfig(
            output_root=str(tmp_path / "models" / "v2"),
            candidate_name="unit_cand_001",
            bundle_version="2.0.0-unit-cand",
            verify_reload=True,
        ),
    )
    summary = TrainingPipeline(config=cfg).run_from_prepared_dir(prep)
    assert summary.bundle_export.reload_verified is True
    assert summary.leakage_audit.train_test_feature_duplicates == 0
    assert (Path(summary.bundle_export.bundle_dir) / "training_metadata.json").is_file()
    assert (Path(summary.bundle_export.bundle_dir) / "run_summary.json").is_file()
    assert summary.trained_metadata["selected_hyperparameters"]["isolation_forest"]["trained_on"] == "NORMAL_ONLY"

    # Also test trainer with a subset of canonical classes (missing PORT_SCAN, BRUTE_FORCE, BOTNET)
    df, y = generate_synthetic_flows(n_per_class=25, seed=31)
    mask = np.isin(y, ["NORMAL", "DOS_DDOS", "WEB_ATTACK"])
    X_sub = validate_feature_dataframe(df.loc[mask].reset_index(drop=True))
    y_sub = y[mask]
    split = int(0.75 * len(X_sub))
    trainer = ModelSuiteTrainer(
        training_config=ModelTrainingConfig(rf_n_estimators=15, xgb_n_estimators=15, calibration_cv=2, n_jobs=1, compare_calibration_methods=False),
        search_config=ModelSearchConfig(enabled=False),
    )
    res = trainer.fit(X_sub[:split], y_sub[:split], X_sub[split:], y_sub[split:], bundle_version="2.0.0-partial")
    preds = res.model_manager.predict_raw(X_sub[split:])
    for absent in ("PORT_SCAN", "BRUTE_FORCE", "BOTNET"):
        assert np.allclose(preds.xgb_multiclass_probs[:, CANONICAL_CLASSES.index(absent)], 0.0)
    assert np.allclose(preds.xgb_multiclass_probs.sum(axis=1), 1.0, atol=1e-5)


def test_detect_encoding_handles_mid_file_cp1252_byte(tmp_path: Path):
    """Regression test for CIC-IDS2017 WebAttacks CSV containing 0x96 past the first 64 KB."""
    from data_pipeline.ingestion import _detect_encoding

    csv_path = tmp_path / "web_attacks_encoding.csv"
    ascii_padding = b"a,b,BENIGN\n" * 8000  # > 80 KB of pure ASCII
    cp1252_row = b"a,b,Web Attack \x96 Brute Force\n"
    csv_path.write_bytes(ascii_padding + cp1252_row)

    detected = _detect_encoding(csv_path, ("utf-8-sig", "utf-8", "cp1252", "latin-1"))
    assert detected == "cp1252"


def test_pcap_live_collector_vs_dataset_preparer_l3_feature_parity(tmp_path: Path):
    """Equivalent packets through NetworkCollector (live) and ReproducibleDatasetPreparer (training) match on all 28 features."""
    import time
    from scapy.all import IP, TCP, UDP, Ether, rdpcap, wrpcap  # type: ignore[import-untyped]

    from agent.network_collector import CollectorConfig, NetworkCollector
    from agent.platform_adapter import InterfaceInfo, PlatformAdapter, parse_scapy_packet
    from data_pipeline.feature_engineering import FeatureEngineer, extract_raw_flows_from_pcap
    from detection.schema import CANONICAL_BYTE_SEMANTICS, FeatureCompatibilityError
    from training.dataset_preparer import DatasetPreparationConfig, ReproducibleDatasetPreparer

    pcap_path = tmp_path / "parity_capture.pcap"
    cli_mac = "ac:bb:cc:dd:ee:11"
    srv_mac = "00:11:22:33:44:99"
    pkts = []
    # Build 20 distinct TCP/UDP flows across different ports/payload sizes so chronological split works cleanly.
    base_ts = 1700001000.0
    labels = []
    for idx in range(20):
        t0 = base_ts + idx * 0.5
        dport = 80 if idx < 10 else (8000 + idx)
        payload = b"A" * (12 + idx * 3)
        p1 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=40000 + idx, dport=dport, flags="S") / payload
        p2 = Ether(src=srv_mac, dst=cli_mac) / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=dport, dport=40000 + idx, flags="SA") / (b"R" * (8 + idx))
        p3 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=40000 + idx, dport=dport, flags="FA")
        p1.time = t0
        p2.time = t0 + 0.02 + idx * 0.001
        p3.time = t0 + 0.05 + idx * 0.002
        pkts.extend([p1, p2, p3])
        labels.append("NORMAL" if idx < 10 else "PORT_SCAN")
    # Add 2 UDP flows too
    u1 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53000, dport=53) / b"query-123"
    u2 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53001, dport=5353) / b"mdns-test-payload"
    u1.time = base_ts + 20.0
    u2.time = base_ts + 21.0
    pkts.extend([u1, u2])
    labels.extend(["NORMAL", "NORMAL"])
    wrpcap(str(pcap_path), pkts)

    class _DummyBackend:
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

    # Path A: Live NetworkCollector + FlowAggregator (replaying wire-saved PCAP packets so timestamps match 1:1)
    wire_pkts = list(rdpcap(str(pcap_path)))
    adapter = _DummyAdapter()
    collector = NetworkCollector(
        config=CollectorConfig(interface="eth0", idle_timeout_sec=120.0, flush_on_stop=True),
        platform_adapter=adapter,
        backend=_DummyBackend(),
    )
    collector.start()
    for pkt in wire_pkts:
        parsed = parse_scapy_packet(pkt, interface_name="eth0")
        assert parsed is not None
        assert collector.ingest_packet(parsed) is True
    deadline = time.monotonic() + 3.0
    while collector.get_metrics().packets_processed < len(wire_pkts) and time.monotonic() < deadline:
        time.sleep(0.02)
    collector.stop()
    live_flows = collector.collect_batch(max_flows=len(labels) + 10, timeout_sec=0.5)
    # Match flow order deterministically by flow_id/timestamp in case worker emitted in batches
    live_flows = sorted(live_flows, key=lambda f: (f.timestamp_utc, f.src_port, f.dst_port))

    # Path B: Training PCAP extraction
    train_flows = sorted(
        extract_raw_flows_from_pcap(pcap_path, idle_timeout_sec=120.0),
        key=lambda f: (f.timestamp_utc, f.src_port, f.dst_port),
    )
    assert len(live_flows) == len(train_flows) == len(labels)

    fe = FeatureEngineer()
    X_live, _, _ = fe.transform_raw_flows(live_flows)
    X_train_fe, _, _ = fe.transform_raw_flows(train_flows)
    assert X_live.shape == X_train_fe.shape == (len(labels), len(CANONICAL_FEATURE_NAMES))
    assert np.allclose(X_live, X_train_fe, rtol=1e-9, atol=1e-9)

    # Prepare reproducible training dataset from PCAP with strict L3 parity required
    prep_dir = tmp_path / "prepared_pcap_l3"
    prep_cfg = DatasetPreparationConfig(
        dataset_identity="pcap_parity_fixture",
        embargo_rows=0,
        deduplicate_exact_features=False,
        require_l3_byte_parity=True,
    )
    art = ReproducibleDatasetPreparer(prep_cfg).prepare_from_pcap(
        pcap_path,
        prep_dir,
        flow_labels=labels,
        idle_timeout_sec=120.0,
        is_synthetic_fixture=True,
    )
    assert art.byte_semantics == CANONICAL_BYTE_SEMANTICS

    splits = load_prepared_splits(prep_dir)
    assert splits.byte_semantics == CANONICAL_BYTE_SEMANTICS
    assert splits.manifest["feature_definition"]["byte_semantics"] == CANONICAL_BYTE_SEMANTICS

    # Verify TrainingPipeline accepts PCAP-prepared L3 splits with require_l3_byte_parity=True
    tp_cfg = TrainingPipelineConfig(
        model_training=ModelTrainingConfig(
            rf_n_estimators=15,
            xgb_n_estimators=15,
            calibration_cv=2,
            n_jobs=1,
            compare_calibration_methods=False,
        ),
        search=ModelSearchConfig(enabled=False),
        threshold=ThresholdOptimizationConfig(threshold_grid_step=0.1),
        evaluation=EvaluationConfig(run_decision_engine_eval=False),
        export=ArtifactExportConfig(
            output_root=str(tmp_path / "models" / "v2"),
            candidate_name="pcap_l3_cand",
            bundle_version="2.0.0-pcap-l3",
            verify_reload=True,
        ),
        require_l3_byte_parity=True,
    )
    summary = TrainingPipeline(config=tp_cfg).run_from_prepared_dir(prep_dir)
    assert summary.byte_semantics == CANONICAL_BYTE_SEMANTICS
    assert summary.bundle_export.reload_verified is True
    assert summary.trained_metadata["feature_definition"]["byte_semantics"] == CANONICAL_BYTE_SEMANTICS

    # Verify TrainingPipeline rejects l4_payload_only splits when require_l3_byte_parity=True
    from training.dataset_loader import PreparedDatasetSplits

    l4_splits = PreparedDatasetSplits(
        source_dir=splits.source_dir,
        dataset_source="cic_ids2017_ml_csv",
        byte_semantics="l4_payload_only",
        schema_version=splits.schema_version,
        schema_hash=splits.schema_hash,
        X_train=splits.X_train,
        y_train=splits.y_train,
        X_val=splits.X_val,
        y_val=splits.y_val,
        X_test=splits.X_test,
        y_test=splits.y_test,
        manifest={"byte_semantics": "l4_payload_only"},
        audits=splits.audits,
    )
    with pytest.raises(FeatureCompatibilityError, match="l3_ip_total"):
        TrainingPipeline(config=tp_cfg).run_from_splits(l4_splits)
