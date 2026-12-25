"""M4 tests: CIC dataset provisioning, checksums, CSV/PCAP L3 validation, and labeled PCAP-to-alerts workflow."""

from __future__ import annotations

import json
import zipfile
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest
from scapy.all import IP, TCP, Ether, wrpcap  # type: ignore[import-untyped]

from detection import LocalBaselineTracker, ModelManager, NetSentinelPipeline
from detection.schema import CANONICAL_BYTE_SEMANTICS, CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION
from scripts.prepare_training_dataset import main as prepare_cli_main
from scripts.provision_datasets import main as provision_cli_main
from scripts.validate_dataset import main as validate_cli_main
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_preparer import DatasetPreparationConfig, ReproducibleDatasetPreparer
from training.dataset_provisioning import (
    PROVISIONING_CATALOG,
    init_provisioning_layout,
    inspect_dataset_provisioning,
    provision_from_local_sources,
    validate_requested_dataset_id,
)
from training.dataset_validator import validate_csv_dataset_source, validate_pcap_dataset_source
from training.evaluator import evaluate_multiclass_model
from training.training_pipeline import TrainingPipeline


def test_cic_catalog_and_unsw_substitution_blocked(tmp_path: Path):
    assert {
        "cic_ids2017_pcap",
        "cic_ids2017_traffic_labelling",
        "cic_ids2017_ml_csv",
        "cse_cic_ids2018_pcap",
        "cse_cic_ids2018_csv",
    }.issubset(PROVISIONING_CATALOG.keys())
    assert PROVISIONING_CATALOG["cic_ids2017_pcap"].supports_canonical_l3 is True
    assert PROVISIONING_CATALOG["cse_cic_ids2018_pcap"].supports_canonical_l3 is True
    assert PROVISIONING_CATALOG["cic_ids2017_traffic_labelling"].supports_canonical_l3 is False
    assert PROVISIONING_CATALOG["cse_cic_ids2018_csv"].supports_canonical_l3 is False

    readme = init_provisioning_layout(tmp_path / "datasets")
    assert readme.is_file()
    missing_st = inspect_dataset_provisioning("cic_ids2017_pcap", datasets_root=tmp_path / "datasets")
    assert missing_st.status == "MISSING"

    with pytest.raises(ValueError, match="UNSW-NB15 cannot be silently substituted"):
        validate_requested_dataset_id("unsw_nb15_split_csv")


def test_provisioning_completeness_checksums_and_zip_slip_guard(tmp_path: Path):
    ds_root = tmp_path / "datasets"
    staging = tmp_path / "downloads"
    staging.mkdir(parents=True)

    # Zip-slip guard test
    bad_zip = staging / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside_evil.csv", "a,b\n1,2\n")
    with pytest.raises(ValueError, match="Unsafe zip member"):
        provision_from_local_sources([bad_zip], "cic_ids2017_traffic_labelling", datasets_root=ds_root)

    # Provision partial files -> INCOMPLETE, with SHA256SUMS.json verified
    partial_csv = staging / "Monday-WorkingHours.pcap_ISCX.csv"
    partial_csv.write_text("Flow Duration,Label\n100,BENIGN\n", encoding="utf-8")
    partial_st = provision_from_local_sources(
        [partial_csv],
        "cic_ids2017_traffic_labelling",
        datasets_root=ds_root,
    )
    assert partial_st.status == "INCOMPLETE"
    assert partial_st.checksum_verified is True
    assert len(partial_st.missing_files) == 7

    # Complete all 8 expected TrafficLabelling files -> READY
    expected_names = PROVISIONING_CATALOG["cic_ids2017_traffic_labelling"].expected_files
    all_files = []
    for name in expected_names:
        f = staging / name
        f.write_text("Flow Duration,Label\n100,BENIGN\n", encoding="utf-8")
        all_files.append(f)
    ready_st = provision_from_local_sources(all_files, "cic_ids2017_traffic_labelling", datasets_root=ds_root)
    assert ready_st.status == "READY"
    assert ready_st.checksum_verified is True

    # Tamper one provisioned file -> CHECKSUM_MISMATCH
    target_monday = Path(ready_st.dataset_dir) / "Monday-WorkingHours.pcap_ISCX.csv"
    target_monday.write_text("Flow Duration,Label\n999,DDoS\n", encoding="utf-8")
    tampered_st = inspect_dataset_provisioning("cic_ids2017_traffic_labelling", datasets_root=ds_root)
    assert tampered_st.status == "CHECKSUM_MISMATCH"
    assert len(tampered_st.checksum_mismatches) == 1

    # Provision CLI smoke check
    cli_json = tmp_path / "prov_status.json"
    assert provision_cli_main(["--datasets-root", str(ds_root), "--status", "--output-json", str(cli_json)]) == 0
    assert json.loads(cli_json.read_text(encoding="utf-8"))["datasets"]["cic_ids2017_traffic_labelling"]["status"] == "CHECKSUM_MISMATCH"


def test_dataset_validator_csv_and_pcap_l3_suitability(tmp_path: Path):
    # CSV missing IPs & timestamps (CSE-CIC-IDS2018-style) -> L3 unsupported + Feature 28 unsupported
    csv_2018 = tmp_path / "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv"
    header = (
        "Dst Port,Protocol,Timestamp,Flow Duration,"
        "Tot Fwd Pkts,Tot Bwd Pkts,TotLen Fwd Pkts,TotLen Bwd Pkts,"
        "Fwd Pkt Len Mean,Fwd Pkt Len Std,Bwd Pkt Len Mean,Bwd Pkt Len Std,"
        "Pkt Len Min,Pkt Len Max,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,"
        "SYN Flag Cnt,ACK Flag Cnt,FIN Flag Cnt,RST Flag Cnt,PSH Flag Cnt,Down/Up Ratio,Label"
    )
    rows = [
        "80,6,14/02/2018 08:30:00,10000,4,2,240,120,60,0,60,0,40,80,2000,100,2500,0,1,4,1,0,1,0,Benign",
        "22,6,14/02/2018 08:30:01,20000,6,4,360,240,60,0,60,0,40,80,2000,100,2500,100,1,6,1,0,2,0,SSH-Bruteforce",
        header,  # repeated header row
    ]
    csv_2018.write_text("\n".join([header] + rows) + "\n", encoding="utf-8")

    csv_rep = validate_csv_dataset_source(csv_2018, dataset_profile="cse_cic_ids2018_csv")
    assert csv_rep.is_readable is True
    assert csv_rep.byte_semantics == "l4_payload_only"
    assert csv_rep.supports_canonical_l3_bytes is False
    assert csv_rep.repeated_header_rows == 1
    assert csv_rep.column_checks["has_src_ip"] is False
    assert csv_rep.column_checks["has_dst_port"] is True
    assert "src_unique_dst_ports_window" in csv_rep.unsupported_features
    assert csv_rep.canonical_class_distribution["NORMAL"] == 1
    assert csv_rep.canonical_class_distribution["BRUTE_FORCE"] == 1
    assert "PORT_SCAN" in csv_rep.missing_canonical_classes

    # PCAP validation -> L3 supported & matrix valid
    pcap_path = tmp_path / "sample.pcap"
    p1 = Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55") / IP(src="10.0.0.5", dst="93.184.216.34") / TCP(sport=51000, dport=443, flags="S") / b"abc"
    p1.time = 1700000100.0
    wrpcap(str(pcap_path), [p1])
    pcap_rep = validate_pcap_dataset_source(pcap_path)
    assert pcap_rep.is_readable is True
    assert pcap_rep.byte_semantics == CANONICAL_BYTE_SEMANTICS
    assert pcap_rep.supports_canonical_l3_bytes is True
    assert pcap_rep.accepted_rows_or_flows == 1

    val_out = tmp_path / "val_pcap.json"
    assert validate_cli_main([str(pcap_path), "--output-json", str(val_out)]) == 0
    assert json.loads(val_out.read_text(encoding="utf-8"))["supports_canonical_l3_bytes"] is True


def test_labeled_multi_pcap_to_candidate003_pipeline_to_alerts_end_to_end(tmp_path: Path):
    """Verify full PCAP -> L3 prep -> Candidate 003 training -> ModelManager -> NetSentinelPipeline -> Alerts."""
    # Zero-support safeguard verification in evaluator
    zero_eval = evaluate_multiclass_model(
        y_true_labels=["NORMAL", "DOS_DDOS"],
        probs_aligned=np.array(
            [
                [0.9, 0.1, 0.0, 0.0, 0.0, 0.0],
                [0.1, 0.9, 0.0, 0.0, 0.0, 0.0],
            ]
        ),
        model_name="zero_support_check",
    )
    assert zero_eval.per_class["BOTNET"]["support"] == 0
    assert zero_eval.per_class["BOTNET"]["f1"] is None
    assert "BOTNET" in zero_eval.missing_classes

    # Create Monday (BENIGN) PCAP and Multi-Attack PCAP + TrafficLabelling CSV ground truth
    cli_mac = "ac:bb:cc:dd:ee:11"
    srv_mac = "00:11:22:33:44:99"
    base_ts = 1700010000.0

    mon_pcap = tmp_path / "Monday-WorkingHours.pcap"
    mon_pkts = []
    for i in range(18):
        t0 = base_ts + i * 1.0
        p1 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=41000 + i, dport=443, flags="S") / (b"n" * (10 + i))
        p2 = Ether(src=srv_mac, dst=cli_mac) / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=443, dport=41000 + i, flags="SA") / (b"r" * (8 + i))
        p3 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=41000 + i, dport=443, flags="FA")
        p1.time, p2.time, p3.time = t0, t0 + 0.02, t0 + 0.06
        mon_pkts.extend([p1, p2, p3])
    wrpcap(str(mon_pcap), mon_pkts)

    atk_pcap = tmp_path / "Mixed-WorkingHours.pcap"
    atk_pkts = []
    csv_rows = [
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Timestamp,Flow Duration,"
        "Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,"
        "SYN Flag Count,ACK Flag Count,FIN Flag Count,RST Flag Count,PSH Flag Count,Label"
    ]
    label_specs = [
        ("DOS_DDOS", "DDoS", 80, b"D" * 200),
        ("PORT_SCAN", "PortScan", 9000, b""),
        ("BRUTE_FORCE", "SSH-Patator", 22, b"U" * 40),
        ("BOTNET", "Bot", 8080, b"C" * 35),
        ("WEB_ATTACK", "Web Attack \x96 XSS", 8081, b"X" * 90),
    ]
    idx_flow = 0
    for _, raw_lbl, dport_base, payload_base in label_specs:
        for rep in range(10):
            t0 = base_ts + 200.0 + idx_flow * 1.0
            sport = 45000 + idx_flow
            dport = dport_base + (rep if raw_lbl == "PortScan" else 0)
            payload = payload_base + (b"z" * rep)
            p1 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.20", dst="203.0.113.10") / TCP(sport=sport, dport=dport, flags="S") / payload
            p2 = Ether(src=srv_mac, dst=cli_mac) / IP(src="203.0.113.10", dst="192.168.1.20") / TCP(sport=dport, dport=sport, flags="SA")
            p3 = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.20", dst="203.0.113.10") / TCP(sport=sport, dport=dport, flags="R")
            p1.time, p2.time, p3.time = t0, t0 + 0.01, t0 + 0.03 + rep * 0.002
            atk_pkts.extend([p1, p2, p3])
            ts_str = "2023-11-15T00:00:00Z"  # use exact epoch/iso matching t0
            from datetime import datetime, timezone
            ts_str = datetime.fromtimestamp(t0, tz=timezone.utc).isoformat()
            csv_rows.append(
                f"192.168.1.20,203.0.113.10,{sport},{dport},6,{ts_str},30000,2,1,{len(payload)},0,1,1,0,1,0,{raw_lbl}"
            )
            idx_flow += 1

    # Add 1 unmatched background flow in atk_pcap -> must remain UNKNOWN in unknown_ood.npz, never NORMAL!
    p_unk = Ether(src=cli_mac, dst=srv_mac) / IP(src="192.168.1.99", dst="203.0.113.99") / TCP(sport=59999, dport=9999, flags="S") / b"mystery"
    p_unk.time = base_ts + 999.0
    atk_pkts.append(p_unk)
    wrpcap(str(atk_pcap), atk_pkts)

    atk_csv = tmp_path / "Mixed-WorkingHours.pcap_ISCX.csv"
    atk_csv.write_text("\n".join(csv_rows) + "\n", encoding="utf-8")

    # Test single-PCAP prepare CLI too
    cli_prep = tmp_path / "cli_prep"
    assert (
        prepare_cli_main(
            [
                str(mon_pcap),
                str(cli_prep),
                "--pcap",
                "--pcap-day-label",
                "BENIGN",
                "--embargo-rows",
                "0",
                "--synthetic-fixture",
            ]
        )
        == 0
    )
    assert (cli_prep / "train.npz").is_file()

    # Multi-PCAP + TrafficLabelling CSV ground-truth preparation with strict L3 parity
    prep_dir = tmp_path / "prepared_l3"
    prep_cfg = DatasetPreparationConfig(
        dataset_identity="cic_ids2017_pcap_fixture",
        embargo_rows=0,
        deduplicate_exact_features=False,
        require_l3_byte_parity=True,
    )
    art = ReproducibleDatasetPreparer(prep_cfg).prepare_from_labeled_pcaps(
        [
            {"pcap_path": mon_pcap, "day_label": "BENIGN"},
            {"pcap_path": atk_pcap, "labels_csv": atk_csv},
        ],
        output_dir=prep_dir,
        is_synthetic_fixture=True,
    )
    assert art.byte_semantics == CANONICAL_BYTE_SEMANTICS
    assert art.unknown_ood_count == 1
    assert art.row_funnel["invalid_feature_rows_removed"] == 0
    manifest = json.loads(Path(art.manifest_path).read_text(encoding="utf-8"))
    assert manifest["schema_version"] == SCHEMA_VERSION
    assert manifest["schema_hash"] == CANONICAL_SCHEMA_HASH
    assert manifest["canonical_classes"] == list(CANONICAL_CLASSES)
    assert manifest["feature_definition"]["byte_semantics"] == CANONICAL_BYTE_SEMANTICS
    assert all(c in manifest["label_distribution"]["train"] for c in CANONICAL_CLASSES)

    # Load Candidate 003 config, downscale estimator counts/search for fast deterministic test, enforce L3 parity
    cand3 = TrainingPipelineConfig.load_json("configs/candidates/candidate_003.json")
    test_cfg = replace(
        cand3,
        model_training=replace(
            cand3.model_training,
            rf_n_estimators=20,
            xgb_n_estimators=20,
            calibration_cv=2,
            n_jobs=1,
            compare_calibration_methods=False,
        ),
        search=replace(cand3.search, enabled=False),
        threshold=replace(cand3.threshold, threshold_grid_step=0.05),
        evaluation=replace(cand3.evaluation, run_decision_engine_eval=True),
        export=ArtifactExportConfig(
            output_root=str(tmp_path / "models" / "v2"),
            candidate_name="candidate_003_m4_fixture",
            bundle_version="2.0.0-m4-fixture",
            allow_overwrite=False,
            verify_reload=True,
            verify_checksums=True,
        ),
        require_l3_byte_parity=True,
    )
    summary = TrainingPipeline(config=test_cfg).run_from_prepared_dir(prep_dir)
    assert summary.byte_semantics == CANONICAL_BYTE_SEMANTICS
    assert summary.bundle_export.reload_verified is True
    assert summary.test_report.inference_latency is not None
    assert summary.test_report.inference_latency["flows_per_sec"] > 0.0
    assert len(summary.test_report.multiclass_models["weighted_multiclass_ensemble"].confusion_matrix) == 6

    # Verify exported bundle via real ModelManager & NetSentinelPipeline -> Alerts
    loaded = ModelManager.load_bundle(
        summary.bundle_export.bundle_dir,
        verify_checksums=True,
        strict_feature_parity=True,
    )
    assert loaded.byte_semantics == CANONICAL_BYTE_SEMANTICS

    baseline = LocalBaselineTracker(db_path=tmp_path / "m4_baseline.db", min_warmup_flows=2)
    try:
        pipeline = NetSentinelPipeline(
            baseline_tracker=baseline,
            model_manager=loaded,
            strict_feature_parity=True,
        )
        assert pipeline.ml_available is True
        from data_pipeline.feature_engineering import extract_raw_flows_from_pcap

        test_flows = extract_raw_flows_from_pcap(atk_pcap)
        out = pipeline.process_flows(test_flows[:15])
        assert out.report is not None
        assert out.snapshot is not None
        assert out.snapshot.pipeline_health["feature_parity"]["parity_status"] == "l3_ip_total_aligned"
        assert len(out.report.results) == 15
    finally:
        baseline.close()
