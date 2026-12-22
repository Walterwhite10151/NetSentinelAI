"""End-to-end integration tests: PreprocessorProtocol, ProcessedFlowBatch, DataPipeline."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

import pytest

from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    PreprocessorProtocol,
    ProcessedFlowBatch,
    RawNetworkFlow,
    SCHEMA_VERSION,
    validate_feature_matrix,
    verify_schema_compatibility,
)
from data_pipeline.config import (
    FeatureEngineeringConfig,
    IngestionConfig,
    LabelMappingConfig,
    PipelineConfig,
    PreprocessingConfig,
    SplitConfig,
)
from data_pipeline.pipeline import DataPipeline
from data_pipeline.preprocessing import FlowPreprocessor

try:
    from detection.detection_engine import DetectionEngine
    from detection.model_manager import ModelManager
    _HAS_FULL_DETECTION = True
except ModuleNotFoundError:
    DetectionEngine = None
    ModelManager = None
    _HAS_FULL_DETECTION = False


def _sample_raw_flows() -> list[RawNetworkFlow]:
    return [
        RawNetworkFlow(
            flow_id="raw-1",
            src_ip="192.168.1.10",
            dst_ip="93.184.216.34",
            src_port=50123,
            dst_port=443,
            protocol="TCP",
            interface_name="eth0",
            flow_duration_ms=320.0,
            total_fwd_packets=8,
            total_bwd_packets=10,
            total_fwd_bytes=1200,
            total_bwd_bytes=4800,
            fwd_pkt_len_mean=150.0,
            fwd_pkt_len_std=25.0,
            bwd_pkt_len_mean=480.0,
            bwd_pkt_len_std=110.0,
            pkt_len_min=60.0,
            pkt_len_max=1420.0,
            flow_iat_mean_ms=18.8,
            flow_iat_std_ms=6.5,
            fwd_iat_mean_ms=45.7,
            bwd_iat_mean_ms=35.5,
            syn_count=1,
            ack_count=16,
            fin_count=2,
            rst_count=0,
            psh_count=5,
            src_unique_dst_ports_window=2,
        ),
        RawNetworkFlow(
            flow_id="raw-bad-duration",
            src_ip="10.0.0.2",
            dst_ip="192.168.1.20",
            src_port=40000,
            dst_port=22,
            protocol="TCP",
            flow_duration_ms=99_999_999.0,  # exceeds 24h schema max
            total_fwd_packets=2,
            total_bwd_packets=1,
            total_fwd_bytes=120,
            total_bwd_bytes=60,
        ),
    ]


def test_preprocessor_protocol_and_empty_batch():
    prep = FlowPreprocessor(PreprocessingConfig(bound_violation_policy="reject"))
    assert isinstance(prep, PreprocessorProtocol)

    # Empty batch handled safely
    empty_batch = prep.transform([])
    assert isinstance(empty_batch, ProcessedFlowBatch)
    assert empty_batch.schema_version == SCHEMA_VERSION
    assert empty_batch.schema_hash == CANONICAL_SCHEMA_HASH
    assert len(empty_batch.records) == 0
    assert len(empty_batch.features) == 0

    # Mixed valid + out-of-range batch
    batch = prep.transform(_sample_raw_flows())
    verify_schema_compatibility(batch.schema_version, batch.schema_hash)
    assert batch.feature_names == CANONICAL_FEATURE_NAMES
    assert len(batch.records) == 1
    assert batch.records[0].flow_id == "raw-1"
    X = validate_feature_matrix(batch.features, check_bounds=True)
    assert X.shape == (1, 28)
    assert prep.last_batch_report is not None
    assert prep.last_batch_report.rejected_rows == 1


@pytest.mark.skipif(
    not _HAS_FULL_DETECTION,
    reason="Full detection stack (shap/xgboost) not installed in current Python environment.",
)
def test_end_to_end_processed_batch_into_detection_engine(trained_model_manager):
    prep = FlowPreprocessor()
    batch = prep.transform([_sample_raw_flows()[0]])
    engine = DetectionEngine(model_manager=trained_model_manager, baseline_tracker=None, explain_mode="none")
    report = engine.analyze_batch(batch, update_baseline=False)
    assert report.total_flows == 1
    assert report.results[0].flow_id == "raw-1"


def test_full_offline_pipeline_preparation(tmp_path: Path):
    rows = []
    for i in range(60):
        lbl = ["BENIGN", "DDoS", "PortScan"][i % 3]
        rows.append(
            f"10.0.0.{i % 6},192.168.1.50,{40000 + i},{80 + (i % 5)},6,"
            f"03/07/2017 09:{i // 60:02d}:{i % 60:02d},"
            f"{200_000 + i * 1000},10,6,1200,2400,120,20,400,80,60,1200,"
            f"12000,3000,20000,30000,1,12,1,0,3,0,{lbl}"
        )
    header = (
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Timestamp,"
        "Flow Duration,Total Fwd Packets,Total Backward Packets,"
        "Total Length of Fwd Packets,Total Length of Bwd Packets,"
        "Fwd Packet Length Mean,Fwd Packet Length Std,"
        "Bwd Packet Length Mean,Bwd Packet Length Std,"
        "Min Packet Length,Max Packet Length,"
        "Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,"
        "SYN Flag Count,ACK Flag Count,FIN Flag Count,RST Flag Count,PSH Flag Count,"
        "Down/Up Ratio,Label"
    )
    csv_path = tmp_path / "synth_cic.csv"
    csv_path.write_text("\n".join([header] + rows) + "\n", encoding="utf-8")

    cfg = PipelineConfig(
        ingestion=IngestionConfig(chunk_size=25),
        label_mapping=LabelMappingConfig(unknown_label_policy="reject"),
        feature_engineering=FeatureEngineeringConfig(unsupported_window_policy="mark_unsupported"),
        preprocessing=PreprocessingConfig(missing_policy="reject", inf_policy="reject", bound_violation_policy="reject"),
        splitting=SplitConfig(strategy="stratified", random_seed=42),
    )
    out_dir = tmp_path / "prepared"
    summary = DataPipeline(cfg).prepare_dataset(csv_path, out_dir, save_csv=True)

    assert Path(summary.train_npz_path).is_file()
    assert Path(summary.val_npz_path).is_file()
    assert Path(summary.test_npz_path).is_file()
    assert Path(summary.preprocessor_path).is_file()
    assert Path(summary.reference_dist_path).is_file()
    assert Path(summary.ood_stats_path).is_file()
    assert Path(summary.manifest_path).is_file()
    assert sum(summary.split_sizes.values()) == 60

    tr = np.load(summary.train_npz_path, allow_pickle=False)
    assert tr["X"].shape[1] == 28
    assert str(tr["schema_hash"][0]) == CANONICAL_SCHEMA_HASH
