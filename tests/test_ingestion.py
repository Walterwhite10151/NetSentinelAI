"""Unit tests for CSVIngestionEngine (synthetic CSV fixtures only)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from data_pipeline.config import IngestionConfig
from data_pipeline.ingestion import CSVIngestionEngine


def _write_cic_csv(path: Path, rows: list[str], header: str | None = None) -> Path:
    hdr = header or (
        " Source IP, Destination IP, Source Port, Destination Port, Protocol, Timestamp, "
        "Flow Duration, Total Fwd Packets, Total Backward Packets, "
        "Total Length of Fwd Packets, Total Length of Bwd Packets, "
        "Fwd Packet Length Mean, Fwd Packet Length Std, "
        "Bwd Packet Length Mean, Bwd Packet Length Std, "
        "Min Packet Length, Max Packet Length, "
        "Flow IAT Mean, Flow IAT Std, Fwd IAT Mean, Bwd IAT Mean, "
        "SYN Flag Count, ACK Flag Count, FIN Flag Count, RST Flag Count, PSH Flag Count, "
        "Down/Up Ratio, Label"
    )
    path.write_text("\n".join([hdr] + rows) + "\n", encoding="utf-8")
    return path


def _sample_row(
    src_ip: str = "10.0.0.1",
    dst_port: int = 443,
    ts: str = "03/07/2017 09:00:00",
    dur: str = "500000",
    label: str = "BENIGN",
) -> str:
    return (
        f"{src_ip},93.184.216.34,51234,{dst_port},6,{ts},"
        f"{dur},10,8,1200,4800,120,30,600,150,60,1460,"
        f"27777,10000,50000,62500,1,15,1,0,4,0,{label}"
    )


def test_valid_csv_and_chunked_ingestion(tmp_path: Path):
    rows = [
        _sample_row(src_ip="10.0.0.1", dst_port=443, ts="03/07/2017 09:00:00", label="BENIGN"),
        _sample_row(src_ip="10.0.0.2", dst_port=80, ts="03/07/2017 09:00:05", label="DDoS"),
        _sample_row(src_ip="10.0.0.3", dst_port=22, ts="03/07/2017 09:00:10", label="SSH-Patator"),
    ]
    csv_path = _write_cic_csv(tmp_path / "cic_valid.csv", rows)

    engine = CSVIngestionEngine(dataset_profile="auto", config=IngestionConfig(chunk_size=2))
    df, report, spec = engine.ingest(csv_path)

    assert spec.name == "cic_ids2017_traffic_labelling"
    assert spec.byte_semantics == "l4_payload_only"
    assert report.total_rows == 3
    assert report.accepted_rows == 3
    assert report.rejected_rows == 0
    assert report.duplicate_rows == 0
    assert len(df) == 3
    assert "original_label" in df.columns
    assert "timestamp_utc" in df.columns
    assert df["timestamp_utc"].notna().all()
    assert report.label_distribution == {"BENIGN": 1, "DDoS": 1, "SSH-Patator": 1}


def test_duplicates_repeated_headers_and_malformed_rows(tmp_path: Path):
    rows = [
        _sample_row(src_ip="10.0.0.1", dst_port=443, label="BENIGN"),
        _sample_row(src_ip="10.0.0.1", dst_port=443, label="BENIGN"),  # exact duplicate
        # Repeated header mid-file (common in CSE-CIC-IDS2018)
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Timestamp,Flow Duration,"
        "Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,"
        "Fwd Packet Length Mean,Fwd Packet Length Std,Bwd Packet Length Mean,Bwd Packet Length Std,"
        "Min Packet Length,Max Packet Length,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,"
        "SYN Flag Count,ACK Flag Count,FIN Flag Count,RST Flag Count,PSH Flag Count,Down/Up Ratio,Label",
        # Non-numeric malformed cell
        _sample_row(src_ip="10.0.0.9", dst_port=80, dur="not_a_number", label="DDoS"),
        # Valid row with Infinity
        _sample_row(src_ip="10.0.0.2", dst_port=8080, dur="Infinity", label="PortScan"),
    ]
    csv_path = _write_cic_csv(tmp_path / "cic_dirty.csv", rows)

    engine = CSVIngestionEngine(config=IngestionConfig(chunk_size=2, drop_duplicates=True))
    df, report, _ = engine.ingest(csv_path)

    assert report.total_rows == 5
    assert report.duplicate_rows == 1
    assert report.repeated_header_rows == 1
    assert report.malformed_rows == 1
    assert report.accepted_rows == 2
    assert report.rejected_rows == 3
    assert report.infinite_values_by_column.get("flow_duration", 0) == 1
    assert len(df) == 2


def test_missing_and_unexpected_columns_detected(tmp_path: Path):
    header = "Flow Duration,Total Fwd Packets,Total Backward Packets,Weird Extra Col,Label"
    rows = ["1000,5,3,hello,BENIGN"]
    csv_path = _write_cic_csv(tmp_path / "cic_partial.csv", rows, header=header)

    engine = CSVIngestionEngine(dataset_profile="cic_ids2017_ml_csv")
    df, report, _ = engine.ingest(csv_path)

    assert "Weird Extra Col" in report.unexpected_columns
    assert "total_fwd_bytes" in report.missing_required_columns
    assert report.accepted_rows == 1
    assert len(df) == 1


def test_empty_file_and_header_only(tmp_path: Path):
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")

    engine = CSVIngestionEngine(dataset_profile="canonical_csv")
    df, report, _ = engine.ingest(empty_file)
    assert df.empty
    assert report.total_rows == 0
    assert report.accepted_rows == 0
    assert any("Empty file" in w for w in report.warnings)

    header_only = _write_cic_csv(tmp_path / "header_only.csv", [])
    df2, report2, _ = engine.ingest(header_only)
    assert df2.empty
    assert report2.total_rows == 0
    assert report2.accepted_rows == 0


def test_ingestion_refuses_to_mix_l3_and_l4_byte_semantics(tmp_path: Path):
    from detection.schema import CANONICAL_FEATURE_NAMES

    l4_csv = _write_cic_csv(
        tmp_path / "l4.csv",
        [_sample_row(src_ip="10.0.0.1", dst_port=443, label="BENIGN")],
    )
    canon_cols = [*CANONICAL_FEATURE_NAMES, "label"]
    canon_vals = [1.0] * len(CANONICAL_FEATURE_NAMES)
    canon_vals[CANONICAL_FEATURE_NAMES.index("dst_port_bucket")] = 1.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("syn_flag_ratio")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("ack_flag_ratio")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("fin_flag_ratio")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("rst_flag_ratio")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("psh_flag_ratio")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("is_tcp")] = 1.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("is_udp")] = 0.0
    canon_vals[CANONICAL_FEATURE_NAMES.index("is_icmp")] = 0.0
    l3_csv = tmp_path / "l3_canonical.csv"
    l3_csv.write_text(
        ",".join(canon_cols) + "\n" + ",".join([*(str(v) for v in canon_vals), "NORMAL"]) + "\n",
        encoding="utf-8",
    )

    engine = CSVIngestionEngine(dataset_profile="auto")
    with pytest.raises(ValueError, match="Cannot mix incompatible byte_semantics"):
        engine.ingest([l4_csv, l3_csv])
