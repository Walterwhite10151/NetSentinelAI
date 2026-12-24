"""Unit & workflow tests for reproducible dataset preparation (Task C)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION
from scripts.prepare_training_dataset import main as prepare_cli_main
from training.dataset_loader import load_prepared_splits
from training.dataset_preparer import (
    DatasetPreparationConfig,
    ReproducibleDatasetPreparer,
)
from training.split_manager import audit_cross_split_leakage


def _write_synthetic_cic_csv(path: Path, day_offset: int, include_unknown: bool = False) -> None:
    """Create a deterministic CIC-IDS2017-style TrafficLabelling CSV with known edge cases."""
    t0 = datetime(2026, 7, 3 + day_offset, 9, 0, 0, tzinfo=timezone.utc)
    rows: list[dict[str, object]] = []

    def _make_row(idx: int, label: str, flow_dur_us: float, fwd_bytes: int, dport: int = 443) -> dict[str, object]:
        ts = (t0 + timedelta(seconds=idx * 5)).strftime("%d/%m/%Y %H:%M:%S")
        return {
            "Flow ID": f"192.168.10.5-10.0.0.1-{50000 + idx}-{dport}-6",
            "Source IP": "192.168.10.5",
            "Source Port": 50000 + idx,
            "Destination IP": "10.0.0.1",
            "Destination Port": dport,
            "Protocol": 6,
            "Timestamp": ts,
            "Flow Duration": flow_dur_us,
            "Total Fwd Packets": 4 + (idx % 3),
            "Total Backward Packets": 3 + (idx % 2),
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": 320 + idx * 4,
            "Fwd Packet Length Mean": float(fwd_bytes) / float(4 + (idx % 3)),
            "Fwd Packet Length Std": 12.5,
            "Bwd Packet Length Mean": float(320 + idx * 4) / float(3 + (idx % 2)),
            "Bwd Packet Length Std": 18.0,
            "Min Packet Length": 40,
            "Max Packet Length": 420,
            "Flow IAT Mean": 1000.0 + idx * 10.0,
            "Flow IAT Std": 250.0,
            "Fwd IAT Mean": 1200.0 + idx * 10.0,
            "Bwd IAT Mean": 900.0 + idx * 5.0,
            "SYN Flag Count": 1,
            "ACK Flag Count": 4,
            "FIN Flag Count": 1,
            "RST Flag Count": 0,
            "PSH Flag Count": 2,
            "Label": label,
        }

    # Chronological BENIGN flows (24 unique)
    for i in range(24):
        rows.append(_make_row(i, "BENIGN", 50000.0 + i * 1000.0, 200 + i * 10, dport=443))

    # Chronological DoS Hulk flows (14 unique)
    for i in range(24, 38):
        rows.append(_make_row(i, "DoS Hulk", 120000.0 + i * 1500.0, 1200 + i * 25, dport=80))

    # Exact duplicate of BENIGN[0] (timestamp shifted slightly, identical canonical 28 features -> deduplicated)
    dup_row = dict(rows[0])
    rows.append(dup_row)

    # Contradictory duplicate: identical canonical 28 features to BENIGN[1], labeled as DoS Hulk!
    contra_row = dict(rows[1])
    contra_row["Label"] = "DoS Hulk"
    rows.append(contra_row)

    # Malformed NaN row -> rejected during cleaning
    bad_row = dict(rows[2])
    bad_row["Flow Duration"] = "NaN"
    rows.append(bad_row)

    if include_unknown:
        # Must go to unknown_ood.npz, NEVER mapped to NORMAL or added to supervised splits!
        for j in range(4):
            rows.append(_make_row(100 + j, "Infiltration", 75000.0 + j * 1000.0, 600 + j * 20, dport=8443))
        rows.append(_make_row(105, "Heartbleed", 80000.0, 900, dport=443))

    pd.DataFrame(rows).to_csv(path, index=False)


def test_reproducible_dataset_preparation_dedup_unknown_embargo_and_manifest(tmp_path: Path):
    raw_dir = tmp_path / "raw_cic"
    raw_dir.mkdir()
    _write_synthetic_cic_csv(raw_dir / "Monday-WorkingHours.pcap_ISCX.csv", day_offset=0, include_unknown=False)
    _write_synthetic_cic_csv(raw_dir / "Friday-WorkingHours.pcap_ISCX.csv", day_offset=4, include_unknown=True)

    out_dir = tmp_path / "prepared_cic"
    cfg = DatasetPreparationConfig(
        dataset_identity="cic_ids2017_synthetic_test",
        dataset_profile="cic_ids2017_traffic_labelling",
        contradiction_policy="drop_all",
        deduplicate_exact_features=True,
        embargo_rows=2,
        embargo_seconds=0.0,
    )
    preparer = ReproducibleDatasetPreparer(cfg)
    artifacts = preparer.prepare(raw_dir, out_dir, is_synthetic_fixture=True)

    # Required files exist
    for p_str in (
        artifacts.train_npz_path,
        artifacts.val_npz_path,
        artifacts.test_npz_path,
        artifacts.unknown_ood_npz_path,
        artifacts.manifest_path,
        artifacts.report_path,
        artifacts.config_path,
        artifacts.preprocessor_path,
        artifacts.reference_dist_path,
        artifacts.ood_stats_path,
    ):
        assert p_str is not None and Path(p_str).is_file()

    # Load splits through Ayush's actual DatasetLoader & verify canonical contract + zero leakage
    splits = load_prepared_splits(out_dir)
    assert splits.manifest["schema_version"] == SCHEMA_VERSION
    assert splits.manifest["schema_hash"] == CANONICAL_SCHEMA_HASH
    assert splits.manifest["byte_semantics"] == "l4_payload_only"
    assert splits.manifest["split_strategy"] == "within_file_class_chronological_with_embargo"
    leakage_check = audit_cross_split_leakage(splits.X_train, splits.X_val, splits.X_test)
    assert leakage_check.train_val_feature_duplicates == 0
    assert leakage_check.train_test_feature_duplicates == 0
    assert leakage_check.val_test_feature_duplicates == 0
    assert artifacts.leakage_audit["is_index_disjoint"] is True

    # Verify unknown/OOD attacks are preserved ONLY in unknown_ood.npz, never mapped to NORMAL or supervised splits
    unk = np.load(artifacts.unknown_ood_npz_path, allow_pickle=False)
    assert unk["X"].shape == (5, len(CANONICAL_FEATURE_NAMES))
    assert list(unk["y_label"]) == ["UNKNOWN"] * 5
    assert set(unk["original_label"].tolist()) == {"Infiltration", "Heartbleed"}
    assert str(unk["schema_hash"][0]) == CANONICAL_SCHEMA_HASH
    assert "Infiltration" not in set(splits.y_train)
    assert "UNKNOWN" not in set(splits.y_train)

    # Contradictory duplicate + exact duplicate + malformed rows removed & reported accurately
    funnel = artifacts.row_funnel
    assert funnel["unknown_ood_rows_separated"] == 5
    assert funnel["contradictory_duplicate_groups"] >= 1
    assert funnel["contradictory_duplicate_rows_removed"] >= 2
    assert funnel["exact_duplicate_rows_removed"] >= 1
    assert funnel["dropped_embargo_rows"] > 0

    # Verify missing classes reported honestly (PORT_SCAN/BRUTE_FORCE/BOTNET/WEB_ATTACK absent)
    manifest = json.loads(Path(artifacts.manifest_path).read_text(encoding="utf-8"))
    assert "PORT_SCAN" in manifest["missing_classes_by_split"]["train"]
    assert manifest["feature_compatibility"]["src_unique_dst_ports_window"] == "reconstructed"
    assert manifest["feature_compatibility"]["flow_duration_ms"] == "directly_available"


def test_prepare_training_dataset_cli_smoke(tmp_path: Path):
    raw_csv = tmp_path / "sample.csv"
    _write_synthetic_cic_csv(raw_csv, day_offset=0, include_unknown=True)
    out_dir = tmp_path / "cli_out"

    rc = prepare_cli_main(
        [
            str(raw_csv),
            str(out_dir),
            "--profile",
            "cic_ids2017_traffic_labelling",
            "--embargo-rows",
            "1",
            "--synthetic-fixture",
        ]
    )
    assert rc == 0
    assert (out_dir / "dataset_manifest.json").is_file()
    assert (out_dir / "preparation_report.json").is_file()
    assert (out_dir / "preparation_config.json").is_file()
    assert (out_dir / "unknown_ood.npz").is_file()
