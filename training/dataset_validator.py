"""Comprehensive CSV and PCAP dataset validation, class-count, missing-feature, and L3 suitability auditing."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import FeatureEngineeringConfig, IngestionConfig
from data_pipeline.data_validation import validate_canonical_matrix
from data_pipeline.feature_engineering import (
    FeatureEngineer,
    extract_raw_flows_from_pcap,
    timestamps_to_epoch_seconds,
)
from data_pipeline.ingestion import CSVIngestionEngine, _resolve_input_files
from data_pipeline.label_mapping import INVALID_LABEL, UNKNOWN_LABEL, LabelNormalizer
from detection.schema import CANONICAL_BYTE_SEMANTICS, CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES
from training.dataset_provisioning import (
    DatasetProvisionStatus,
    inspect_dataset_provisioning,
    validate_requested_dataset_id,
)

_REQUIRED_PKT_BYTE_COLS: tuple[str, ...] = (
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
)


@dataclass(frozen=True)
class DatasetValidationReport:
    """Structured dataset readiness, class distribution, and canonical L3 byte validation report."""

    generated_at_utc: str
    source_kind: str  # raw_csv, pcap
    input_path: str
    dataset_profile: str
    byte_semantics: str
    supports_canonical_l3_bytes: bool
    l3_suitability_reason: str
    is_readable: bool
    file_count: int
    files_inspected: list[str]
    total_rows_or_flows: int
    accepted_rows_or_flows: int
    rejected_rows: int
    duplicate_rows: int
    repeated_header_rows: int
    malformed_rows: int
    encoding_used: dict[str, str]
    column_checks: dict[str, Any]
    timestamp_checks: dict[str, Any]
    missing_values_by_column: dict[str, int]
    infinite_values_by_column: dict[str, int]
    raw_label_distribution: dict[str, int]
    canonical_class_distribution: dict[str, int]
    unknown_label_count: int
    invalid_label_count: int
    missing_canonical_classes: list[str]
    unsupported_features: list[str]
    feature_status_map: dict[str, str]
    completeness_status: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at_utc": self.generated_at_utc,
            "source_kind": self.source_kind,
            "input_path": self.input_path,
            "dataset_profile": self.dataset_profile,
            "byte_semantics": self.byte_semantics,
            "supports_canonical_l3_bytes": self.supports_canonical_l3_bytes,
            "l3_suitability_reason": self.l3_suitability_reason,
            "is_readable": self.is_readable,
            "file_count": self.file_count,
            "files_inspected": list(self.files_inspected),
            "total_rows_or_flows": self.total_rows_or_flows,
            "accepted_rows_or_flows": self.accepted_rows_or_flows,
            "rejected_rows": self.rejected_rows,
            "duplicate_rows": self.duplicate_rows,
            "repeated_header_rows": self.repeated_header_rows,
            "malformed_rows": self.malformed_rows,
            "encoding_used": dict(self.encoding_used),
            "column_checks": dict(self.column_checks),
            "timestamp_checks": dict(self.timestamp_checks),
            "missing_values_by_column": dict(self.missing_values_by_column),
            "infinite_values_by_column": dict(self.infinite_values_by_column),
            "raw_label_distribution": dict(self.raw_label_distribution),
            "canonical_class_distribution": dict(self.canonical_class_distribution),
            "unknown_label_count": self.unknown_label_count,
            "invalid_label_count": self.invalid_label_count,
            "missing_canonical_classes": list(self.missing_canonical_classes),
            "unsupported_features": list(self.unsupported_features),
            "feature_status_map": dict(self.feature_status_map),
            "completeness_status": self.completeness_status,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }

    def save_json(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return out


def _resolve_pcap_files(input_paths: str | Path | Sequence[str | Path]) -> list[Path]:
    raw_items = [input_paths] if isinstance(input_paths, (str, Path)) else list(input_paths)
    found: list[Path] = []
    for item in raw_items:
        p = Path(item)
        if not p.exists():
            raise FileNotFoundError(f"PCAP input path does not exist: {p}")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in {".pcap", ".pcapng", ".cap"}:
                    found.append(child)
        elif p.suffix.lower() in {".pcap", ".pcapng", ".cap"}:
            found.append(p)
        else:
            raise ValueError(f"Expected .pcap/.pcapng/.cap file or directory, got: {p}")
    return found


def _evaluate_completeness(
    input_path: Path,
    dataset_id: str | None,
) -> dict[str, Any] | None:
    if not dataset_id:
        return None
    validate_requested_dataset_id(dataset_id)
    override_dir = input_path if input_path.is_dir() else input_path.parent
    status: DatasetProvisionStatus = inspect_dataset_provisioning(
        dataset_id=dataset_id,
        dataset_dir_override=override_dir,
        verify_checksums=True,
    )
    return status.to_dict()


def validate_csv_dataset_source(
    input_paths: str | Path | Sequence[str | Path],
    *,
    dataset_profile: str = "auto",
    dataset_id: str | None = None,
    max_rows: int | None = None,
    chunk_size: int = 50_000,
) -> DatasetValidationReport:
    """Validate raw CSV files for readability, columns, labels, IPs, ports, timestamps & L3 suitability."""
    first_path = Path(input_paths[0] if not isinstance(input_paths, (str, Path)) else input_paths)
    completeness = _evaluate_completeness(first_path, dataset_id)

    resolved_files = _resolve_input_files(input_paths)
    ing_cfg = IngestionConfig(chunk_size=chunk_size, max_rows=max_rows, drop_duplicates=False)
    ingester = CSVIngestionEngine(dataset_profile=dataset_profile, config=ing_cfg)
    df_raw, ing_report, spec = ingester.ingest(resolved_files)
    warnings = list(ing_report.warnings)
    errors: list[str] = []

    raw_label_dist = dict(ing_report.label_distribution)
    canonical_counts = {c: 0 for c in CANONICAL_CLASSES}
    unknown_cnt = 0
    invalid_cnt = 0

    cols = set(df_raw.columns) if not df_raw.empty else set()
    has_src_ip = "src_ip" in cols and bool(df_raw["src_ip"].astype(str).str.strip().ne("").any())
    has_dst_ip = "dst_ip" in cols and bool(df_raw["dst_ip"].astype(str).str.strip().ne("").any())
    has_dst_port = "dst_port" in cols and bool(pd.to_numeric(df_raw["dst_port"], errors="coerce").notna().any())

    ts_col = "timestamp_utc" if "timestamp_utc" in cols else ("timestamp" if "timestamp" in cols else None)
    valid_ts = 0
    invalid_ts = 0
    min_ts: str | None = None
    max_ts: str | None = None
    if ts_col is not None and not df_raw.empty:
        sec = timestamps_to_epoch_seconds(df_raw[ts_col])
        valid_mask = np.isfinite(sec)
        valid_ts = int(np.sum(valid_mask))
        invalid_ts = int(len(sec) - valid_ts)
        if valid_ts > 0:
            min_ts = datetime.fromtimestamp(float(np.min(sec[valid_mask])), tz=timezone.utc).isoformat()
            max_ts = datetime.fromtimestamp(float(np.max(sec[valid_mask])), tz=timezone.utc).isoformat()
    elif not df_raw.empty:
        invalid_ts = len(df_raw)

    pkt_byte_presence = {
        col: (col in cols and bool(pd.to_numeric(df_raw[col], errors="coerce").notna().any()))
        for col in _REQUIRED_PKT_BYTE_COLS
    }

    unsupported = list(spec.unsupported_features)
    feature_status_map: dict[str, str] = {}

    if not df_raw.empty:
        raw_labels = (
            df_raw["original_label"].tolist()
            if "original_label" in df_raw.columns
            else df_raw["label"].tolist()
        )
        norm = LabelNormalizer(dataset_profile=spec.name, unknown_label_policy="mark_unknown")
        norm_labels, _, lbl_report = norm.normalize_sequence(raw_labels)
        warnings.extend(lbl_report.warnings)
        c = Counter(norm_labels)
        for cls_name in CANONICAL_CLASSES:
            canonical_counts[cls_name] = int(c.get(cls_name, 0))
        unknown_cnt = int(c.get(UNKNOWN_LABEL, 0))
        invalid_cnt = int(c.get(INVALID_LABEL, 0))

        fe = FeatureEngineer(config=FeatureEngineeringConfig(unsupported_window_policy="mark_unsupported"))
        _, feat_report = fe.transform_dataset_frame(df_raw, spec)
        warnings.extend(feat_report.warnings)
        unsupported = list(feat_report.unsupported_features)
        for feat in CANONICAL_FEATURE_NAMES:
            if feat in unsupported:
                feature_status_map[feat] = "unsupported"
            elif feat in feat_report.recomputed_features:
                feature_status_map[feat] = "reconstructed"
            else:
                feature_status_map[feat] = "available"
    else:
        errors.append("Zero accepted rows remained after CSV ingestion.")
        for feat in CANONICAL_FEATURE_NAMES:
            feature_status_map[feat] = "unsupported" if feat in unsupported else "missing_data"

    supports_l3 = spec.byte_semantics == CANONICAL_BYTE_SEMANTICS
    if supports_l3:
        l3_reason = f"Dataset declares canonical '{CANONICAL_BYTE_SEMANTICS}' byte semantics."
    else:
        l3_reason = (
            f"Dataset profile '{spec.name}' records '{spec.byte_semantics}' bytes rather than canonical "
            f"'{CANONICAL_BYTE_SEMANTICS}'. CIC CSVs omit per-packet IP/L4 headers; genuine PCAPs processed "
            "via ReproducibleDatasetPreparer.prepare_from_pcap() are required for L3 live parity."
        )

    missing_classes = [c for c in CANONICAL_CLASSES if canonical_counts[c] == 0]

    return DatasetValidationReport(
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        source_kind="raw_csv",
        input_path=str(first_path),
        dataset_profile=spec.name,
        byte_semantics=spec.byte_semantics,
        supports_canonical_l3_bytes=supports_l3,
        l3_suitability_reason=l3_reason,
        is_readable=len(ing_report.file_paths) > 0 and not df_raw.empty,
        file_count=len(resolved_files),
        files_inspected=[p.name for p in resolved_files],
        total_rows_or_flows=int(ing_report.total_rows),
        accepted_rows_or_flows=int(ing_report.accepted_rows),
        rejected_rows=int(ing_report.rejected_rows),
        duplicate_rows=int(ing_report.duplicate_rows),
        repeated_header_rows=int(ing_report.repeated_header_rows),
        malformed_rows=int(ing_report.malformed_rows),
        encoding_used=dict(ing_report.encoding_used),
        column_checks={
            "missing_required_columns": list(ing_report.missing_required_columns),
            "unexpected_columns": list(ing_report.unexpected_columns),
            "has_src_ip": has_src_ip,
            "has_dst_ip": has_dst_ip,
            "has_dst_port": has_dst_port,
            "has_timestamp": ts_col is not None and valid_ts > 0,
            "has_packet_and_byte_columns": all(pkt_byte_presence.values()),
            "packet_byte_column_presence": pkt_byte_presence,
        },
        timestamp_checks={
            "timestamp_column_found": ts_col,
            "valid_timestamp_count": valid_ts,
            "invalid_timestamp_count": invalid_ts,
            "min_timestamp_utc": min_ts,
            "max_timestamp_utc": max_ts,
        },
        missing_values_by_column=dict(ing_report.missing_values_by_column),
        infinite_values_by_column=dict(ing_report.infinite_values_by_column),
        raw_label_distribution=raw_label_dist,
        canonical_class_distribution=canonical_counts,
        unknown_label_count=unknown_cnt,
        invalid_label_count=invalid_cnt,
        missing_canonical_classes=missing_classes,
        unsupported_features=unsupported,
        feature_status_map=feature_status_map,
        completeness_status=completeness,
        warnings=warnings,
        errors=errors,
    )


def validate_pcap_dataset_source(
    input_paths: str | Path | Sequence[str | Path],
    *,
    dataset_id: str | None = None,
    idle_timeout_sec: float = 60.0,
    max_packets_per_file: int | None = None,
) -> DatasetValidationReport:
    """Validate genuine PCAP captures via FlowAggregator + FeatureEngineer for canonical L3 training readiness."""
    first_path = Path(input_paths[0] if not isinstance(input_paths, (str, Path)) else input_paths)
    completeness = _evaluate_completeness(first_path, dataset_id)
    pcap_files = _resolve_pcap_files(input_paths)
    if not pcap_files:
        raise FileNotFoundError(f"No .pcap/.pcapng/.cap files found under: {first_path}")

    all_flows = []
    warnings: list[str] = []
    errors: list[str] = []
    for pfile in pcap_files:
        flows = extract_raw_flows_from_pcap(
            pfile,
            idle_timeout_sec=idle_timeout_sec,
            max_packets=max_packets_per_file,
        )
        all_flows.extend(flows)

    if not all_flows:
        errors.append("PCAP files yielded 0 aggregated IP/TCP/UDP/ICMP flows.")
        return DatasetValidationReport(
            generated_at_utc=datetime.now(timezone.utc).isoformat(),
            source_kind="pcap",
            input_path=str(first_path),
            dataset_profile="pcap_replay",
            byte_semantics=CANONICAL_BYTE_SEMANTICS,
            supports_canonical_l3_bytes=True,
            l3_suitability_reason="PCAP source provides packet-level L3 IP total bytes via FlowAggregator.",
            is_readable=False,
            file_count=len(pcap_files),
            files_inspected=[p.name for p in pcap_files],
            total_rows_or_flows=0,
            accepted_rows_or_flows=0,
            rejected_rows=0,
            duplicate_rows=0,
            repeated_header_rows=0,
            malformed_rows=0,
            encoding_used={p.name: "pcap_binary" for p in pcap_files},
            column_checks={
                "missing_required_columns": [],
                "unexpected_columns": [],
                "has_src_ip": False,
                "has_dst_ip": False,
                "has_dst_port": False,
                "has_timestamp": False,
                "has_packet_and_byte_columns": False,
            },
            timestamp_checks={"valid_timestamp_count": 0, "invalid_timestamp_count": 0},
            missing_values_by_column={},
            infinite_values_by_column={},
            raw_label_distribution={},
            canonical_class_distribution={c: 0 for c in CANONICAL_CLASSES},
            unknown_label_count=0,
            invalid_label_count=0,
            missing_canonical_classes=list(CANONICAL_CLASSES),
            unsupported_features=[],
            feature_status_map={f: "missing_data" for f in CANONICAL_FEATURE_NAMES},
            completeness_status=completeness,
            warnings=warnings,
            errors=errors,
        )

    fe = FeatureEngineer()
    X, metas, feat_rep = fe.transform_raw_flows(all_flows)
    warnings.extend(feat_rep.warnings)
    mat_val = validate_canonical_matrix(X, check_structural=True)

    timestamps = [m.timestamp_utc for m in metas if m.timestamp_utc is not None]
    min_ts = min(timestamps).isoformat() if timestamps else None
    max_ts = max(timestamps).isoformat() if timestamps else None

    return DatasetValidationReport(
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        source_kind="pcap",
        input_path=str(first_path),
        dataset_profile="pcap_replay",
        byte_semantics=CANONICAL_BYTE_SEMANTICS,
        supports_canonical_l3_bytes=True,
        l3_suitability_reason=(
            "Genuine PCAP capture parsed via Scapy + FlowAggregator produces canonical 'l3_ip_total' bytes "
            "and exact 28-feature live parity."
        ),
        is_readable=mat_val.is_valid and len(all_flows) > 0,
        file_count=len(pcap_files),
        files_inspected=[p.name for p in pcap_files],
        total_rows_or_flows=len(all_flows),
        accepted_rows_or_flows=len(all_flows),
        rejected_rows=0,
        duplicate_rows=0,
        repeated_header_rows=0,
        malformed_rows=0,
        encoding_used={p.name: "pcap_binary" for p in pcap_files},
        column_checks={
            "missing_required_columns": [],
            "unexpected_columns": [],
            "has_src_ip": all(bool(m.src_ip) for m in metas),
            "has_dst_ip": all(bool(m.dst_ip) for m in metas),
            "has_dst_port": True,
            "has_timestamp": len(timestamps) == len(metas),
            "has_packet_and_byte_columns": True,
            "canonical_matrix_valid": mat_val.is_valid,
        },
        timestamp_checks={
            "valid_timestamp_count": len(timestamps),
            "invalid_timestamp_count": len(metas) - len(timestamps),
            "min_timestamp_utc": min_ts,
            "max_timestamp_utc": max_ts,
        },
        missing_values_by_column={},
        infinite_values_by_column={},
        raw_label_distribution={"unlabeled_pcap_flows": len(all_flows)},
        canonical_class_distribution={c: 0 for c in CANONICAL_CLASSES},
        unknown_label_count=len(all_flows),
        invalid_label_count=0,
        missing_canonical_classes=list(CANONICAL_CLASSES),
        unsupported_features=list(feat_rep.unsupported_features),
        feature_status_map={f: "available_l3_live_parity" for f in CANONICAL_FEATURE_NAMES},
        completeness_status=completeness,
        warnings=warnings,
        errors=errors,
    )


def validate_pcap_csv_label_compatibility(
    pcap_path: str | Path,
    csv_path: str | Path,
    *,
    dataset_profile: str = "cic_ids2017_traffic_labelling",
    max_time_delta_sec: float = 120.0,
    ambiguous_window_sec: float = 2.0,
    idle_timeout_sec: float = 60.0,
    max_packets: int | None = None,
) -> dict[str, Any]:
    """Validate 5-tuple & timestamp label matching between genuine PCAP flows and a companion CSV."""
    from training.dataset_preparer import match_pcap_flows_with_csv_labels

    pcap_file = Path(pcap_path)
    csv_file = Path(csv_path)
    flows = extract_raw_flows_from_pcap(
        pcap_file,
        idle_timeout_sec=idle_timeout_sec,
        max_packets=max_packets,
    )
    _, match_report = match_pcap_flows_with_csv_labels(
        flows=flows,
        csv_path=csv_file,
        dataset_profile=dataset_profile,
        max_time_delta_sec=max_time_delta_sec,
        ambiguous_window_sec=ambiguous_window_sec,
    )
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "pcap_file": str(pcap_file),
        "csv_file": str(csv_file),
        "dataset_profile": dataset_profile,
        "supports_canonical_l3_bytes": True,
        "match_report": match_report,
    }
