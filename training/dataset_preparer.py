"""Reproducible dataset preparation workflow matching NetSentinel AI 2.0 contracts.

Implements end-to-end deterministic preparation for CIC-IDS2017 and compatible
datasets:
1. Sorted, chunked CSV ingestion with incremental encoding detection and
   source-file / original-label provenance tracking.
2. Canonical 28-feature reconstruction using ``data_pipeline.FeatureEngineer``
   without altering schema version/hash or inventing unsupported features.
3. Label normalization with explicit ``UNKNOWN`` preservation (saved to
   ``unknown_ood.npz``, never mapped to ``NORMAL`` or mixed into supervised splits).
4. Deterministic contradictory-duplicate detection/resolution and exact
   28-feature deduplication before splitting.
5. Chronological within-file, within-class splitting with temporal embargo and
   post-split exact-duplicate leakage verification.
6. Train-only fitting of ``FlowPreprocessor``, ``DataQualityMonitor``, and
   ``OODReferenceStats``, exporting reproducible archives, manifests, config,
   and stage-by-stage preparation diagnostics.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

import numpy as np
import pandas as pd

from data_pipeline._schema_bridge import (
    CANONICAL_BYTE_SEMANTICS,
    CANONICAL_CLASSES,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    FeatureCompatibilityError,
    SCHEMA_VERSION,
    build_canonical_feature_definition,
)
from data_pipeline.config import (
    FeatureEngineeringConfig,
    IngestionConfig,
    LabelMappingConfig,
    MonitoringConfig,
    OODConfig,
    PreprocessingConfig,
)
from data_pipeline.data_validation import validate_canonical_matrix
from data_pipeline.dataset_registry import DatasetSpec, resolve_dataset_spec
from data_pipeline.distribution_monitor import DataQualityMonitor
from data_pipeline.feature_engineering import (
    FeatureEngineer,
    extract_raw_flows_from_pcap,
    timestamps_to_epoch_seconds,
)
from data_pipeline.ingestion import CSVIngestionEngine, _detect_encoding, _resolve_input_files
from data_pipeline.label_mapping import INVALID_LABEL, UNKNOWN_LABEL, LabelNormalizer
from data_pipeline.ood_reference import build_ood_reference
from data_pipeline.preprocessing import FlowPreprocessor
from detection.contracts import FlowMetadata, RawNetworkFlow
from training.split_manager import LeakageAuditReport, audit_cross_split_leakage

PREPARATION_SOFTWARE_VERSION = "2.0.0-takeover-1"

ContradictionPolicy = Literal["drop_all", "majority_vote_or_drop"]
SplitStrategyName = Literal["within_file_class_chronological_with_embargo"]

# Features that CICFlowMeter / CSV profiles reconstruct rather than read verbatim
_RECONSTRUCTED_FEATURES: frozenset[str] = frozenset(
    {
        "flow_bytes_per_sec",
        "flow_packets_per_sec",
        "syn_flag_ratio",
        "ack_flag_ratio",
        "fin_flag_ratio",
        "rst_flag_ratio",
        "psh_flag_ratio",
        "down_up_ratio",
        "dst_port_bucket",
        "is_tcp",
        "is_udp",
        "is_icmp",
        "src_unique_dst_ports_window",
    }
)


@dataclass(frozen=True)
class DatasetPreparationConfig:
    """Versioned configuration for reproducible dataset preparation."""

    dataset_identity: str = "cic_ids2017"
    dataset_profile: str = "auto"
    chunk_size: int = 50_000
    max_rows: int | None = None
    contradiction_policy: ContradictionPolicy = "drop_all"
    deduplicate_exact_features: bool = True
    split_strategy: SplitStrategyName = "within_file_class_chronological_with_embargo"
    train_ratio: float = 0.70
    val_ratio: float = 0.15
    test_ratio: float = 0.15
    embargo_rows: int = 5
    embargo_seconds: float = 0.0
    strict_embargo: bool = False
    random_seed: int = 42
    scaling_strategy: Literal["none", "standard", "robust", "minmax"] = "none"
    unsupported_window_policy: Literal["mark_unsupported", "reject", "impute_constant_1"] = "mark_unsupported"
    window_seconds: float = 60.0
    require_l3_byte_parity: bool = False
    enforce_host_disjoint: bool = False

    def __post_init__(self) -> None:
        total = self.train_ratio + self.val_ratio + self.test_ratio
        if self.train_ratio <= 0.0 or self.val_ratio <= 0.0 or self.test_ratio <= 0.0:
            raise ValueError("train_ratio, val_ratio, and test_ratio must all be > 0.")
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Split ratios must sum to 1.0, got {total:.6f}.")
        if self.embargo_rows < 0 or self.embargo_seconds < 0.0:
            raise ValueError("embargo_rows and embargo_seconds must be non-negative.")
        if self.contradiction_policy not in ("drop_all", "majority_vote_or_drop"):
            raise ValueError(f"Unsupported contradiction_policy: {self.contradiction_policy!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save_json(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DatasetPreparationConfig":
        valid_fields = {f_name for f_name in cls.__dataclass_fields__}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)

    @classmethod
    def load_json(cls, path: str | Path) -> "DatasetPreparationConfig":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(payload)


@dataclass(frozen=True)
class PreparationArtifacts:
    """Paths and diagnostics generated by ``ReproducibleDatasetPreparer``."""

    output_dir: str
    dataset_identity: str
    dataset_profile: str
    schema_version: str
    schema_hash: str
    byte_semantics: str
    train_npz_path: str
    val_npz_path: str
    test_npz_path: str
    unknown_ood_npz_path: str | None
    manifest_path: str
    report_path: str
    config_path: str
    preprocessor_path: str
    reference_dist_path: str
    ood_stats_path: str
    split_sizes: dict[str, int]
    unknown_ood_count: int
    row_funnel: dict[str, Any]
    leakage_audit: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    host_overlap_report: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def summarize_split_host_overlap(
    host_train: Sequence[str],
    host_val: Sequence[str],
    host_test: Sequence[str],
    *,
    y_train: Sequence[str] | None = None,
    y_val: Sequence[str] | None = None,
    y_test: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Summarize per-split host sets, attack-subtype-by-host counts, and pairwise host overlap."""
    tr_hosts = sorted({str(h) for h in host_train if str(h)})
    va_hosts = sorted({str(h) for h in host_val if str(h)})
    te_hosts = sorted({str(h) for h in host_test if str(h)})
    tr_set, va_set, te_set = set(tr_hosts), set(va_hosts), set(te_hosts)

    tr_va = sorted(tr_set & va_set)
    tr_te = sorted(tr_set & te_set)
    va_te = sorted(va_set & te_set)

    def _subtype_by_host(hosts: Sequence[str], labels: Sequence[str] | None) -> dict[str, dict[str, int]]:
        if labels is None:
            return {}
        out: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for h, lbl in zip(hosts, labels):
            out[str(h)][str(lbl)] += 1
        return {h: dict(c) for h, c in sorted(out.items())}

    return {
        "train_host_count": len(tr_hosts),
        "val_host_count": len(va_hosts),
        "test_host_count": len(te_hosts),
        "train_hosts": tr_hosts,
        "val_hosts": va_hosts,
        "test_hosts": te_hosts,
        "train_val_overlap": tr_va,
        "train_test_overlap": tr_te,
        "val_test_overlap": va_te,
        "is_host_disjoint": not (tr_va or tr_te or va_te),
        "subtype_by_host": {
            "train": _subtype_by_host(host_train, y_train),
            "val": _subtype_by_host(host_val, y_val),
            "test": _subtype_by_host(host_test, y_test),
        },
    }


def _row_keys_for_matrix(X: np.ndarray) -> list[bytes]:
    """Build exact canonical float64 row-byte signatures for deterministic deduplication."""
    arr = np.ascontiguousarray(X, dtype=np.float64)
    # Normalize -0.0 to +0.0 so numerically identical vectors share one signature.
    arr = np.where(arr == 0.0, 0.0, arr)
    return [row.tobytes() for row in arr]


def _norm_proto_label(raw: Any) -> str:
    txt = str(raw or "").strip().upper()
    if txt in {"6", "TCP"}:
        return "TCP"
    if txt in {"17", "UDP"}:
        return "UDP"
    if txt in {"1", "58", "ICMP", "ICMPV6"}:
        return "ICMP"
    return "OTHER"


def match_pcap_flows_with_csv_labels(
    flows: Sequence[RawNetworkFlow],
    csv_path: str | Path,
    *,
    dataset_profile: str = "cic_ids2017_traffic_labelling",
    max_time_delta_sec: float = 120.0,
    ambiguous_window_sec: float = 2.0,
    unmatched_label: str = UNKNOWN_LABEL,
    ambiguous_label: str = UNKNOWN_LABEL,
) -> tuple[list[str], dict[str, Any]]:
    """Attach ground-truth labels from a TrafficLabelling/CIC CSV onto PCAP L3 flows by 5-tuple & time.

    Never silently assigns a label when candidate CSV rows conflict within ``ambiguous_window_sec``
    (or when untimed 5-tuple candidates disagree); ambiguous flows are routed to ``ambiguous_label``.
    """
    ing_cfg = IngestionConfig(chunk_size=50_000, drop_duplicates=False, preserve_original_label=True)
    ingester = CSVIngestionEngine(dataset_profile=dataset_profile, config=ing_cfg)
    df_csv, ing_report, spec = ingester.ingest(csv_path)
    normalizer = LabelNormalizer(dataset_profile=spec.name, unknown_label_policy="mark_unknown")

    directed_idx: dict[tuple[str, int, str, int, str], list[tuple[int, float | None, str, str]]] = defaultdict(list)
    total_labeled_records = 0
    if not df_csv.empty and {"src_ip", "dst_ip", "src_port", "dst_port"}.issubset(df_csv.columns):
        ts_sec = (
            timestamps_to_epoch_seconds(df_csv["timestamp_utc"])
            if "timestamp_utc" in df_csv.columns
            else np.full(len(df_csv), np.nan, dtype=np.float64)
        )
        raw_labels = (
            df_csv["original_label"].tolist()
            if "original_label" in df_csv.columns
            else df_csv["label"].tolist()
        )
        for idx_row, row in df_csv.iterrows():
            src_ip = str(row.get("src_ip", "")).strip()
            dst_ip = str(row.get("dst_ip", "")).strip()
            if not src_ip or not dst_ip:
                continue
            try:
                sp = int(float(row.get("src_port", 0)))
                dp = int(float(row.get("dst_port", 0)))
            except (TypeError, ValueError):
                continue
            proto = _norm_proto_label(row.get("protocol", "OTHER"))
            t_val = float(ts_sec[idx_row]) if np.isfinite(ts_sec[idx_row]) else None
            raw_lbl = str(raw_labels[idx_row]).strip()
            norm_lbl, _ = normalizer.normalize_one(raw_lbl)
            if norm_lbl == INVALID_LABEL:
                continue
            total_labeled_records += 1
            directed_idx[(src_ip, sp, dst_ip, dp, proto)].append((int(idx_row), t_val, raw_lbl, norm_lbl))

    matched_labels: list[str] = []
    matched = 0
    unmatched = 0
    ambiguous_matches = 0
    duplicate_candidate_matches = 0
    forward_matches = 0
    reverse_matches = 0
    matched_deltas: list[float] = []
    used_csv_rows: Counter[int] = Counter()

    for flow in flows:
        key_fwd = (flow.src_ip, int(flow.src_port), flow.dst_ip, int(flow.dst_port), flow.protocol)
        key_rev = (flow.dst_ip, int(flow.dst_port), flow.src_ip, int(flow.src_port), flow.protocol)
        tagged_candidates: list[tuple[str, int, float | None, str, str]] = [
            ("forward", *item) for item in directed_idx.get(key_fwd, ())
        ] + [
            ("reverse", *item) for item in directed_idx.get(key_rev, ())
        ]

        if not tagged_candidates:
            unmatched += 1
            matched_labels.append(unmatched_label)
            continue

        flow_ts = flow.timestamp_utc.timestamp()
        timed = [
            (abs(flow_ts - t_val), direction, r_idx, raw_lbl, norm_lbl)
            for direction, r_idx, t_val, raw_lbl, norm_lbl in tagged_candidates
            if t_val is not None and abs(flow_ts - t_val) <= max_time_delta_sec
        ]

        if timed:
            min_dt = min(item[0] for item in timed)
            close_pool = [item for item in timed if item[0] <= min_dt + ambiguous_window_sec]
            distinct_norm = {item[4] for item in close_pool}
            if len(distinct_norm) > 1:
                ambiguous_matches += 1
                matched_labels.append(ambiguous_label)
                continue
            # Prefer forward direction when tied within epsilon, else minimum delta
            best = min(close_pool, key=lambda x: (x[0], 0 if x[1] == "forward" else 1))
            dt_sec, best_dir, best_idx, best_raw, _ = best
            if len(close_pool) > 1:
                duplicate_candidate_matches += 1
            matched += 1
            if best_dir == "forward":
                forward_matches += 1
            else:
                reverse_matches += 1
            matched_deltas.append(float(dt_sec))
            used_csv_rows[best_idx] += 1
            matched_labels.append(best_raw)
            continue

        # Only untimed records exist on disk? Check whether CSV rows had timestamps vs truly untimed.
        any_csv_has_ts = any(item[2] is not None for item in tagged_candidates)
        if any_csv_has_ts:
            # All timed candidates exceeded max_time_delta_sec
            unmatched += 1
            matched_labels.append(unmatched_label)
            continue

        distinct_untimed = {item[4] for item in tagged_candidates}
        if len(distinct_untimed) > 1:
            ambiguous_matches += 1
            matched_labels.append(ambiguous_label)
            continue
        best_dir, best_idx, _, best_raw, _ = tagged_candidates[0]
        if len(tagged_candidates) > 1:
            duplicate_candidate_matches += 1
        matched += 1
        if best_dir == "forward":
            forward_matches += 1
        else:
            reverse_matches += 1
        used_csv_rows[best_idx] += 1
        matched_labels.append(best_raw)

    duplicate_csv_row_reuses = sum(1 for cnt in used_csv_rows.values() if cnt > 1)
    unmatched_csv_records = max(0, total_labeled_records - len(used_csv_rows))
    norm_after, _, _ = normalizer.normalize_sequence(matched_labels)
    canonical_dist_after = {c: int(Counter(norm_after).get(c, 0)) for c in CANONICAL_CLASSES}
    canonical_dist_after[UNKNOWN_LABEL] = int(Counter(norm_after).get(UNKNOWN_LABEL, 0))

    delta_stats: dict[str, float | None]
    if matched_deltas:
        arr_dt = np.asarray(matched_deltas, dtype=np.float64)
        delta_stats = {
            "min": round(float(np.min(arr_dt)), 6),
            "median": round(float(np.median(arr_dt)), 6),
            "mean": round(float(np.mean(arr_dt)), 6),
            "p95": round(float(np.percentile(arr_dt, 95)), 6),
            "max": round(float(np.max(arr_dt)), 6),
        }
    else:
        delta_stats = {"min": None, "median": None, "mean": None, "p95": None, "max": None}

    return matched_labels, {
        "csv_file": Path(csv_path).name,
        "csv_total_rows": int(ing_report.total_rows),
        "total_labeled_records": int(total_labeled_records),
        "total_flows": len(flows),
        "matched_flows": matched,
        "unmatched_flows": unmatched,
        "unmatched_csv_records": int(unmatched_csv_records),
        "ambiguous_matches": ambiguous_matches,
        "duplicate_matches": duplicate_candidate_matches + duplicate_csv_row_reuses,
        "duplicate_csv_candidate_matches": duplicate_candidate_matches,
        "duplicate_csv_row_reuses": duplicate_csv_row_reuses,
        "forward_direction_matches": forward_matches,
        "reverse_direction_matches": reverse_matches,
        "time_delta_stats_sec": delta_stats,
        "unmatched_policy_label": unmatched_label,
        "ambiguous_policy_label": ambiguous_label,
        "raw_label_counts": dict(Counter(matched_labels)),
        "canonical_class_distribution_after_matching": canonical_dist_after,
    }


def _deduplicate_canonical_rows(
    X: np.ndarray,
    labels: np.ndarray,
    source_files: np.ndarray,
    original_labels: np.ndarray,
    timestamps_sec: np.ndarray,
    policy: ContradictionPolicy,
    deduplicate_exact: bool,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Detect contradictory duplicate vectors and remove duplicates deterministically.

    Rows are grouped by exact 28-feature canonical float64 vector bytes. Groups with
    conflicting normalized labels are resolved using ``policy``. Consistent duplicate
    groups retain only the earliest deterministic index when ``deduplicate_exact=True``.
    """
    n = len(X)
    row_keys = _row_keys_for_matrix(X)
    grouped: dict[bytes, list[int]] = defaultdict(list)
    for idx, key in enumerate(row_keys):
        grouped[key].append(idx)

    keep_indices: list[int] = []
    override_labels: dict[int, str] = {}
    contradictory_groups = 0
    contradictory_rows_removed = 0
    contradictory_examples: list[dict[str, Any]] = []
    exact_duplicate_rows_removed = 0

    for _, indices in grouped.items():
        if len(indices) == 1:
            keep_indices.append(indices[0])
            continue

        # Sort deterministically by (source_file, timestamp_or_inf, original_row_index)
        sorted_indices = sorted(
            indices,
            key=lambda i: (
                str(source_files[i]),
                float(timestamps_sec[i]) if np.isfinite(timestamps_sec[i]) else float("inf"),
                i,
            ),
        )
        lbl_counts = Counter(str(labels[i]) for i in sorted_indices)

        if len(lbl_counts) > 1:
            contradictory_groups += 1
            if len(contradictory_examples) < 10:
                contradictory_examples.append(
                    {
                        "label_counts": dict(lbl_counts),
                        "source_files": sorted({str(source_files[i]) for i in sorted_indices}),
                        "group_size": len(sorted_indices),
                    }
                )
            if policy == "drop_all":
                contradictory_rows_removed += len(sorted_indices)
                continue

            # majority_vote_or_drop: resolve only when strict majority exists
            ranked = lbl_counts.most_common()
            if len(ranked) >= 2 and ranked[0][1] == ranked[1][1]:
                contradictory_rows_removed += len(sorted_indices)
                continue
            winner_label = ranked[0][0]
            chosen_idx = next(i for i in sorted_indices if str(labels[i]) == winner_label)
            override_labels[chosen_idx] = winner_label
            keep_indices.append(chosen_idx)
            contradictory_rows_removed += len(sorted_indices) - 1
            continue

        # Consistent duplicate group
        if deduplicate_exact:
            keep_indices.append(sorted_indices[0])
            exact_duplicate_rows_removed += len(sorted_indices) - 1
        else:
            keep_indices.extend(sorted_indices)

    keep_indices_arr = np.asarray(sorted(keep_indices), dtype=np.int64)
    for idx, new_lbl in override_labels.items():
        labels[idx] = new_lbl

    stats = {
        "policy": policy,
        "deduplicate_exact_features": deduplicate_exact,
        "unique_feature_groups": len(grouped),
        "contradictory_duplicate_groups": contradictory_groups,
        "contradictory_duplicate_rows_removed": contradictory_rows_removed,
        "exact_duplicate_rows_removed": exact_duplicate_rows_removed,
        "rows_after_deduplication": int(len(keep_indices_arr)),
        "contradictory_examples": contradictory_examples,
    }
    return keep_indices_arr, stats


def _split_within_file_class_chronological(
    labels: np.ndarray,
    source_files: np.ndarray,
    timestamps_sec: np.ndarray,
    cfg: DatasetPreparationConfig,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, dict[str, Any], list[str]]:
    """Chronological within-(source_file, normalized_label) split with row & time embargo."""
    train_idx: list[int] = []
    val_idx: list[int] = []
    test_idx: list[int] = []
    embargo_idx: list[int] = []
    warnings: list[str] = []
    per_stratum: list[dict[str, Any]] = []
    affected_strata: list[dict[str, Any]] = []

    strata: dict[tuple[str, str], list[int]] = defaultdict(list)
    for idx in range(len(labels)):
        strata[(str(source_files[idx]), str(labels[idx]))].append(idx)

    for (src_file, cls_name) in sorted(strata.keys()):
        raw_members = strata[(src_file, cls_name)]
        # Preserve chronological timestamp ordering when valid; fall back deterministically to row order
        ordered = sorted(
            raw_members,
            key=lambda i: (
                0 if np.isfinite(timestamps_sec[i]) else 1,
                float(timestamps_sec[i]) if np.isfinite(timestamps_sec[i]) else 0.0,
                i,
            ),
        )
        m = len(ordered)
        req_emb_total = 2 * cfg.embargo_rows
        if m == 1:
            if cfg.strict_embargo and cfg.embargo_rows > 0:
                raise ValueError(
                    f"Stratum ({src_file}, {cls_name}) has 1 row; cannot satisfy strict embargo_rows={cfg.embargo_rows}."
                )
            train_idx.extend(ordered)
            msg = (
                f"Stratum ({src_file}, {cls_name}) has only 1 unique row; assigned to train only "
                f"(requested_embargo_rows={cfg.embargo_rows}, applied_embargo_rows=0)."
            )
            warnings.append(msg)
            stat = {"source_file": src_file, "class": cls_name, "total": 1, "train": 1, "val": 0, "test": 0, "requested_embargo_rows": req_emb_total, "applied_embargo": 0}
            per_stratum.append(stat)
            if cfg.embargo_rows > 0:
                affected_strata.append(stat)
            continue
        if m == 2:
            if cfg.strict_embargo and cfg.embargo_rows > 0:
                raise ValueError(
                    f"Stratum ({src_file}, {cls_name}) has 2 rows; cannot satisfy strict embargo_rows={cfg.embargo_rows}."
                )
            train_idx.append(ordered[0])
            val_idx.append(ordered[1])
            msg = (
                f"Stratum ({src_file}, {cls_name}) has only 2 unique rows; assigned to train & val "
                f"(requested_embargo_rows={cfg.embargo_rows}, applied_embargo_rows=0)."
            )
            warnings.append(msg)
            stat = {"source_file": src_file, "class": cls_name, "total": 2, "train": 1, "val": 1, "test": 0, "requested_embargo_rows": req_emb_total, "applied_embargo": 0}
            per_stratum.append(stat)
            if cfg.embargo_rows > 0:
                affected_strata.append(stat)
            continue

        # Carve boundary row embargoes explicitly first so embargoes are never silently skipped
        max_possible_emb = max(0, m - 3)
        if req_emb_total > max_possible_emb:
            if cfg.strict_embargo:
                raise ValueError(
                    f"Stratum ({src_file}, {cls_name}) has {m} rows (< 3 + 2*{cfg.embargo_rows}); "
                    "cannot enforce strict_embargo."
                )
            emb1_target = max_possible_emb - (max_possible_emb // 2)
            emb2_target = max_possible_emb // 2
            warnings.append(
                f"Stratum ({src_file}, {cls_name}) has {m} rows, insufficient for full 2*{cfg.embargo_rows} "
                f"embargo; applied partial boundary embargo ({emb1_target} train|val, {emb2_target} val|test)."
            )
        else:
            emb1_target = cfg.embargo_rows
            emb2_target = cfg.embargo_rows

        remaining_for_splits = m - (emb1_target + emb2_target)
        n_train = max(1, int(round(remaining_for_splits * cfg.train_ratio)))
        n_val = max(1, int(round(remaining_for_splits * cfg.val_ratio)))
        n_test = remaining_for_splits - n_train - n_val
        while n_test < 1:
            if n_train > 1:
                n_train -= 1
            elif n_val > 1:
                n_val -= 1
            n_test = remaining_for_splits - n_train - n_val

        p1 = n_train
        p2 = p1 + emb1_target
        p3 = p2 + n_val
        p4 = p3 + emb2_target

        tr_slice = ordered[:p1]
        emb1 = ordered[p1:p2]
        va_candidate = ordered[p2:p3]
        emb2 = ordered[p3:p4]
        te_candidate = ordered[p4:]

        # Apply optional time-based embargo without silently emptying val/test
        va_kept: list[int] = []
        tr_end_ts = timestamps_sec[tr_slice[-1]]
        for idx in va_candidate:
            time_gap_drop = (
                cfg.embargo_seconds > 0.0
                and np.isfinite(tr_end_ts)
                and np.isfinite(timestamps_sec[idx])
                and (timestamps_sec[idx] - tr_end_ts) < cfg.embargo_seconds
            )
            if time_gap_drop:
                emb1.append(idx)
            else:
                va_kept.append(idx)

        if not va_kept and va_candidate:
            va_kept.append(va_candidate[-1])
            emb1 = ordered[p1:p2] + va_candidate[:-1]
            warnings.append(
                f"Stratum ({src_file}, {cls_name}) retained last val sample because time embargo exhausted val slice."
            )

        te_kept: list[int] = []
        va_end_ts = timestamps_sec[va_kept[-1]] if va_kept else tr_end_ts
        for idx in te_candidate:
            time_gap_drop = (
                cfg.embargo_seconds > 0.0
                and np.isfinite(va_end_ts)
                and np.isfinite(timestamps_sec[idx])
                and (timestamps_sec[idx] - va_end_ts) < cfg.embargo_seconds
            )
            if time_gap_drop:
                emb2.append(idx)
            else:
                te_kept.append(idx)

        if not te_kept and te_candidate:
            te_kept.append(te_candidate[-1])
            emb2 = ordered[p3:p4] + te_candidate[:-1]
            warnings.append(
                f"Stratum ({src_file}, {cls_name}) retained last test sample because time embargo exhausted test slice."
            )

        train_idx.extend(tr_slice)
        val_idx.extend(va_kept)
        test_idx.extend(te_kept)
        embargo_idx.extend(emb1)
        embargo_idx.extend(emb2)
        applied_total = len(emb1) + len(emb2)
        stat = {
            "source_file": src_file,
            "class": cls_name,
            "total": m,
            "train": len(tr_slice),
            "val": len(va_kept),
            "test": len(te_kept),
            "requested_embargo_rows": req_emb_total,
            "applied_embargo": applied_total,
        }
        per_stratum.append(stat)
        if applied_total < req_emb_total:
            affected_strata.append(stat)

    tr_arr = np.asarray(sorted(train_idx), dtype=np.int64)
    va_arr = np.asarray(sorted(val_idx), dtype=np.int64)
    te_arr = np.asarray(sorted(test_idx), dtype=np.int64)
    emb_arr = np.asarray(sorted(embargo_idx), dtype=np.int64)

    split_meta = {
        "strategy": cfg.split_strategy,
        "requested_embargo_rows_per_boundary": cfg.embargo_rows,
        "requested_embargo_seconds": cfg.embargo_seconds,
        "applied_embargo_rows": int(len(emb_arr)),
        "strict_embargo": cfg.strict_embargo,
        "affected_strata": affected_strata,
        "per_stratum_counts": per_stratum,
    }
    return tr_arr, va_arr, te_arr, emb_arr, split_meta, warnings


def _save_split_npz(
    path: Path,
    X: np.ndarray,
    y_labels: np.ndarray,
    *,
    is_unknown_ood: bool = False,
    original_labels: np.ndarray | None = None,
    source_files: np.ndarray | None = None,
) -> Path:
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_ids = (
        np.full(len(y_labels), -1, dtype=np.int64)
        if is_unknown_ood
        else np.asarray([class_to_id[str(lbl)] for lbl in y_labels], dtype=np.int64)
    )
    payload: dict[str, Any] = {
        "X": np.ascontiguousarray(X, dtype=np.float64),
        "y_label": np.asarray(y_labels, dtype=str),
        "y_id": y_ids,
        "feature_names": np.asarray(CANONICAL_FEATURE_NAMES, dtype=str),
        "schema_version": np.asarray([SCHEMA_VERSION], dtype=str),
        "schema_hash": np.asarray([CANONICAL_SCHEMA_HASH], dtype=str),
    }
    if original_labels is not None:
        payload["original_label"] = np.asarray(original_labels, dtype=str)
    if source_files is not None:
        payload["source_file"] = np.asarray(source_files, dtype=str)
    np.savez_compressed(path, **payload)
    return path


class ReproducibleDatasetPreparer:
    """Executes deterministic, leak-free dataset preparation and exports verified ML artifacts."""

    def __init__(self, config: DatasetPreparationConfig | None = None) -> None:
        self.config = config or DatasetPreparationConfig()

    def prepare(
        self,
        input_paths: str | Path | Sequence[str | Path],
        output_dir: str | Path,
        *,
        is_synthetic_fixture: bool = False,
    ) -> PreparationArtifacts:
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        cfg = self.config
        warnings: list[str] = []

        # 1. Deterministic file discovery + encoding inspection + chunked ingestion
        resolved_files = _resolve_input_files(input_paths)
        ing_cfg = IngestionConfig(
            chunk_size=cfg.chunk_size,
            max_rows=cfg.max_rows,
            drop_duplicates=False,  # Handled explicitly on canonical 28-feature vectors below
            preserve_original_label=True,
        )
        file_encodings = {
            f.name: _detect_encoding(f, ing_cfg.encodings)
            for f in resolved_files
        }
        ingester = CSVIngestionEngine(dataset_profile=cfg.dataset_profile, config=ing_cfg)
        df_raw, ing_report, spec = ingester.ingest(resolved_files)
        warnings.extend(ing_report.warnings)
        if df_raw.empty:
            raise ValueError(
                f"Zero usable rows ingested from {[f.name for f in resolved_files]}. Warnings: {ing_report.warnings}"
            )
        if cfg.require_l3_byte_parity and spec.byte_semantics != CANONICAL_BYTE_SEMANTICS:
            raise FeatureCompatibilityError(
                f"Dataset profile '{spec.name}' uses byte_semantics='{spec.byte_semantics}', "
                f"which does not match canonical live collector '{CANONICAL_BYTE_SEMANTICS}'. "
                "Do not mix L3 IP total bytes with L4 payload bytes when require_l3_byte_parity=True; "
                "use prepare_from_pcap() or prepare_from_flows() for exact L3 parity."
            )

        # 2. Label normalization preserving unknown attacks as UNKNOWN (never NORMAL)
        normalizer = LabelNormalizer(
            dataset_profile=spec.name,
            unknown_label_policy="mark_unknown",
        )
        raw_labels = (
            df_raw["original_label"].tolist()
            if "original_label" in df_raw.columns
            else df_raw["label"].tolist()
        )
        norm_labels, _, lbl_report = normalizer.normalize_sequence(raw_labels)
        warnings.extend(lbl_report.warnings)

        # Drop rows with invalid/missing labels first
        valid_lbl_mask = np.asarray([lbl != INVALID_LABEL for lbl in norm_labels], dtype=bool)
        invalid_label_removed = int(np.sum(~valid_lbl_mask))
        df_raw = df_raw.loc[valid_lbl_mask].reset_index(drop=True)
        norm_arr = np.asarray([lbl for lbl, keep in zip(norm_labels, valid_lbl_mask) if keep], dtype=object)

        # 3. Canonical 28-feature reconstruction without modifying schema/hash
        fe_cfg = FeatureEngineeringConfig(
            window_seconds=cfg.window_seconds,
            unsupported_window_policy=cfg.unsupported_window_policy,
        )
        engineer = FeatureEngineer(config=fe_cfg)
        df_feat, feat_report = engineer.transform_dataset_frame(df_raw, spec)
        warnings.extend(feat_report.warnings)

        X_all = df_feat.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
        orig_lbl_arr = (
            df_raw["original_label"].astype(str).to_numpy()
            if "original_label" in df_raw.columns
            else norm_arr.astype(str)
        )
        src_file_arr = (
            df_raw["source_file"].astype(str).to_numpy()
            if "source_file" in df_raw.columns
            else np.full(len(df_raw), resolved_files[0].name, dtype=object)
        )
        ts_sec_arr = (
            timestamps_to_epoch_seconds(df_feat["timestamp_utc"])
            if "timestamp_utc" in df_feat.columns
            else np.full(len(df_feat), np.nan, dtype=np.float64)
        )
        protos_arr = (
            df_feat["protocol"].astype(str).to_numpy()
            if "protocol" in df_feat.columns
            else None
        )
        source_files_meta = [
            {"filename": f.name, "encoding": file_encodings.get(f.name)}
            for f in resolved_files
        ]
        return self._finalize_prepared_arrays(
            out_dir=out_dir,
            spec=spec,
            fe_cfg=fe_cfg,
            X_all=X_all,
            norm_arr=norm_arr,
            orig_lbl_arr=orig_lbl_arr,
            src_file_arr=src_file_arr,
            ts_sec_arr=ts_sec_arr,
            protos_arr=protos_arr,
            source_files_meta=source_files_meta,
            ing_report_dict=ing_report.to_dict(),
            lbl_report_dict=lbl_report.to_dict(),
            feat_report=feat_report,
            raw_rows_ingested=int(ing_report.total_rows),
            rejected_during_ingestion=int(ing_report.rejected_rows),
            invalid_label_removed=invalid_label_removed,
            warnings=warnings,
            feature_source=f"csv:{spec.name}",
            is_synthetic_fixture=is_synthetic_fixture,
        )

    def prepare_from_flows(
        self,
        flows: Sequence[RawNetworkFlow],
        output_dir: str | Path,
        *,
        labels: Sequence[str] | None = None,
        source_name: str = "pcap_flows",
        source_files: Sequence[str] | None = None,
        extra_ingestion_metadata: dict[str, Any] | None = None,
        is_synthetic_fixture: bool = False,
        host_groups: Sequence[str] | None = None,
        split_roles: Sequence[str] | None = None,
    ) -> PreparationArtifacts:
        """Prepare deterministic L3-ip-total splits directly from RawNetworkFlow records.

        Uses the exact same FeatureEngineer.transform_raw_flows() contract as the live
        detection pipeline so training and live inference share identical L3 byte semantics.
        """
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        cfg = self.config
        warnings: list[str] = []

        if not flows:
            raise ValueError("prepare_from_flows requires at least one RawNetworkFlow record.")
        if labels is not None and len(labels) != len(flows):
            raise ValueError(
                f"Length mismatch: got {len(labels)} labels for {len(flows)} flows."
            )
        if source_files is not None and len(source_files) != len(flows):
            raise ValueError(
                f"Length mismatch: got {len(source_files)} source_files for {len(flows)} flows."
            )

        spec = resolve_dataset_spec("pcap_replay")
        raw_labels = list(labels) if labels is not None else ["NORMAL"] * len(flows)

        normalizer = LabelNormalizer(
            dataset_profile=spec.name,
            unknown_label_policy="mark_unknown",
        )
        norm_labels, _, lbl_report = normalizer.normalize_sequence(raw_labels)
        warnings.extend(lbl_report.warnings)

        valid_lbl_mask = np.asarray([lbl != INVALID_LABEL for lbl in norm_labels], dtype=bool)
        invalid_label_removed = int(np.sum(~valid_lbl_mask))
        valid_flows = [flow for flow, keep in zip(flows, valid_lbl_mask) if keep]
        if not valid_flows:
            raise ValueError("Zero valid flows remained after label normalization.")

        norm_arr = np.asarray([lbl for lbl, keep in zip(norm_labels, valid_lbl_mask) if keep], dtype=object)
        orig_lbl_arr = np.asarray(
            [str(lbl) for lbl, keep in zip(raw_labels, valid_lbl_mask) if keep],
            dtype=object,
        )

        fe_cfg = FeatureEngineeringConfig(
            window_seconds=cfg.window_seconds,
            unsupported_window_policy=cfg.unsupported_window_policy,
        )
        engineer = FeatureEngineer(config=fe_cfg)
        X_all, flow_metas, feat_report = engineer.transform_raw_flows(valid_flows)
        warnings.extend(feat_report.warnings)

        ts_sec_arr = np.asarray(
            [
                float(meta.timestamp_utc.timestamp()) if meta.timestamp_utc is not None else float("nan")
                for meta in flow_metas
            ],
            dtype=np.float64,
        )
        protos_arr = np.asarray([str(meta.protocol) for meta in flow_metas], dtype=object)
        if host_groups is not None:
            host_arr: np.ndarray | None = np.asarray(
                [str(hg) for hg, keep in zip(host_groups, valid_lbl_mask) if keep],
                dtype=object,
            )
        else:
            host_arr = np.asarray([str(meta.host_scope) for meta in flow_metas], dtype=object)
        if split_roles is not None:
            roles_arr: np.ndarray | None = np.asarray(
                [str(sr).strip().lower() for sr, keep in zip(split_roles, valid_lbl_mask) if keep],
                dtype=object,
            )
        else:
            roles_arr = None
        if source_files is not None:
            src_file_arr = np.asarray(
                [str(sf) for sf, keep in zip(source_files, valid_lbl_mask) if keep],
                dtype=object,
            )
            unique_sources = sorted({str(sf) for sf in src_file_arr.tolist()})
        else:
            src_file_arr = np.full(len(valid_flows), str(source_name), dtype=object)
            unique_sources = [str(source_name)]
        ing_report_dict: dict[str, Any] = {
            "source_type": "raw_flows",
            "source_name": str(source_name),
            "dataset_profile": spec.name,
            "byte_semantics": spec.byte_semantics,
            "total_rows": int(len(flows)),
            "rejected_rows": 0,
            "warnings": [],
        }
        if extra_ingestion_metadata:
            ing_report_dict.update(extra_ingestion_metadata)

        return self._finalize_prepared_arrays(
            out_dir=out_dir,
            spec=spec,
            fe_cfg=fe_cfg,
            X_all=X_all,
            norm_arr=norm_arr,
            orig_lbl_arr=orig_lbl_arr,
            src_file_arr=src_file_arr,
            ts_sec_arr=ts_sec_arr,
            protos_arr=protos_arr,
            source_files_meta=[{"filename": name, "encoding": "binary_flow_records"} for name in unique_sources],
            ing_report_dict=ing_report_dict,
            lbl_report_dict=lbl_report.to_dict(),
            feat_report=feat_report,
            raw_rows_ingested=int(len(flows)),
            rejected_during_ingestion=0,
            invalid_label_removed=invalid_label_removed,
            warnings=warnings,
            feature_source=f"raw_flows:{spec.name}",
            is_synthetic_fixture=is_synthetic_fixture,
            host_arr=host_arr,
            roles_arr=roles_arr,
        )

    def prepare_from_pcap(
        self,
        pcap_path: str | Path,
        output_dir: str | Path,
        *,
        flow_labels: Sequence[str] | str | None = None,
        labels_csv_path: str | Path | None = None,
        labels_csv_profile: str = "cic_ids2017_traffic_labelling",
        max_time_delta_sec: float = 120.0,
        unmatched_label: str = UNKNOWN_LABEL,
        idle_timeout_sec: float = 60.0,
        max_packets: int | None = None,
        is_synthetic_fixture: bool = False,
    ) -> PreparationArtifacts:
        """Extract flows from a PCAP via FlowAggregator and prepare canonical L3 splits."""
        pcap_file = Path(pcap_path)
        flows = extract_raw_flows_from_pcap(
            pcap_file,
            idle_timeout_sec=idle_timeout_sec,
            max_packets=max_packets,
        )
        extra_meta: dict[str, Any] = {}
        resolved_labels: list[str] | None
        if labels_csv_path is not None:
            resolved_labels, match_stats = match_pcap_flows_with_csv_labels(
                flows=flows,
                csv_path=labels_csv_path,
                dataset_profile=labels_csv_profile,
                max_time_delta_sec=max_time_delta_sec,
                unmatched_label=unmatched_label,
            )
            extra_meta["pcap_label_matching"] = match_stats
        elif flow_labels is None:
            resolved_labels = None
        elif isinstance(flow_labels, str):
            resolved_labels = [flow_labels] * len(flows)
        else:
            resolved_labels = [str(lbl) for lbl in flow_labels]
        return self.prepare_from_flows(
            flows=flows,
            output_dir=output_dir,
            labels=resolved_labels,
            source_name=pcap_file.name,
            extra_ingestion_metadata=extra_meta or None,
            is_synthetic_fixture=is_synthetic_fixture,
        )

    def prepare_from_labeled_pcaps(
        self,
        pcap_sources: Sequence[Mapping[str, Any] | tuple[str | Path, str | Path | Sequence[str]]],
        output_dir: str | Path,
        *,
        labels_csv_profile: str = "cic_ids2017_traffic_labelling",
        max_time_delta_sec: float = 120.0,
        unmatched_label: str = UNKNOWN_LABEL,
        idle_timeout_sec: float = 60.0,
        max_packets_per_file: int | None = None,
        is_synthetic_fixture: bool = False,
    ) -> PreparationArtifacts:
        """Prepare combined multi-file L3 splits from daily PCAPs paired with labels or TrafficLabelling CSVs."""
        all_flows: list[RawNetworkFlow] = []
        all_labels: list[str] = []
        all_sources: list[str] = []
        per_file_stats: list[dict[str, Any]] = []

        for entry in pcap_sources:
            label_fn = None
            entry_max_packets = max_packets_per_file
            entry_max_flows = None
            split_group = None
            if isinstance(entry, Mapping):
                p_path = Path(entry["pcap_path"])
                day_label = entry.get("day_label")
                labels_csv = entry.get("labels_csv")
                flow_labels = entry.get("flow_labels")
                label_fn = entry.get("label_fn")
                split_group = entry.get("split_group")
                if entry.get("max_packets") is not None:
                    entry_max_packets = int(entry["max_packets"])
                if entry.get("max_flows") is not None:
                    entry_max_flows = int(entry["max_flows"])
            else:
                p_path = Path(entry[0])
                second = entry[1]
                if callable(second):
                    label_fn = second
                    day_label = None
                    labels_csv = None
                    flow_labels = None
                elif isinstance(second, (str, Path)) and Path(second).is_file():
                    labels_csv = Path(second)
                    day_label = None
                    flow_labels = None
                elif isinstance(second, str):
                    day_label = second
                    labels_csv = None
                    flow_labels = None
                else:
                    flow_labels = list(second)
                    day_label = None
                    labels_csv = None

            flows = extract_raw_flows_from_pcap(
                p_path,
                idle_timeout_sec=idle_timeout_sec,
                max_packets=entry_max_packets,
                max_flows=entry_max_flows,
            )
            file_stat: dict[str, Any] = {"pcap_file": p_path.name, "flows_extracted": len(flows)}
            if labels_csv is not None:
                labels, match_stats = match_pcap_flows_with_csv_labels(
                    flows=flows,
                    csv_path=labels_csv,
                    dataset_profile=labels_csv_profile,
                    max_time_delta_sec=max_time_delta_sec,
                    unmatched_label=unmatched_label,
                )
                file_stat["labeling_mode"] = "csv_5tuple_match"
                file_stat["match_stats"] = match_stats
            elif label_fn is not None:
                labels = [str(label_fn(f)) for f in flows]
                file_stat["labeling_mode"] = "scenario_rule_fn"
                file_stat["raw_label_counts"] = dict(Counter(labels))
            elif flow_labels is not None:
                if len(flow_labels) != len(flows):
                    raise ValueError(
                        f"Length mismatch for {p_path.name}: {len(flow_labels)} labels vs {len(flows)} flows."
                    )
                labels = [str(x) for x in flow_labels]
                file_stat["labeling_mode"] = "explicit_sequence"
            elif day_label is not None:
                labels = [str(day_label)] * len(flows)
                file_stat["labeling_mode"] = f"constant_day_label:{day_label}"
            else:
                labels = [UNKNOWN_LABEL] * len(flows)
                file_stat["labeling_mode"] = "unlabeled_unknown"

            all_flows.extend(flows)
            all_labels.extend(labels)
            all_sources.extend([str(split_group or p_path.name)] * len(flows))
            per_file_stats.append(file_stat)

        return self.prepare_from_flows(
            flows=all_flows,
            output_dir=output_dir,
            labels=all_labels,
            source_name="multi_pcap_bundle",
            source_files=all_sources,
            extra_ingestion_metadata={"multi_pcap_sources": per_file_stats},
            is_synthetic_fixture=is_synthetic_fixture,
        )

    def _finalize_prepared_arrays(
        self,
        *,
        out_dir: Path,
        spec: DatasetSpec,
        fe_cfg: FeatureEngineeringConfig,
        X_all: np.ndarray,
        norm_arr: np.ndarray,
        orig_lbl_arr: np.ndarray,
        src_file_arr: np.ndarray,
        ts_sec_arr: np.ndarray,
        protos_arr: np.ndarray | None,
        source_files_meta: list[dict[str, Any]],
        ing_report_dict: dict[str, Any],
        lbl_report_dict: dict[str, Any],
        feat_report: Any,
        raw_rows_ingested: int,
        rejected_during_ingestion: int,
        invalid_label_removed: int,
        warnings: list[str],
        feature_source: str,
        is_synthetic_fixture: bool,
        host_arr: np.ndarray | None = None,
        roles_arr: np.ndarray | None = None,
    ) -> PreparationArtifacts:
        cfg = self.config

        # Validate stateless per-row structural validity ONLY (NEVER fit scaling before split!)
        stateless_cfg = PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="reject",
            scaling_strategy="none",
        )
        stateless_cleaner = FlowPreprocessor(config=stateless_cfg, feature_config=fe_cfg)
        stateless_cleaner.fit(X_all)
        X_clean_all, clean_kept_mask, clean_report = stateless_cleaner.transform_matrix(X_all)
        invalid_feature_rows_removed = int(len(X_all) - len(X_clean_all))

        norm_clean = norm_arr[clean_kept_mask]
        orig_clean = orig_lbl_arr[clean_kept_mask]
        src_clean = src_file_arr[clean_kept_mask]
        ts_clean = ts_sec_arr[clean_kept_mask]
        protos_clean = protos_arr[clean_kept_mask] if protos_arr is not None else None
        host_clean = host_arr[clean_kept_mask] if host_arr is not None else None
        roles_clean = roles_arr[clean_kept_mask] if roles_arr is not None else None

        # 4. Separate UNKNOWN/OOD labels BEFORE supervised deduplication & splitting
        unknown_mask = np.asarray([str(lbl) == UNKNOWN_LABEL for lbl in norm_clean], dtype=bool)
        sup_mask = ~unknown_mask

        X_unknown = X_clean_all[unknown_mask]
        y_unknown = norm_clean[unknown_mask].astype(str)
        orig_unknown = orig_clean[unknown_mask]
        src_unknown = src_clean[unknown_mask]

        X_sup = X_clean_all[sup_mask]
        y_sup = norm_clean[sup_mask].astype(object)
        orig_sup = orig_clean[sup_mask]
        src_sup = src_clean[sup_mask]
        ts_sup = ts_clean[sup_mask]
        protos_sup = protos_clean[sup_mask] if protos_clean is not None else None
        host_sup = host_clean[sup_mask] if host_clean is not None else None
        roles_sup = roles_clean[sup_mask] if roles_clean is not None else None

        if len(X_sup) < 3:
            raise ValueError(f"Insufficient valid supervised rows ({len(X_sup)}) to prepare train/val/test splits.")

        # Verify canonical matrix integrity on supervised rows
        pre_split_val = validate_canonical_matrix(X_sup, check_structural=True)

        # 5. Deterministic contradictory duplicate & exact duplicate handling
        dedup_idx, dedup_stats = _deduplicate_canonical_rows(
            X=X_sup,
            labels=y_sup,
            source_files=src_sup,
            original_labels=orig_sup,
            timestamps_sec=ts_sup,
            policy=cfg.contradiction_policy,
            deduplicate_exact=cfg.deduplicate_exact_features,
        )
        X_dedup = X_sup[dedup_idx]
        y_dedup = y_sup[dedup_idx].astype(str)
        orig_dedup = orig_sup[dedup_idx]
        src_dedup = src_sup[dedup_idx]
        ts_dedup = ts_sup[dedup_idx]
        protos_dedup = protos_sup[dedup_idx] if protos_sup is not None else None
        host_dedup = host_sup[dedup_idx] if host_sup is not None else src_dedup
        roles_dedup = roles_sup[dedup_idx] if roles_sup is not None else None

        # 6. Explicit host-role partitioning OR chronological within-file/class split with embargo
        if roles_dedup is not None and all(r in ("train", "val", "test") for r in roles_dedup.tolist()):
            tr_idx = np.asarray([i for i, r in enumerate(roles_dedup.tolist()) if r == "train"], dtype=np.int64)
            va_idx = np.asarray([i for i, r in enumerate(roles_dedup.tolist()) if r == "val"], dtype=np.int64)
            te_idx = np.asarray([i for i, r in enumerate(roles_dedup.tolist()) if r == "test"], dtype=np.int64)
            emb_idx = np.asarray([], dtype=np.int64)
            split_meta = {
                "strategy": "explicit_host_disjoint_roles",
                "requested_embargo_rows_per_boundary": 0,
                "applied_embargo_rows": 0,
                "strict_embargo": False,
                "affected_strata": [],
                "per_stratum_counts": [],
            }
        else:
            tr_idx, va_idx, te_idx, emb_idx, split_meta, split_warnings = _split_within_file_class_chronological(
                labels=y_dedup,
                source_files=src_dedup,
                timestamps_sec=ts_dedup,
                cfg=cfg,
            )
            warnings.extend(split_warnings)

        # 7. Fit FlowPreprocessor (including any scaling) STRICTLY on train split only
        if len(tr_idx) == 0 or len(va_idx) == 0 or len(te_idx) == 0:
            raise ValueError(
                f"Prepared split resulted in empty partition (train={len(tr_idx)}, val={len(va_idx)}, test={len(te_idx)})."
            )
        prep_cfg = PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="reject",
            scaling_strategy=cfg.scaling_strategy,
        )
        train_preprocessor = FlowPreprocessor(config=prep_cfg, feature_config=fe_cfg)
        train_preprocessor.fit(X_dedup[tr_idx])
        X_train, tr_kept, tr_prep_report = train_preprocessor.transform_matrix(X_dedup[tr_idx])
        y_train = y_dedup[tr_idx][tr_kept]
        orig_train = orig_dedup[tr_idx][tr_kept]
        src_train = src_dedup[tr_idx][tr_kept]

        X_val, va_kept, va_prep_report = train_preprocessor.transform_matrix(X_dedup[va_idx])
        y_val = y_dedup[va_idx][va_kept]
        orig_val = orig_dedup[va_idx][va_kept]
        src_val = src_dedup[va_idx][va_kept]

        X_test, te_kept, te_prep_report = train_preprocessor.transform_matrix(X_dedup[te_idx])
        y_test = y_dedup[te_idx][te_kept]
        orig_test = orig_dedup[te_idx][te_kept]
        src_test = src_dedup[te_idx][te_kept]

        if len(X_unknown) > 0:
            X_unknown_proc, unk_kept, _ = train_preprocessor.transform_matrix(X_unknown)
            y_unknown = y_unknown[unk_kept]
            orig_unknown = orig_unknown[unk_kept]
            src_unknown = src_unknown[unk_kept]
        else:
            X_unknown_proc = X_unknown

        # 8. Post-split exact-feature leakage audit gate
        leakage_report: LeakageAuditReport = audit_cross_split_leakage(
            X_train=X_train,
            X_val=X_val,
            X_test=X_test,
            train_indices=tr_idx.tolist(),
            val_indices=va_idx.tolist(),
            test_indices=te_idx.tolist(),
        )
        has_leakage = (
            not leakage_report.is_index_disjoint
            or leakage_report.train_val_feature_duplicates > 0
            or leakage_report.train_test_feature_duplicates > 0
            or leakage_report.val_test_feature_duplicates > 0
        )
        if has_leakage:
            raise RuntimeError(
                f"ReproducibleDatasetPreparer detected cross-split leakage: {leakage_report.to_dict()}"
            )

        host_overlap_report = summarize_split_host_overlap(
            host_dedup[tr_idx][tr_kept].tolist(),
            host_dedup[va_idx][va_kept].tolist(),
            host_dedup[te_idx][te_kept].tolist(),
            y_train=orig_train.tolist(),
            y_val=orig_val.tolist(),
            y_test=orig_test.tolist(),
        )
        if cfg.enforce_host_disjoint and not host_overlap_report["is_host_disjoint"]:
            raise ValueError(
                f"Host-disjoint split required (enforce_host_disjoint=True), but overlapping hosts found: "
                f"train∩val={host_overlap_report['train_val_overlap']}, "
                f"train∩test={host_overlap_report['train_test_overlap']}, "
                f"val∩test={host_overlap_report['val_test_overlap']}."
            )

        # 9. Export split archives + preprocessor + OOD/monitoring artifacts
        tr_path = _save_split_npz(
            out_dir / "train.npz", X_train, y_train, original_labels=orig_train, source_files=src_train
        )
        va_path = _save_split_npz(
            out_dir / "val.npz", X_val, y_val, original_labels=orig_val, source_files=src_val
        )
        te_path = _save_split_npz(
            out_dir / "test.npz", X_test, y_test, original_labels=orig_test, source_files=src_test
        )

        unknown_ood_path: Path | None = None
        if len(X_unknown_proc) > 0:
            unknown_ood_path = _save_split_npz(
                out_dir / "unknown_ood.npz",
                X_unknown_proc,
                y_unknown,
                is_unknown_ood=True,
                original_labels=orig_unknown,
                source_files=src_unknown,
            )

        prep_path = train_preprocessor.save(out_dir / "preprocessor_bundle.json")

        monitor = DataQualityMonitor(config=MonitoringConfig())
        tr_protos = protos_dedup[tr_idx][tr_kept].tolist() if protos_dedup is not None else None
        ref_dist = monitor.fit_reference(X_train, protocols=tr_protos, dataset_source=spec.name)
        ref_path = ref_dist.save(out_dir / "reference_distribution.json")

        ood_artifact = build_ood_reference(
            X_train=X_train,
            labels_train=y_train.tolist() if len(y_train) > 0 else None,
            config=OODConfig(),
            dataset_source=spec.name,
            byte_semantics=spec.byte_semantics,
        )
        ood_path, _ = ood_artifact.save(out_dir)

        def _class_dist(arr: np.ndarray) -> dict[str, int]:
            c = Counter(str(x) for x in arr)
            return {cls_name: int(c.get(cls_name, 0)) for cls_name in CANONICAL_CLASSES}

        missing_by_split = {
            split_name: [cls_name for cls_name in CANONICAL_CLASSES if dist[cls_name] == 0]
            for split_name, dist in (
                ("train", _class_dist(y_train)),
                ("val", _class_dist(y_val)),
                ("test", _class_dist(y_test)),
            )
        }

        feature_compatibility = {
            feat: (
                "unsupported"
                if feat in feat_report.unsupported_features
                else ("reconstructed" if feat in _RECONSTRUCTED_FEATURES else "directly_available")
            )
            for feat in CANONICAL_FEATURE_NAMES
        }

        row_funnel = {
            "raw_rows_ingested": int(raw_rows_ingested),
            "rejected_during_ingestion": int(rejected_during_ingestion),
            "invalid_label_rows_removed": invalid_label_removed,
            "invalid_feature_rows_removed": invalid_feature_rows_removed,
            "unknown_ood_rows_separated": int(len(X_unknown_proc)),
            "supervised_rows_before_dedup": int(len(X_sup)),
            "contradictory_duplicate_groups": int(dedup_stats["contradictory_duplicate_groups"]),
            "contradictory_duplicate_rows_removed": int(dedup_stats["contradictory_duplicate_rows_removed"]),
            "exact_duplicate_rows_removed": int(dedup_stats["exact_duplicate_rows_removed"]),
            "unique_supervised_rows_remaining": int(len(X_dedup)),
            "dropped_embargo_rows": int(len(emb_idx)),
            "split_rows": {
                "train": int(len(X_train)),
                "val": int(len(X_val)),
                "test": int(len(X_test)),
            },
        }

        cfg_path = cfg.save_json(out_dir / "preparation_config.json")
        feature_definition = build_canonical_feature_definition(
            byte_semantics=spec.byte_semantics,
            feature_source=feature_source,
            scaling_strategy=cfg.scaling_strategy,
        )

        manifest = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "preparation_software_version": PREPARATION_SOFTWARE_VERSION,
            "is_synthetic_fixture": is_synthetic_fixture,
            "schema_version": SCHEMA_VERSION,
            "schema_hash": CANONICAL_SCHEMA_HASH,
            "canonical_feature_names": list(CANONICAL_FEATURE_NAMES),
            "canonical_classes": list(CANONICAL_CLASSES),
            "dataset_identity": cfg.dataset_identity,
            "dataset_profile": spec.name,
            "source_files": source_files_meta,
            "row_counts": row_funnel,
            "label_distribution": {
                "train": _class_dist(y_train),
                "val": _class_dist(y_val),
                "test": _class_dist(y_test),
                "unknown_ood_original_labels": dict(Counter(str(x) for x in orig_unknown)),
            },
            "missing_classes_by_split": missing_by_split,
            "deduplication_statistics": dedup_stats,
            "split_strategy": cfg.split_strategy if roles_dedup is None else split_meta["strategy"],
            "host_overlap_report": host_overlap_report,
            "split_configuration": {
                "train_ratio": cfg.train_ratio,
                "val_ratio": cfg.val_ratio,
                "test_ratio": cfg.test_ratio,
                "random_seed": cfg.random_seed,
            },
            "embargo_configuration": {
                "embargo_rows": cfg.embargo_rows,
                "embargo_seconds": cfg.embargo_seconds,
                "strict_embargo": cfg.strict_embargo,
                "applied_embargo_rows": int(len(emb_idx)),
                "affected_strata_count": len(split_meta["affected_strata"]),
            },
            "byte_semantics": spec.byte_semantics,
            "feature_definition": feature_definition,
            "feature_compatibility": feature_compatibility,
            "feature_compatibility_notes": list(spec.notes),
            "warnings": warnings,
        }
        manifest_path = out_dir / "dataset_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        report = {
            "generated_at_utc": manifest["generated_at_utc"],
            "preparation_software_version": PREPARATION_SOFTWARE_VERSION,
            "dataset_identity": cfg.dataset_identity,
            "dataset_profile": spec.name,
            "is_synthetic_fixture": is_synthetic_fixture,
            "real_data_note": (
                "Generated from synthetic fixture inputs; does NOT constitute real CIC-IDS2017 validation."
                if is_synthetic_fixture
                else f"Generated from supplied {feature_source} inputs."
            ),
            "ingestion_report": ing_report_dict,
            "label_report": lbl_report_dict,
            "feature_engineering_report": feat_report.to_dict(),
            "stateless_cleaning_report": clean_report.to_dict(),
            "pre_split_validation": pre_split_val.to_dict(),
            "deduplication_report": dedup_stats,
            "split_report": split_meta,
            "leakage_audit": leakage_report.to_dict(),
            "host_overlap_report": host_overlap_report,
            "preprocessing_reports": {
                "train": tr_prep_report.to_dict(),
                "val": va_prep_report.to_dict(),
                "test": te_prep_report.to_dict(),
            },
            "row_funnel": row_funnel,
            "warnings": warnings,
        }
        report_path = out_dir / "preparation_report.json"
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

        return PreparationArtifacts(
            output_dir=str(out_dir),
            dataset_identity=cfg.dataset_identity,
            dataset_profile=spec.name,
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            byte_semantics=spec.byte_semantics,
            train_npz_path=str(tr_path),
            val_npz_path=str(va_path),
            test_npz_path=str(te_path),
            unknown_ood_npz_path=str(unknown_ood_path) if unknown_ood_path else None,
            manifest_path=str(manifest_path),
            report_path=str(report_path),
            config_path=str(cfg_path),
            preprocessor_path=str(prep_path),
            reference_dist_path=str(ref_path),
            ood_stats_path=str(ood_path),
            split_sizes={"train": int(len(X_train)), "val": int(len(X_val)), "test": int(len(X_test))},
            unknown_ood_count=int(len(X_unknown_proc)),
            row_funnel=row_funnel,
            leakage_audit=leakage_report.to_dict(),
            warnings=warnings,
            host_overlap_report=host_overlap_report,
        )
