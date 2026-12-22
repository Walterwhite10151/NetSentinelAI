"""Dataset registry and column-normalization helpers for NetSentinel AI 2.0."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Sequence

from data_pipeline._schema_bridge import CANONICAL_FEATURE_NAMES

ByteSemantics = Literal["l3_ip_total", "l4_payload_only", "extractor_specific", "unknown"]

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_column_name(name: str) -> str:
    """Normalize a raw CSV column name to canonical lowercase snake_case."""
    cleaned = str(name).replace("\ufeff", "").strip().lower()
    cleaned = cleaned.replace("/", " per ")
    cleaned = _NON_ALNUM_RE.sub("_", cleaned)
    return cleaned.strip("_")


@dataclass(frozen=True)
class DatasetSpec:
    """Authoritative metadata and column mapping for a supported dataset profile."""

    name: str
    display_name: str
    role: Literal["primary_training", "external_validation", "ood_stress_test", "canonical", "pcap_replay"]
    byte_semantics: ByteSemantics
    duration_to_ms: float
    iat_to_ms: float
    has_header_row: bool
    has_ip_and_timestamp: bool
    official_url: str
    license_summary: str
    # Canonical internal field name -> tuple of acceptable normalized CSV column aliases
    column_aliases: dict[str, tuple[str, ...]]
    # Exact canonical features unavailable from this source (never fabricated)
    unsupported_features: tuple[str, ...] = ()
    # Ordered header names for headerless raw CSVs (e.g., UNSW-NB15_1..4.csv)
    default_headers: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)


# Shared CICFlowMeter aliases (covers CIC-IDS2017 & CSE-CIC-IDS2018 naming variations)
_CIC_FIXED_ALIASES: dict[str, tuple[str, ...]] = {
    "flow_id": ("flow_id",),
    "src_ip": ("source_ip", "src_ip"),
    "dst_ip": ("destination_ip", "dst_ip"),
    "src_port": ("source_port", "src_port"),
    "dst_port": ("destination_port", "dst_port"),
    "protocol": ("protocol",),
    "timestamp": ("timestamp",),
    "label": ("label",),
    "flow_duration": ("flow_duration",),
    "total_fwd_packets": ("total_fwd_packets", "tot_fwd_pkts", "total_fwd_pkt"),
    "total_bwd_packets": ("total_backward_packets", "tot_bwd_pkts", "total_bwd_packets", "total_bwd_pkt"),
    "total_fwd_bytes": ("total_length_of_fwd_packets", "totlen_fwd_pkts", "total_len_fwd_packets"),
    "total_bwd_bytes": ("total_length_of_bwd_packets", "totlen_bwd_pkts", "total_len_bwd_packets"),
    "fwd_packet_len_mean": ("fwd_packet_length_mean", "fwd_pkt_len_mean"),
    "fwd_packet_len_std": ("fwd_packet_length_std", "fwd_pkt_len_std"),
    "bwd_packet_len_mean": ("bwd_packet_length_mean", "bwd_pkt_len_mean"),
    "bwd_packet_len_std": ("bwd_packet_length_std", "bwd_pkt_len_std"),
    "packet_len_min": ("min_packet_length", "pkt_len_min", "packet_length_min"),
    "packet_len_max": ("max_packet_length", "pkt_len_max", "packet_length_max"),
    "flow_iat_mean": ("flow_iat_mean",),
    "flow_iat_std": ("flow_iat_std",),
    "fwd_iat_mean": ("fwd_iat_mean",),
    "bwd_iat_mean": ("bwd_iat_mean",),
    "syn_flag_count": ("syn_flag_count", "syn_flag_cnt"),
    "ack_flag_count": ("ack_flag_count", "ack_flag_cnt"),
    "fin_flag_count": ("fin_flag_count", "fin_flag_cnt"),
    "rst_flag_count": ("rst_flag_count", "rst_flag_cnt"),
    "psh_flag_count": ("psh_flag_count", "psh_flag_cnt"),
}

_UNSW_RAW_HEADERS: tuple[str, ...] = (
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes",
    "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload", "Spkts", "Dpkts",
    "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
    "Sjit", "Djit", "Stime", "Ltime", "Sintpkt", "Dintpkt", "tcprtt", "synack", "ackdat",
    "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd",
    "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "label",
)

_UNSW_ALIASES: dict[str, tuple[str, ...]] = {
    "src_ip": ("srcip", "src_ip"),
    "dst_ip": ("dstip", "dst_ip"),
    "src_port": ("sport", "src_port"),
    "dst_port": ("dsport", "dst_port"),
    "protocol": ("proto", "protocol"),
    "timestamp": ("stime", "timestamp"),
    "label": ("attack_cat", "label"),
    "flow_duration": ("dur",),
    "total_fwd_packets": ("spkts",),
    "total_bwd_packets": ("dpkts",),
    "total_fwd_bytes": ("sbytes",),
    "total_bwd_bytes": ("dbytes",),
    "fwd_packet_len_mean": ("smean", "smeansz"),
    "bwd_packet_len_mean": ("dmean", "dmeansz"),
    "fwd_iat_mean": ("sinpkt", "sintpkt"),
    "bwd_iat_mean": ("dinpkt", "dintpkt"),
}

_UNSW_UNSUPPORTED: tuple[str, ...] = (
    "fwd_packet_len_std",
    "bwd_packet_len_std",
    "packet_len_min",
    "packet_len_max",
    "flow_iat_mean_ms",
    "flow_iat_std_ms",
    "syn_flag_ratio",
    "ack_flag_ratio",
    "fin_flag_ratio",
    "rst_flag_ratio",
    "psh_flag_ratio",
)

_CANONICAL_ALIASES: dict[str, tuple[str, ...]] = {
    name: (name,) for name in CANONICAL_FEATURE_NAMES
}
_CANONICAL_ALIASES.update(
    {
        "flow_id": ("flow_id",),
        "src_ip": ("src_ip",),
        "dst_ip": ("dst_ip",),
        "src_port": ("src_port",),
        "dst_port": ("dst_port",),
        "protocol": ("protocol",),
        "timestamp": ("timestamp_utc", "timestamp"),
        "label": ("label", "original_label", "attack_category"),
        "host_scope": ("host_scope",),
    }
)


DATASET_REGISTRY: dict[str, DatasetSpec] = {
    "cic_ids2017_traffic_labelling": DatasetSpec(
        name="cic_ids2017_traffic_labelling",
        display_name="CIC-IDS2017 (GeneratedLabelledFlows / TrafficLabelling CSV)",
        role="primary_training",
        byte_semantics="l4_payload_only",
        duration_to_ms=1e-3,  # microseconds -> milliseconds
        iat_to_ms=1e-3,       # microseconds -> milliseconds
        has_header_row=True,
        has_ip_and_timestamp=True,
        official_url="https://www.unb.ca/cic/datasets/ids-2017.html",
        license_summary="Academic/non-commercial research with citation (Sharafaldin et al., ICISSP 2018).",
        column_aliases=_CIC_FIXED_ALIASES,
        unsupported_features=(),
        notes=(
            "Byte-length features in CICFlowMeter CSVs reflect L4 payload bytes, NOT L3 IP-layer total bytes.",
            "CICFlowMeter 'Down/Up Ratio' is an integer packet ratio and is IGNORED; down_up_ratio is recomputed from byte totals.",
            "Retains Source IP, Destination Port, and Timestamp so src_unique_dst_ports_window (60s) can be reconstructed.",
            "Web Attack labels in original files contain cp1252 en-dash bytes; handled by encoding fallback and label normalization.",
        ),
    ),
    "cic_ids2017_ml_csv": DatasetSpec(
        name="cic_ids2017_ml_csv",
        display_name="CIC-IDS2017 (MachineLearningCSV — anonymized, no IPs/timestamps)",
        role="primary_training",
        byte_semantics="l4_payload_only",
        duration_to_ms=1e-3,
        iat_to_ms=1e-3,
        has_header_row=True,
        has_ip_and_timestamp=False,
        official_url="https://www.unb.ca/cic/datasets/ids-2017.html",
        license_summary="Academic/non-commercial research with citation (Sharafaldin et al., ICISSP 2018).",
        column_aliases=_CIC_FIXED_ALIASES,
        unsupported_features=("src_unique_dst_ports_window",),
        notes=(
            "Anonymized split omits Source IP and Timestamp; src_unique_dst_ports_window cannot be reconstructed.",
            "Byte-length features reflect L4 payload bytes, NOT L3 IP-layer total bytes.",
            "Prefer TrafficLabelling CSVs or raw PCAP replay for full 28-feature parity.",
        ),
    ),
    "cse_cic_ids2018_csv": DatasetSpec(
        name="cse_cic_ids2018_csv",
        display_name="CSE-CIC-IDS2018 (CICFlowMeter-V3 CSV)",
        role="external_validation",
        byte_semantics="l4_payload_only",
        duration_to_ms=1e-3,
        iat_to_ms=1e-3,
        has_header_row=True,
        has_ip_and_timestamp=False,
        official_url="https://www.unb.ca/cic/datasets/ids-2018.html",
        license_summary="Academic/non-commercial research via UNB/AWS Open Data (s3://cse-cic-ids2018/).",
        column_aliases=_CIC_FIXED_ALIASES,
        unsupported_features=("src_unique_dst_ports_window",),
        notes=(
            "Most processed ML CSVs omit Src IP/Dst IP; src_unique_dst_ports_window is unsupported unless IPs are present (e.g., Thuesday-20-02-2018).",
            "Contains repeated header rows mid-file (Label == 'Label'); automatically flagged and excluded during ingestion.",
            "PORT_SCAN is generally absent as a distinct label in standard 2018 CSV splits.",
        ),
    ),
    "unsw_nb15_raw_csv": DatasetSpec(
        name="unsw_nb15_raw_csv",
        display_name="UNSW-NB15 (Raw 4-file CSVs, headerless)",
        role="ood_stress_test",
        byte_semantics="extractor_specific",
        duration_to_ms=1e3,   # seconds -> milliseconds
        iat_to_ms=1.0,        # already milliseconds
        has_header_row=False,
        has_ip_and_timestamp=True,
        official_url="https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        license_summary="Academic/non-commercial research (CC BY-NC-SA 4.0 on common mirrors; Moustafa & Slay, 2015).",
        column_aliases=_UNSW_ALIASES,
        unsupported_features=_UNSW_UNSUPPORTED,
        default_headers=_UNSW_RAW_HEADERS,
        notes=(
            "Missing 11 canonical features (TCP flag ratios, packet std/min/max, flow_iat_mean/std); not suitable for full supervised training parity.",
            "Best used via PCAP replay or as an out-of-taxonomy OOD stress test.",
        ),
    ),
    "unsw_nb15_split_csv": DatasetSpec(
        name="unsw_nb15_split_csv",
        display_name="UNSW-NB15 (Pre-split train/test CSVs)",
        role="ood_stress_test",
        byte_semantics="extractor_specific",
        duration_to_ms=1e3,
        iat_to_ms=1.0,
        has_header_row=True,
        has_ip_and_timestamp=False,
        official_url="https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        license_summary="Academic/non-commercial research (CC BY-NC-SA 4.0 on common mirrors; Moustafa & Slay, 2015).",
        column_aliases=_UNSW_ALIASES,
        unsupported_features=_UNSW_UNSUPPORTED + ("src_unique_dst_ports_window",),
        notes=(
            "Pre-split files omit IP addresses and timestamps, and lack 12 canonical features (11 flow features + src_unique_dst_ports_window).",
            "Recommended only for exploratory/OOD documentation; never merge with CIC CSVs.",
        ),
    ),
    "canonical_csv": DatasetSpec(
        name="canonical_csv",
        display_name="NetSentinel AI 2.0 Canonical 28-Feature CSV",
        role="canonical",
        byte_semantics="l3_ip_total",
        duration_to_ms=1.0,
        iat_to_ms=1.0,
        has_header_row=True,
        has_ip_and_timestamp=True,
        official_url="internal://netsentinel-ai-2.0/FEATURE_SCHEMA.md",
        license_summary="Internal project canonical schema v2.0.0.",
        column_aliases=_CANONICAL_ALIASES,
        unsupported_features=(),
        notes=(
            "Already matches CANONICAL_FEATURE_NAMES in detection/schema.py (IP-layer bytes, ms units, byte down_up_ratio).",
        ),
    ),
    "pcap_replay": DatasetSpec(
        name="pcap_replay",
        display_name="Raw PCAP Replay via agent.flow_aggregator.FlowAggregator",
        role="primary_training",
        byte_semantics="l3_ip_total",
        duration_to_ms=1.0,
        iat_to_ms=1.0,
        has_header_row=True,
        has_ip_and_timestamp=True,
        official_url="internal://netsentinel-ai-2.0/agent/flow_aggregator.py",
        license_summary="Inherits source PCAP dataset license.",
        column_aliases=_CANONICAL_ALIASES,
        unsupported_features=(),
        notes=(
            "Exact feature parity with live packet capture (L3 IP-layer total bytes, ddof=0 std, 60s rolling WindowAggregator).",
        ),
    ),
}


def resolve_dataset_spec(name: str) -> DatasetSpec:
    """Resolve a dataset profile name to its DatasetSpec."""
    key = name.strip().lower()
    if key not in DATASET_REGISTRY:
        available = sorted(DATASET_REGISTRY.keys())
        raise ValueError(f"Unknown dataset profile '{name}'. Available profiles: {available}")
    return DATASET_REGISTRY[key]


def detect_dataset_profile(columns: Sequence[str]) -> str | None:
    """Infer the most likely dataset profile from raw CSV column headers."""
    norm_cols = {normalize_column_name(c) for c in columns}

    # Exact canonical schema check first
    if all(feat in norm_cols for feat in CANONICAL_FEATURE_NAMES):
        return "canonical_csv"

    # CICFlowMeter signature
    cic_markers = {"flow_duration", "total_fwd_packets", "tot_fwd_pkts", "flow_iat_mean", "syn_flag_count", "syn_flag_cnt"}
    if len(norm_cols & cic_markers) >= 3:
        has_src_ip = bool(norm_cols & {"source_ip", "src_ip"})
        has_ts = "timestamp" in norm_cols
        if has_src_ip and has_ts:
            return "cic_ids2017_traffic_labelling"
        if "tot_fwd_pkts" in norm_cols or "totlen_fwd_pkts" in norm_cols:
            return "cse_cic_ids2018_csv"
        return "cic_ids2017_ml_csv"

    # UNSW-NB15 signature
    unsw_markers = {"spkts", "dpkts", "sbytes", "dbytes", "dur"}
    if len(norm_cols & unsw_markers) >= 4:
        if {"srcip", "stime"}.issubset(norm_cols):
            return "unsw_nb15_raw_csv"
        return "unsw_nb15_split_csv"

    return None


def map_columns_to_canonical_raw(
    columns: Sequence[str],
    spec: DatasetSpec,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Map raw CSV headers to internal field names defined in ``spec.column_aliases``.

    Returns:
        (rename_map {raw_col: internal_name}, missing_internal_fields, unexpected_raw_cols)
    """
    alias_to_internal: dict[str, str] = {}
    for internal_name, aliases in spec.column_aliases.items():
        for alias in aliases:
            alias_to_internal[normalize_column_name(alias)] = internal_name

    rename_map: dict[str, str] = {}
    matched_internal: set[str] = set()
    unexpected_cols: list[str] = []

    for raw_col in columns:
        norm = normalize_column_name(raw_col)
        internal = alias_to_internal.get(norm)
        if internal is not None and internal not in matched_internal:
            rename_map[raw_col] = internal
            matched_internal.add(internal)
        elif internal is None:
            unexpected_cols.append(raw_col)

    missing_internal = [
        name for name in spec.column_aliases.keys() if name not in matched_internal
    ]
    return rename_map, missing_internal, unexpected_cols
