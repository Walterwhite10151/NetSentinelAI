"""Deterministic feature engineering matching NetSentinel AI 2.0 schema & collector."""

from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import FeatureEngineeringConfig
from data_pipeline.dataset_registry import DatasetSpec, resolve_dataset_spec
from data_pipeline._schema_bridge import (
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    FlowMetadata,
    RawNetworkFlow,
    SCHEMA_VERSION,
)

_EPOCH_UTC = pd.Timestamp("1970-01-01T00:00:00Z")


def timestamps_to_epoch_seconds(timestamps: Any) -> np.ndarray:
    """Convert timestamps to a writable float64 array of UTC epoch seconds.

    Compatible with Pandas 2.x (ns) and Pandas 3.x (s/ms/us/ns + Copy-on-Write
    read-only arrays). Missing/invalid timestamps (NaT/None) are preserved as NaN.
    """
    if isinstance(timestamps, pd.Series):
        series = timestamps
    else:
        series = pd.Series(list(timestamps))

    if series.empty:
        return np.empty(0, dtype=np.float64)

    ts_parsed = pd.to_datetime(series, utc=True, errors="coerce")
    # Subtracting UTC epoch + total_seconds() is unit-agnostic across s/ms/us/ns.
    sec = (ts_parsed - _EPOCH_UTC).dt.total_seconds().to_numpy(dtype=np.float64, copy=True)
    na_mask = ts_parsed.isna().to_numpy(dtype=bool)
    if np.any(na_mask):
        sec = np.where(na_mask, np.nan, sec)
    return np.ascontiguousarray(sec, dtype=np.float64)


@dataclass(frozen=True)
class FeatureEngineeringReport:
    """Diagnostics for RawNetworkFlow or dataset-to-canonical conversion."""

    source_type: str
    byte_semantics: str
    schema_version: str
    schema_hash: str
    total_rows: int
    supported_features: list[str]
    unsupported_features: list[str]
    window_feature_status: str
    recomputed_features: list[str]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type,
            "byte_semantics": self.byte_semantics,
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "total_rows": self.total_rows,
            "supported_features": list(self.supported_features),
            "unsupported_features": list(self.unsupported_features),
            "window_feature_status": self.window_feature_status,
            "recomputed_features": list(self.recomputed_features),
            "warnings": list(self.warnings),
        }


def dst_port_to_bucket(port: int | float) -> float:
    """Map destination port to canonical bucket: 0=well-known, 1=registered, 2=ephemeral."""
    if port is None or (isinstance(port, float) and not math.isfinite(port)):
        return float("nan")
    p = int(port)
    if p < 0 or p > 65_535:
        return float("nan")
    if p <= 1023:
        return 0.0
    if p <= 49_151:
        return 1.0
    return 2.0


def normalize_protocol_name(raw_proto: Any) -> str:
    """Normalize numeric IANA protocol IDs or text names to TCP/UDP/ICMP/OTHER."""
    if raw_proto is None or (isinstance(raw_proto, float) and not math.isfinite(raw_proto)):
        return "OTHER"
    s = str(raw_proto).strip().upper()
    if s in ("TCP", "6", "6.0"):
        return "TCP"
    if s in ("UDP", "17", "17.0"):
        return "UDP"
    if s in ("ICMP", "ICMPV6", "ICMP6", "1", "1.0", "58", "58.0"):
        return "ICMP"
    return "OTHER"


def protocol_to_flags(protocol: Any) -> tuple[float, float, float]:
    """Return mutually exclusive (is_tcp, is_udp, is_icmp) binary indicators."""
    norm = normalize_protocol_name(protocol)
    if norm == "TCP":
        return 1.0, 0.0, 0.0
    if norm == "UDP":
        return 0.0, 1.0, 0.0
    if norm == "ICMP":
        return 0.0, 0.0, 1.0
    return 0.0, 0.0, 0.0


def compute_down_up_byte_ratio(
    total_fwd_bytes: float,
    total_bwd_bytes: float,
    cap: float = 1000.0,
) -> float:
    """Canonical byte ratio: total_bwd_bytes / max(total_fwd_bytes, 1.0), clipped to [0, cap]."""
    if not (math.isfinite(total_fwd_bytes) and math.isfinite(total_bwd_bytes)):
        return float("nan")
    ratio = total_bwd_bytes / max(total_fwd_bytes, 1.0)
    return float(min(cap, max(0.0, ratio)))


def compute_rates(
    total_fwd_packets: float,
    total_bwd_packets: float,
    total_fwd_bytes: float,
    total_bwd_bytes: float,
    flow_duration_ms: float,
    duration_floor_sec: float = 1e-3,
) -> tuple[float, float]:
    """Compute (flow_bytes_per_sec, flow_packets_per_sec) with canonical 1ms floor."""
    if not all(
        math.isfinite(v)
        for v in (total_fwd_packets, total_bwd_packets, total_fwd_bytes, total_bwd_bytes, flow_duration_ms)
    ):
        return float("nan"), float("nan")
    dur_s = max(flow_duration_ms / 1000.0, duration_floor_sec)
    bps = (total_fwd_bytes + total_bwd_bytes) / dur_s
    pps = (total_fwd_packets + total_bwd_packets) / dur_s
    return float(bps), float(pps)


class RollingDstPortWindow:
    """Deterministic sliding-window tracker matching agent.window_aggregator.WindowAggregator.

    Tracks distinct destination ports contacted by each ``src_ip`` over a rolling
    window (default 60.0s), updated ONLY on forward TCP/UDP flows.
    """

    def __init__(
        self,
        window_seconds: float = 60.0,
        max_tracked_sources: int = 50_000,
        max_ports_per_source: int = 65_535,
    ) -> None:
        if window_seconds <= 0.0:
            raise ValueError("window_seconds must be > 0.")
        self.window_seconds = float(window_seconds)
        self.max_tracked_sources = int(max_tracked_sources)
        self.max_ports_per_source = int(max_ports_per_source)
        self._sources: OrderedDict[str, OrderedDict[int, float]] = OrderedDict()

    def record_and_count(
        self,
        src_ip: str,
        dst_port: int,
        timestamp_sec: float,
        protocol: str,
    ) -> int:
        """Record a forward flow if TCP/UDP and return rolling unique dst_port count in [1, 65535]."""
        if not src_ip or not math.isfinite(timestamp_sec):
            return 1
        norm_proto = normalize_protocol_name(protocol)
        cutoff = timestamp_sec - self.window_seconds

        state = self._sources.get(src_ip)
        if state is None:
            if norm_proto not in ("TCP", "UDP"):
                return 1
            while len(self._sources) >= self.max_tracked_sources:
                self._sources.popitem(last=False)
            state = OrderedDict()
            self._sources[src_ip] = state
        else:
            self._sources.move_to_end(src_ip)

        if norm_proto in ("TCP", "UDP") and 0 <= dst_port <= 65_535:
            state[dst_port] = timestamp_sec
            state.move_to_end(dst_port)
            while len(state) > self.max_ports_per_source:
                state.popitem(last=False)

        # Evict expired ports (timestamps are monotonic when sorted)
        while state:
            oldest_port, oldest_ts = next(iter(state.items()))
            if oldest_ts < cutoff:
                state.pop(oldest_port)
            else:
                break

        if not state:
            self._sources.pop(src_ip, None)
            return 1
        return max(1, min(65_535, len(state)))


def raw_flow_to_canonical_dict(
    flow: RawNetworkFlow,
    config: FeatureEngineeringConfig | None = None,
) -> dict[str, float]:
    """Deterministically convert a single RawNetworkFlow into canonical 28-feature dict."""
    cfg = config or FeatureEngineeringConfig()
    dur_ms = float(flow.flow_duration_ms)
    fwd_p = float(flow.total_fwd_packets)
    bwd_p = float(flow.total_bwd_packets)
    fwd_b = float(flow.total_fwd_bytes)
    bwd_b = float(flow.total_bwd_bytes)
    total_p = fwd_p + bwd_p

    bps, pps = compute_rates(fwd_p, bwd_p, fwd_b, bwd_b, dur_ms, duration_floor_sec=cfg.duration_floor_sec)
    down_up = compute_down_up_byte_ratio(fwd_b, bwd_b, cap=cfg.down_up_ratio_cap)
    is_tcp, is_udp, is_icmp = protocol_to_flags(flow.protocol)

    denom = max(total_p, 1.0)
    if is_tcp == 1.0:
        syn_r = float(flow.syn_count) / denom
        ack_r = float(flow.ack_count) / denom
        fin_r = float(flow.fin_count) / denom
        rst_r = float(flow.rst_count) / denom
        psh_r = float(flow.psh_count) / denom
    else:
        syn_r = ack_r = fin_r = rst_r = psh_r = 0.0

    return {
        "flow_duration_ms": dur_ms,
        "total_fwd_packets": fwd_p,
        "total_bwd_packets": bwd_p,
        "total_fwd_bytes": fwd_b,
        "total_bwd_bytes": bwd_b,
        "flow_bytes_per_sec": bps,
        "flow_packets_per_sec": pps,
        "fwd_packet_len_mean": float(flow.fwd_pkt_len_mean),
        "fwd_packet_len_std": float(flow.fwd_pkt_len_std),
        "bwd_packet_len_mean": float(flow.bwd_pkt_len_mean),
        "bwd_packet_len_std": float(flow.bwd_pkt_len_std),
        "packet_len_min": float(flow.pkt_len_min),
        "packet_len_max": float(flow.pkt_len_max),
        "flow_iat_mean_ms": float(flow.flow_iat_mean_ms),
        "flow_iat_std_ms": float(flow.flow_iat_std_ms),
        "fwd_iat_mean_ms": float(flow.fwd_iat_mean_ms),
        "bwd_iat_mean_ms": float(flow.bwd_iat_mean_ms),
        "syn_flag_ratio": syn_r,
        "ack_flag_ratio": ack_r,
        "fin_flag_ratio": fin_r,
        "rst_flag_ratio": rst_r,
        "psh_flag_ratio": psh_r,
        "down_up_ratio": down_up,
        "dst_port_bucket": dst_port_to_bucket(flow.dst_port),
        "is_tcp": is_tcp,
        "is_udp": is_udp,
        "is_icmp": is_icmp,
        "src_unique_dst_ports_window": float(flow.src_unique_dst_ports_window),
    }


class FeatureEngineer:
    """Deterministic converter from RawNetworkFlow or dataset CSV records to canonical features."""

    def __init__(self, config: FeatureEngineeringConfig | None = None) -> None:
        self.config = config or FeatureEngineeringConfig()

    def transform_raw_flows(
        self,
        flows: Sequence[RawNetworkFlow],
        default_host_scope: str = "global",
    ) -> tuple[np.ndarray, list[FlowMetadata], FeatureEngineeringReport]:
        """Convert a sequence of RawNetworkFlow objects into a canonical float64 matrix + metadata."""
        n = len(flows)
        n_feat = len(CANONICAL_FEATURE_NAMES)
        matrix = np.empty((n, n_feat), dtype=np.float64)
        records: list[FlowMetadata] = []
        warnings: list[str] = []

        for i, flow in enumerate(flows):
            feat_dict = raw_flow_to_canonical_dict(flow, config=self.config)
            for j, name in enumerate(CANONICAL_FEATURE_NAMES):
                matrix[i, j] = feat_dict[name]
            is_unverified_flow = flow.identity_status in (
                "unverified_midstream",
                "unverified_stateless",
                "ambiguous_simultaneous_syn",
                "configured_unverified_endpoint",
                "verified_syn_no_mac",
                "verified_synack_no_mac",
                "verified_udp_client_no_mac",
            )
            trusted_mac = (
                flow.verified_mac
                if flow.verified_mac is not None
                else (flow.src_mac if flow.identity_status == "unspecified" and flow.src_mac else None)
            )
            if not is_unverified_flow and flow.device_id and flow.device_id.strip():
                scope = f"device:{flow.device_id.strip()}"
            elif not is_unverified_flow and trusted_mac and trusted_mac.strip():
                scope = f"mac:{trusted_mac.strip().lower()}"
            elif flow.interface_name and flow.interface_name.strip():
                scope = flow.interface_name.strip()
            else:
                scope = default_host_scope
            records.append(
                FlowMetadata(
                    flow_id=flow.flow_id,
                    timestamp_utc=flow.timestamp_utc,
                    src_ip=flow.src_ip,
                    dst_ip=flow.dst_ip,
                    src_port=flow.src_port,
                    dst_port=flow.dst_port,
                    protocol=flow.protocol,
                    host_scope=scope,
                    interface_name=flow.interface_name or "default",
                    device_id=flow.device_id,
                    src_mac=flow.src_mac,
                    dst_mac=flow.dst_mac,
                    verified_mac=trusted_mac if not is_unverified_flow else None,
                    identity_status=flow.identity_status,
                )
            )

        report = FeatureEngineeringReport(
            source_type="RawNetworkFlow",
            byte_semantics="l3_ip_total",
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            total_rows=n,
            supported_features=list(CANONICAL_FEATURE_NAMES),
            unsupported_features=[],
            window_feature_status="live_window_provided",
            recomputed_features=["flow_bytes_per_sec", "flow_packets_per_sec", "down_up_ratio"],
            warnings=warnings,
        )
        return matrix, records, report

    def transform_dataset_frame(
        self,
        df: pd.DataFrame,
        dataset_spec: DatasetSpec | str,
    ) -> tuple[pd.DataFrame, FeatureEngineeringReport]:
        """Convert an ingested dataset DataFrame into canonical 28-feature order without fabricating missing columns."""
        spec = resolve_dataset_spec(dataset_spec) if isinstance(dataset_spec, str) else dataset_spec
        n = len(df)
        warnings: list[str] = []

        if spec.byte_semantics != "l3_ip_total":
            warnings.append(
                f"Dataset '{spec.name}' uses byte_semantics='{spec.byte_semantics}' rather than "
                "'l3_ip_total'. Do NOT mix with live/PCAP-derived features in the same training matrix."
            )

        if n == 0:
            empty_df = pd.DataFrame(columns=list(CANONICAL_FEATURE_NAMES))
            return empty_df, FeatureEngineeringReport(
                source_type=spec.name,
                byte_semantics=spec.byte_semantics,
                schema_version=SCHEMA_VERSION,
                schema_hash=CANONICAL_SCHEMA_HASH,
                total_rows=0,
                supported_features=[f for f in CANONICAL_FEATURE_NAMES if f not in spec.unsupported_features],
                unsupported_features=list(spec.unsupported_features),
                window_feature_status="empty_input",
                recomputed_features=[],
                warnings=warnings,
            )

        out_data: dict[str, np.ndarray] = {}
        recomputed: list[str] = []
        unsupported: list[str] = list(spec.unsupported_features)

        def _num(col: str) -> np.ndarray | None:
            if col not in df.columns:
                return None
            return pd.to_numeric(df[col], errors="coerce").to_numpy(dtype=np.float64)

        # If input is already canonical CSV, copy canonical columns directly and still enforce recompute where possible
        if spec.name in ("canonical_csv", "pcap_replay"):
            for feat in CANONICAL_FEATURE_NAMES:
                arr = _num(feat)
                if arr is not None:
                    out_data[feat] = arr
                else:
                    out_data[feat] = np.full(n, np.nan, dtype=np.float64)
                    if feat not in unsupported:
                        unsupported.append(feat)
            result_df = pd.DataFrame(out_data)
            for meta_col in ("flow_id", "timestamp_utc", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "original_label", "source_file"):
                if meta_col in df.columns:
                    result_df[meta_col] = df[meta_col].to_numpy()
            window_status = "provided_in_canonical" if "src_unique_dst_ports_window" not in unsupported else "unsupported"
            return result_df, FeatureEngineeringReport(
                source_type=spec.name,
                byte_semantics=spec.byte_semantics,
                schema_version=SCHEMA_VERSION,
                schema_hash=CANONICAL_SCHEMA_HASH,
                total_rows=n,
                supported_features=[f for f in CANONICAL_FEATURE_NAMES if f not in unsupported],
                unsupported_features=unsupported,
                window_feature_status=window_status,
                recomputed_features=[],
                warnings=warnings,
            )

        # Non-canonical dataset transformation (CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15)
        dur_raw = _num("flow_duration")
        dur_ms = dur_raw * spec.duration_to_ms if dur_raw is not None else np.full(n, np.nan)
        out_data["flow_duration_ms"] = dur_ms

        fwd_p = _num("total_fwd_packets")
        bwd_p = _num("total_bwd_packets")
        fwd_b = _num("total_fwd_bytes")
        bwd_b = _num("total_bwd_bytes")
        out_data["total_fwd_packets"] = fwd_p if fwd_p is not None else np.full(n, np.nan)
        out_data["total_bwd_packets"] = bwd_p if bwd_p is not None else np.full(n, np.nan)
        out_data["total_fwd_bytes"] = fwd_b if fwd_b is not None else np.full(n, np.nan)
        out_data["total_bwd_bytes"] = bwd_b if bwd_b is not None else np.full(n, np.nan)

        # Recompute rates with exact canonical floor (never trust CICFlowMeter Flow Bytes/s!)
        if all(arr is not None for arr in (fwd_p, bwd_p, fwd_b, bwd_b, dur_raw)):
            dur_s = np.maximum(dur_ms / 1000.0, self.config.duration_floor_sec)
            out_data["flow_bytes_per_sec"] = (fwd_b + bwd_b) / dur_s
            out_data["flow_packets_per_sec"] = (fwd_p + bwd_p) / dur_s
            recomputed.extend(["flow_bytes_per_sec", "flow_packets_per_sec"])
        else:
            out_data["flow_bytes_per_sec"] = np.full(n, np.nan)
            out_data["flow_packets_per_sec"] = np.full(n, np.nan)

        # Packet-length statistics (direct unit-compatible mapping; missing -> NaN, NEVER fabricated)
        for feat in (
            "fwd_packet_len_mean",
            "fwd_packet_len_std",
            "bwd_packet_len_mean",
            "bwd_packet_len_std",
            "packet_len_min",
            "packet_len_max",
        ):
            arr = _num(feat)
            if arr is not None:
                out_data[feat] = arr
            else:
                out_data[feat] = np.full(n, np.nan)
                if feat not in unsupported:
                    unsupported.append(feat)

        # IAT statistics (explicit unit conversion to ms)
        for src_col, dst_col in (
            ("flow_iat_mean", "flow_iat_mean_ms"),
            ("flow_iat_std", "flow_iat_std_ms"),
            ("fwd_iat_mean", "fwd_iat_mean_ms"),
            ("bwd_iat_mean", "bwd_iat_mean_ms"),
        ):
            arr = _num(src_col)
            if arr is not None:
                out_data[dst_col] = arr * spec.iat_to_ms
            else:
                out_data[dst_col] = np.full(n, np.nan)
                if dst_col not in unsupported:
                    unsupported.append(dst_col)

        # Protocol normalization
        if "protocol" in df.columns:
            norm_protos = [normalize_protocol_name(p) for p in df["protocol"].tolist()]
        else:
            norm_protos = ["OTHER"] * n
            warnings.append("Protocol column missing; protocol indicator flags set to OTHER (0, 0, 0).")

        is_tcp_arr = np.fromiter((1.0 if p == "TCP" else 0.0 for p in norm_protos), dtype=np.float64, count=n)
        is_udp_arr = np.fromiter((1.0 if p == "UDP" else 0.0 for p in norm_protos), dtype=np.float64, count=n)
        is_icmp_arr = np.fromiter((1.0 if p == "ICMP" else 0.0 for p in norm_protos), dtype=np.float64, count=n)
        out_data["is_tcp"] = is_tcp_arr
        out_data["is_udp"] = is_udp_arr
        out_data["is_icmp"] = is_icmp_arr

        # TCP flag ratios (count / max(total_packets, 1); 0.0 for non-TCP)
        total_p = (fwd_p + bwd_p) if (fwd_p is not None and bwd_p is not None) else None
        denom = np.maximum(total_p, 1.0) if total_p is not None else None
        for cnt_col, ratio_col in (
            ("syn_flag_count", "syn_flag_ratio"),
            ("ack_flag_count", "ack_flag_ratio"),
            ("fin_flag_count", "fin_flag_ratio"),
            ("rst_flag_count", "rst_flag_ratio"),
            ("psh_flag_count", "psh_flag_ratio"),
        ):
            cnt_arr = _num(cnt_col)
            if cnt_arr is not None and denom is not None:
                ratio = np.where(is_tcp_arr == 1.0, cnt_arr / denom, 0.0)
                out_data[ratio_col] = ratio
                recomputed.append(ratio_col)
            else:
                out_data[ratio_col] = np.full(n, np.nan)
                if ratio_col not in unsupported:
                    unsupported.append(ratio_col)

        # ALWAYS recompute down_up_ratio from byte totals (ignore CIC integer packet ratio!)
        if fwd_b is not None and bwd_b is not None:
            out_data["down_up_ratio"] = np.clip(
                bwd_b / np.maximum(fwd_b, 1.0),
                0.0,
                self.config.down_up_ratio_cap,
            )
            recomputed.append("down_up_ratio")
        else:
            out_data["down_up_ratio"] = np.full(n, np.nan)

        # Destination port bucket
        dst_port_arr = _num("dst_port")
        if dst_port_arr is not None:
            out_data["dst_port_bucket"] = np.fromiter(
                (dst_port_to_bucket(p) for p in dst_port_arr),
                dtype=np.float64,
                count=n,
            )
        else:
            out_data["dst_port_bucket"] = np.full(n, np.nan)
            if "dst_port_bucket" not in unsupported:
                unsupported.append("dst_port_bucket")

        # Feature 28: src_unique_dst_ports_window (reconstruct ONLY if src_ip + dst_port + timestamp exist!)
        ts_col = "timestamp_utc" if "timestamp_utc" in df.columns else ("timestamp" if "timestamp" in df.columns else None)
        ts_sec = timestamps_to_epoch_seconds(df[ts_col]) if ts_col is not None else np.full(n, np.nan, dtype=np.float64)
        src_ips = (
            [str(v).strip() for v in df["src_ip"].fillna("").tolist()]
            if "src_ip" in df.columns
            else [""] * n
        )
        valid_window_mask = np.zeros(n, dtype=bool)
        if "src_ip" in df.columns and dst_port_arr is not None and ts_col is not None:
            for idx in range(n):
                p_val = float(dst_port_arr[idx])
                valid_window_mask[idx] = (
                    bool(src_ips[idx])
                    and math.isfinite(ts_sec[idx])
                    and math.isfinite(p_val)
                    and 0.0 <= p_val <= 65_535.0
                )
        valid_window_count = int(np.sum(valid_window_mask))

        if valid_window_count > 0:
            # Stable chronological ordering ensures deterministic sliding-window semantics
            if self.config.sort_by_timestamp_for_window:
                order = np.argsort(np.where(np.isnan(ts_sec), np.inf, ts_sec), kind="mergesort")
            else:
                order = np.arange(n, dtype=np.int64)

            window = RollingDstPortWindow(
                window_seconds=self.config.window_seconds,
                max_tracked_sources=self.config.max_tracked_sources,
                max_ports_per_source=self.config.max_ports_per_source,
            )
            win_counts = np.full(n, np.nan, dtype=np.float64)
            for idx in order:
                if not valid_window_mask[idx]:
                    win_counts[idx] = np.nan
                else:
                    win_counts[idx] = float(
                        window.record_and_count(
                            src_ip=src_ips[idx],
                            dst_port=int(dst_port_arr[idx]),  # type: ignore[index]
                            timestamp_sec=float(ts_sec[idx]),
                            protocol=norm_protos[idx],
                        )
                    )
            out_data["src_unique_dst_ports_window"] = win_counts
            recomputed.append("src_unique_dst_ports_window")
            window_status = "reconstructed_from_timestamped_flows"
            if valid_window_count < n:
                missing_w = n - valid_window_count
                warnings.append(
                    f"src_unique_dst_ports_window left as NaN for {missing_w}/{n} rows missing src_ip, dst_port, or timestamp."
                )
            if "src_unique_dst_ports_window" in unsupported:
                unsupported.remove("src_unique_dst_ports_window")
        else:
            if "src_unique_dst_ports_window" not in unsupported:
                unsupported.append("src_unique_dst_ports_window")
            if self.config.unsupported_window_policy == "reject":
                raise ValueError(
                    f"Dataset '{spec.name}' lacks src_ip/dst_port/timestamp required to reconstruct "
                    "src_unique_dst_ports_window. Use TrafficLabelling CSVs, PCAP replay, or explicitly "
                    "set unsupported_window_policy='mark_unsupported' or 'impute_constant_1'."
                )
            elif self.config.unsupported_window_policy == "impute_constant_1":
                out_data["src_unique_dst_ports_window"] = np.ones(n, dtype=np.float64)
                window_status = "imputed_constant_1_degraded_parity"
                warnings.append(
                    "src_unique_dst_ports_window could NOT be reconstructed and was EXPLICITLY set to 1.0 "
                    "(degraded parity; port-scan detection will not match live 60s window semantics)."
                )
            else:
                out_data["src_unique_dst_ports_window"] = np.full(n, np.nan, dtype=np.float64)
                window_status = "unsupported_missing_ip_or_timestamp"
                warnings.append(
                    "src_unique_dst_ports_window is UNSUPPORTED for this dataset source (missing src_ip, "
                    "dst_port, or timestamp) and left as NaN — not fabricated."
                )

        # Assemble strictly ordered canonical DataFrame + carried metadata columns
        result_df = pd.DataFrame({name: out_data[name] for name in CANONICAL_FEATURE_NAMES})
        result_df["protocol"] = norm_protos
        for meta_col in ("flow_id", "timestamp_utc", "src_ip", "dst_ip", "src_port", "dst_port", "original_label", "source_file"):
            if meta_col in df.columns:
                result_df[meta_col] = df[meta_col].to_numpy()

        report = FeatureEngineeringReport(
            source_type=spec.name,
            byte_semantics=spec.byte_semantics,
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            total_rows=n,
            supported_features=[f for f in CANONICAL_FEATURE_NAMES if f not in unsupported],
            unsupported_features=unsupported,
            window_feature_status=window_status,
            recomputed_features=recomputed,
            warnings=warnings,
        )
        return result_df, report


def iter_raw_flows_from_pcap(
    pcap_path: str | Path,
    idle_timeout_sec: float = 60.0,
    max_packets: int | None = None,
    max_flows: int | None = None,
    flush_every_n_packets: int = 10_000,
):
    """Stream a PCAP or PCAPNG file through FlowAggregator in bounded O(active_flows) memory."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    try:
        from scapy.all import PcapNgReader, PcapReader, RawPcapNgReader, RawPcapReader  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "PCAP replay requires 'scapy' (listed in requirements.txt). "
            "Install scapy or use timestamped CSV ingestion instead."
        ) from exc

    from agent.flow_aggregator import FlowAggregator
    from agent.platform_adapter import parse_raw_packet_bytes, parse_scapy_packet

    with path.open("rb") as fh:
        magic = fh.read(4)
    is_ng = magic == b"\x0a\x0d\x0d\x0a"
    raw_reader_cls = RawPcapNgReader if is_ng else RawPcapReader

    aggregator = FlowAggregator(idle_timeout_sec=idle_timeout_sec)
    pkt_count = 0
    emitted_count = 0
    use_scapy_fallback = False
    flush_interval_sec = max(1.0, min(15.0, float(idle_timeout_sec) * 0.25))
    last_flush_ts: float | None = None

    with raw_reader_cls(str(path)) as reader:
        linktype = int(getattr(reader, "linktype", 1) or 1)
        if linktype not in (1, 12, 101, 113):
            use_scapy_fallback = True
        else:
            ts_div = 1_000_000_000.0 if getattr(reader, "nano", False) else 1_000_000.0
            for raw_pkt, meta in reader:
                if max_packets is not None and pkt_count >= max_packets:
                    break
                pkt_count += 1
                if hasattr(meta, "sec") and hasattr(meta, "usec"):
                    ts = float(meta.sec) + (float(meta.usec) / ts_div)
                elif hasattr(meta, "tshigh") and hasattr(meta, "tslow"):
                    tsres = float(getattr(meta, "tsresol", 1_000_000) or 1_000_000)
                    ts = ((int(meta.tshigh) << 32) | int(meta.tslow)) / tsres
                else:
                    ts = 0.0
                parsed = parse_raw_packet_bytes(
                    raw_pkt,
                    timestamp=ts,
                    linktype=int(getattr(meta, "linktype", linktype) or linktype),
                    interface_name=path.name,
                )
                if parsed is not None:
                    for flow in aggregator.process_packet(parsed):
                        yield flow
                        emitted_count += 1
                        if max_flows is not None and emitted_count >= max_flows:
                            return
                    if last_flush_ts is None:
                        last_flush_ts = parsed.timestamp
                    if (
                        (flush_every_n_packets > 0 and pkt_count % flush_every_n_packets == 0)
                        or (parsed.timestamp - last_flush_ts) >= flush_interval_sec
                    ):
                        last_flush_ts = parsed.timestamp
                        for flow in aggregator.flush_expired(now=parsed.timestamp):
                            yield flow
                            emitted_count += 1
                            if max_flows is not None and emitted_count >= max_flows:
                                return

    if use_scapy_fallback:
        reader_cls = PcapNgReader if is_ng else PcapReader
        with reader_cls(str(path)) as reader:
            for pkt in reader:
                if max_packets is not None and pkt_count >= max_packets:
                    break
                pkt_count += 1
                parsed = parse_scapy_packet(pkt, interface_name=path.name)
                if parsed is not None:
                    for flow in aggregator.process_packet(parsed):
                        yield flow
                        emitted_count += 1
                        if max_flows is not None and emitted_count >= max_flows:
                            return
                    if last_flush_ts is None:
                        last_flush_ts = parsed.timestamp
                    if (
                        (flush_every_n_packets > 0 and pkt_count % flush_every_n_packets == 0)
                        or (parsed.timestamp - last_flush_ts) >= flush_interval_sec
                    ):
                        last_flush_ts = parsed.timestamp
                        for flow in aggregator.flush_expired(now=parsed.timestamp):
                            yield flow
                            emitted_count += 1
                            if max_flows is not None and emitted_count >= max_flows:
                                return

    for flow in aggregator.flush_all():
        yield flow
        emitted_count += 1
        if max_flows is not None and emitted_count >= max_flows:
            return


def extract_raw_flows_from_pcap(
    pcap_path: str | Path,
    idle_timeout_sec: float = 60.0,
    max_packets: int | None = None,
    max_flows: int | None = None,
) -> list[RawNetworkFlow]:
    """Replay a local PCAP/PCAPNG file through Vivek's collector aggregator without loading packets into RAM.

    Guarantees exact L3 IP-layer byte semantics and 60s rolling window parity with live capture.
    Raises RuntimeError if optional dependency ``scapy`` is unavailable.
    """
    return list(
        iter_raw_flows_from_pcap(
            pcap_path=pcap_path,
            idle_timeout_sec=idle_timeout_sec,
            max_packets=max_packets,
            max_flows=max_flows,
        )
    )
