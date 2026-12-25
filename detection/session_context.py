"""Bounded, explicit-TTL session context correlation for late TCP teardown fragments.

Preserves original flow directionality, raw model outputs, and unrelated-session
isolation while resolving legitimate post-FIN/RST teardown tails without
contaminating device baselines or creating duplicate per-port alerts.
"""

from __future__ import annotations

import math
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Sequence

from detection.contracts import FlowMetadata
from detection.schema import CANONICAL_FEATURE_NAMES, RecommendedAction, Severity, Verdict

SessionKey = tuple[str, tuple[str, int], tuple[str, int]]

_IDX_DURATION_MS = CANONICAL_FEATURE_NAMES.index("flow_duration_ms")
_IDX_FWD_PKTS = CANONICAL_FEATURE_NAMES.index("total_fwd_packets")
_IDX_BWD_PKTS = CANONICAL_FEATURE_NAMES.index("total_bwd_packets")
_IDX_SYN_RATIO = CANONICAL_FEATURE_NAMES.index("syn_flag_ratio")
_IDX_ACK_RATIO = CANONICAL_FEATURE_NAMES.index("ack_flag_ratio")
_IDX_FIN_RATIO = CANONICAL_FEATURE_NAMES.index("fin_flag_ratio")
_IDX_RST_RATIO = CANONICAL_FEATURE_NAMES.index("rst_flag_ratio")
_IDX_PSH_RATIO = CANONICAL_FEATURE_NAMES.index("psh_flag_ratio")


def make_session_key(
    protocol: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
) -> SessionKey:
    """Return canonical order-independent 5-tuple session key."""
    proto = str(protocol or "OTHER").upper()
    ep1 = (str(src_ip), int(src_port))
    ep2 = (str(dst_ip), int(dst_port))
    if ep1 <= ep2:
        return (proto, ep1, ep2)
    return (proto, ep2, ep1)


def format_incident_key(
    *,
    host_scope: str,
    verdict: Verdict,
    attack_category: str | None,
    dst_ip: str,
    dst_port: int,
    protocol: str,
) -> str:
    """Build deterministic alert deduplication key shared by pipeline and session tracker."""
    cat = attack_category or "NONE"
    return f"{host_scope}|{verdict.value}|{cat}|{dst_ip}:{dst_port}|{protocol}"


def is_teardown_fragment(
    feature_vector: Sequence[float] | object,
    metadata: FlowMetadata,
) -> bool:
    """Return True if a flow is a pure unidirectional 1-2 packet TCP teardown/orphan fragment."""
    if str(metadata.protocol or "").upper() != "TCP":
        return False
    if metadata.src_port <= 0 or metadata.dst_port <= 0:
        return False

    fwd_pkts = float(feature_vector[_IDX_FWD_PKTS])  # type: ignore[index]
    bwd_pkts = float(feature_vector[_IDX_BWD_PKTS])  # type: ignore[index]
    if not (math.isfinite(fwd_pkts) and math.isfinite(bwd_pkts)):
        return False
    if not (1 <= round(fwd_pkts) <= 2) or round(bwd_pkts) != 0:
        return False

    syn_ratio = float(feature_vector[_IDX_SYN_RATIO])  # type: ignore[index]
    psh_ratio = float(feature_vector[_IDX_PSH_RATIO])  # type: ignore[index]
    ack_ratio = float(feature_vector[_IDX_ACK_RATIO])  # type: ignore[index]
    fin_ratio = float(feature_vector[_IDX_FIN_RATIO])  # type: ignore[index]
    rst_ratio = float(feature_vector[_IDX_RST_RATIO])  # type: ignore[index]

    if syn_ratio > 0.0 or psh_ratio > 0.0:
        return False
    return (ack_ratio > 0.0) or (fin_ratio > 0.0) or (rst_ratio > 0.0)


@dataclass(frozen=True)
class ClosedSessionContext:
    """Minimal bounded record for a terminated TCP session awaiting late teardown tails."""

    session_flow_id: str
    session_key: SessionKey
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    host_scope: str
    session_start_ts: float
    session_end_ts: float
    terminated_cleanly: bool
    verdict: Verdict
    attack_category: str | None
    severity: Severity
    recommended_action: RecommendedAction
    calibrated_confidence: float
    uncertainty_score: float
    incident_key: str


class SessionContextTracker:
    """Bounded, explicit-TTL LRU correlation cache keyed by exact TCP 5-tuple."""

    def __init__(
        self,
        max_sessions: int = 20_000,
        context_ttl_seconds: float = 10.0,
        reverse_jitter_tolerance_sec: float = 0.005,
        aggregator_idle_grace_seconds: float = 300.0,
        cleanup_interval_ops: int = 256,
    ) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1.")
        if context_ttl_seconds <= 0.0 or not math.isfinite(context_ttl_seconds):
            raise ValueError("context_ttl_seconds must be positive and finite.")
        if reverse_jitter_tolerance_sec < 0.0 or not math.isfinite(reverse_jitter_tolerance_sec):
            raise ValueError("reverse_jitter_tolerance_sec must be non-negative and finite.")
        if aggregator_idle_grace_seconds < 0.0 or not math.isfinite(aggregator_idle_grace_seconds):
            raise ValueError("aggregator_idle_grace_seconds must be non-negative and finite.")
        if cleanup_interval_ops < 1:
            raise ValueError("cleanup_interval_ops must be >= 1.")

        self.max_sessions = int(max_sessions)
        self.context_ttl_seconds = float(context_ttl_seconds)
        self.reverse_jitter_tolerance_sec = float(reverse_jitter_tolerance_sec)
        self.aggregator_idle_grace_seconds = float(aggregator_idle_grace_seconds)
        self.cleanup_interval_ops = int(cleanup_interval_ops)

        self._lock = threading.RLock()
        self._sessions: OrderedDict[SessionKey, ClosedSessionContext] = OrderedDict()
        self._latest_ts: float = 0.0
        self._ops_since_cleanup: int = 0
        self._evicted_capacity_count: int = 0
        self._expired_ttl_count: int = 0
        self._matched_count: int = 0
        self._expired_lookup_count: int = 0

    @property
    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def get_stats(self) -> dict[str, int | float]:
        with self._lock:
            return {
                "active_sessions": len(self._sessions),
                "max_sessions": self.max_sessions,
                "context_ttl_seconds": self.context_ttl_seconds,
                "evicted_capacity_count": self._evicted_capacity_count,
                "expired_ttl_count": self._expired_ttl_count,
                "matched_count": self._matched_count,
                "expired_lookup_count": self._expired_lookup_count,
            }

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._latest_ts = 0.0
            self._ops_since_cleanup = 0

    def cleanup(self, now_ts: float | None = None) -> int:
        """Evict entries past TTL + aggregator idle grace so buffered idle fragments can still correlate."""
        with self._lock:
            ref_ts = float(now_ts) if now_ts is not None else self._latest_ts
            if ref_ts <= 0.0:
                return 0
            retention = self.context_ttl_seconds + self.aggregator_idle_grace_seconds
            cutoff = ref_ts - retention
            expired_keys = [
                k for k, ctx in self._sessions.items() if ctx.session_end_ts < cutoff
            ]
            for k in expired_keys:
                self._sessions.pop(k, None)
            self._expired_ttl_count += len(expired_keys)
            return len(expired_keys)

    def invalidate(
        self,
        *,
        protocol: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
    ) -> bool:
        """Remove any prior context on a 5-tuple when an unrelated active session starts."""
        key = make_session_key(protocol, src_ip, src_port, dst_ip, dst_port)
        with self._lock:
            return self._sessions.pop(key, None) is not None

    def record_session(
        self,
        *,
        metadata: FlowMetadata,
        feature_vector: Sequence[float] | object,
        resolved_scope: str,
        verdict: Verdict,
        attack_category: str | None,
        severity: Severity,
        recommended_action: RecommendedAction,
        calibrated_confidence: float,
        uncertainty_score: float,
    ) -> bool:
        """Record a terminated TCP session for bounded teardown correlation, or invalidate stale state."""
        if str(metadata.protocol or "").upper() != "TCP":
            return False
        if metadata.src_port <= 0 or metadata.dst_port <= 0:
            return False

        fin_ratio = float(feature_vector[_IDX_FIN_RATIO])  # type: ignore[index]
        rst_ratio = float(feature_vector[_IDX_RST_RATIO])  # type: ignore[index]
        terminated_cleanly = (fin_ratio > 0.0) or (rst_ratio > 0.0)

        if not terminated_cleanly:
            # Active or non-teardown flow on this 5-tuple invalidates any prior closed session.
            self.invalidate(
                protocol=metadata.protocol,
                src_ip=metadata.src_ip,
                src_port=metadata.src_port,
                dst_ip=metadata.dst_ip,
                dst_port=metadata.dst_port,
            )
            return False

        start_ts = metadata.timestamp_utc.timestamp()
        duration_ms = max(0.0, float(feature_vector[_IDX_DURATION_MS]))  # type: ignore[index]
        if not math.isfinite(duration_ms):
            duration_ms = 0.0
        end_ts = start_ts + (duration_ms / 1000.0)
        key = make_session_key(
            metadata.protocol,
            metadata.src_ip,
            metadata.src_port,
            metadata.dst_ip,
            metadata.dst_port,
        )
        inc_key = format_incident_key(
            host_scope=resolved_scope,
            verdict=verdict,
            attack_category=attack_category,
            dst_ip=metadata.dst_ip,
            dst_port=metadata.dst_port,
            protocol=metadata.protocol,
        )

        ctx = ClosedSessionContext(
            session_flow_id=metadata.flow_id,
            session_key=key,
            src_ip=metadata.src_ip,
            src_port=metadata.src_port,
            dst_ip=metadata.dst_ip,
            dst_port=metadata.dst_port,
            host_scope=resolved_scope,
            session_start_ts=start_ts,
            session_end_ts=end_ts,
            terminated_cleanly=True,
            verdict=verdict,
            attack_category=attack_category,
            severity=severity,
            recommended_action=recommended_action,
            calibrated_confidence=float(calibrated_confidence),
            uncertainty_score=float(uncertainty_score),
            incident_key=inc_key,
        )

        with self._lock:
            if end_ts > self._latest_ts:
                self._latest_ts = end_ts
            if key in self._sessions:
                self._sessions.move_to_end(key)
            else:
                while len(self._sessions) >= self.max_sessions:
                    self._sessions.popitem(last=False)
                    self._evicted_capacity_count += 1
            self._sessions[key] = ctx

            self._ops_since_cleanup += 1
            if self._ops_since_cleanup >= self.cleanup_interval_ops:
                self.cleanup(now_ts=self._latest_ts)
                self._ops_since_cleanup = 0
        return True

    def lookup_teardown_context(
        self,
        *,
        metadata: FlowMetadata,
    ) -> tuple[ClosedSessionContext | None, str, float | None]:
        """Look up a non-expired closed TCP session matching exact bidirectional 5-tuple."""
        if str(metadata.protocol or "").upper() != "TCP":
            return None, "not_tcp", None
        if metadata.src_port <= 0 or metadata.dst_port <= 0:
            return None, "missing_ports", None

        flow_ts = metadata.timestamp_utc.timestamp()
        key = make_session_key(
            metadata.protocol,
            metadata.src_ip,
            metadata.src_port,
            metadata.dst_ip,
            metadata.dst_port,
        )

        with self._lock:
            if flow_ts > self._latest_ts:
                self._latest_ts = flow_ts
            ctx = self._sessions.get(key)
            if ctx is None:
                return None, "not_found", None

            delta_sec = flow_ts - ctx.session_end_ts
            if delta_sec > self.context_ttl_seconds:
                self._sessions.pop(key, None)
                self._expired_ttl_count += 1
                self._expired_lookup_count += 1
                return None, "expired", delta_sec

            if delta_sec < -self.reverse_jitter_tolerance_sec:
                return None, "predates_session", delta_sec

            if not ctx.terminated_cleanly:
                return None, "not_terminated", delta_sec

            is_reverse = (
                metadata.src_ip == ctx.dst_ip
                and metadata.src_port == ctx.dst_port
                and metadata.dst_ip == ctx.src_ip
                and metadata.dst_port == ctx.src_port
            )
            is_same_dir = (
                metadata.src_ip == ctx.src_ip
                and metadata.src_port == ctx.src_port
                and metadata.dst_ip == ctx.dst_ip
                and metadata.dst_port == ctx.dst_port
            )
            if not (is_reverse or is_same_dir):
                return None, "endpoint_mismatch", delta_sec

            self._sessions.move_to_end(key)
            self._matched_count += 1
            direction_tag = "matched_reverse_teardown" if is_reverse else "matched_same_dir_teardown"
            return ctx, direction_tag, delta_sec


__all__ = [
    "ClosedSessionContext",
    "SessionContextTracker",
    "SessionKey",
    "format_incident_key",
    "is_teardown_fragment",
    "make_session_key",
]
