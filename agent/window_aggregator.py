"""Rolling destination-port window aggregation for cross-flow port-scan detection."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class _SourcePortWindow:
    """Bounded per-source-IP destination-port sliding window."""

    ports: OrderedDict[int, float] = field(default_factory=OrderedDict)
    latest_ts: float = 0.0
    has_out_of_order: bool = False


class WindowAggregator:
    """Tracks distinct destination ports contacted per source IP over a rolling time window.

    Implements bounded-memory O(1) amortized updates and automatic time-based expiration
    to support Feature 28 (`src_unique_dst_ports_window` in [1, 65535]).
    """

    def __init__(
        self,
        window_seconds: float = 60.0,
        max_tracked_sources: int = 10_000,
        max_ports_per_source: int = 65_535,
        cleanup_interval_ops: int = 256,
    ) -> None:
        if window_seconds <= 0.0 or not math.isfinite(window_seconds):
            raise ValueError("window_seconds must be a positive finite number.")
        if max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be >= 1.")
        if not (1 <= max_ports_per_source <= 65_535):
            raise ValueError("max_ports_per_source must be in [1, 65535].")
        if cleanup_interval_ops < 1:
            raise ValueError("cleanup_interval_ops must be >= 1.")

        self.window_seconds = float(window_seconds)
        self.max_tracked_sources = int(max_tracked_sources)
        self.max_ports_per_source = int(max_ports_per_source)
        self.cleanup_interval_ops = int(cleanup_interval_ops)

        self._lock = threading.RLock()
        self._sources: OrderedDict[str, _SourcePortWindow] = OrderedDict()
        self._latest_global_ts: float = 0.0
        self._ops_since_cleanup: int = 0
        self._evicted_sources_capacity: int = 0
        self._expired_sources_count: int = 0

    def record(self, src_ip: str, dst_port: int, timestamp: float | None = None) -> int:
        """Record a contacted destination port for ``src_ip`` and return current unique count."""
        if not src_ip:
            return 1
        if not (0 <= dst_port <= 65_535):
            raise ValueError(f"dst_port out of range [0, 65535]: {dst_port}")

        now = float(timestamp) if timestamp is not None else time.time()
        if not math.isfinite(now) or now < 0.0:
            raise ValueError(f"Invalid timestamp: {timestamp!r}")

        with self._lock:
            if now > self._latest_global_ts:
                self._latest_global_ts = now

            state = self._sources.get(src_ip)
            if state is None:
                while len(self._sources) >= self.max_tracked_sources:
                    self._sources.popitem(last=False)
                    self._evicted_sources_capacity += 1
                state = _SourcePortWindow(latest_ts=now)
                self._sources[src_ip] = state
            else:
                self._sources.move_to_end(src_ip)
                if now > state.latest_ts:
                    state.latest_ts = now

            existing_ts = state.ports.get(dst_port)
            if existing_ts is None or now >= existing_ts:
                state.ports[dst_port] = now
                state.ports.move_to_end(dst_port)
                if now < state.latest_ts:
                    state.has_out_of_order = True

            while len(state.ports) > self.max_ports_per_source:
                state.ports.popitem(last=False)

            ref_ts = max(now, state.latest_ts)
            self._evict_expired_ports(state, ref_ts - self.window_seconds)

            self._ops_since_cleanup += 1
            if self._ops_since_cleanup >= self.cleanup_interval_ops:
                self.cleanup(now=self._latest_global_ts)
                self._ops_since_cleanup = 0

            return max(1, min(65_535, len(state.ports)))

    def get_unique_port_count(self, src_ip: str, now: float | None = None) -> int:
        """Return unique destination ports contacted by ``src_ip`` within the active window."""
        with self._lock:
            state = self._sources.get(src_ip)
            if state is None:
                return 1

            ref_ts = float(now) if now is not None else max(self._latest_global_ts, state.latest_ts)
            cutoff = ref_ts - self.window_seconds

            # Only prune permanently when querying at or beyond the latest seen timestamp
            if ref_ts >= state.latest_ts:
                self._evict_expired_ports(state, cutoff)
                if not state.ports:
                    self._sources.pop(src_ip, None)
                    self._expired_sources_count += 1
                    return 1
                return max(1, min(65_535, len(state.ports)))

            active_count = sum(1 for ts in state.ports.values() if ts >= cutoff and ts <= ref_ts)
            return max(1, min(65_535, active_count))

    def cleanup(self, now: float | None = None) -> int:
        """Remove all expired port entries and empty source trackers. Returns sources removed."""
        with self._lock:
            ref_ts = float(now) if now is not None else self._latest_global_ts
            cutoff = ref_ts - self.window_seconds
            removed = 0
            to_delete: list[str] = []

            for src_ip, state in self._sources.items():
                if state.latest_ts < cutoff:
                    to_delete.append(src_ip)
                    continue
                self._evict_expired_ports(state, cutoff)
                if not state.ports:
                    to_delete.append(src_ip)

            for src_ip in to_delete:
                self._sources.pop(src_ip, None)
                removed += 1

            self._expired_sources_count += removed
            return removed

    def clear(self) -> None:
        """Reset all tracked window state."""
        with self._lock:
            self._sources.clear()
            self._latest_global_ts = 0.0
            self._ops_since_cleanup = 0

    @property
    def tracked_source_count(self) -> int:
        """Number of source IPs currently held in memory."""
        with self._lock:
            return len(self._sources)

    def get_stats(self) -> dict[str, int]:
        """Return bounded-memory diagnostic statistics."""
        with self._lock:
            total_ports = sum(len(s.ports) for s in self._sources.values())
            return {
                "tracked_sources": len(self._sources),
                "total_tracked_ports": total_ports,
                "evicted_sources_capacity": self._evicted_sources_capacity,
                "expired_sources_count": self._expired_sources_count,
            }

    @staticmethod
    def _evict_expired_ports(state: _SourcePortWindow, cutoff: float) -> None:
        # Ports are kept ordered by recency in the normal monotonic path (O(1) amortized).
        while state.ports:
            oldest_port, oldest_ts = next(iter(state.ports.items()))
            if oldest_ts < cutoff:
                state.ports.pop(oldest_port)
            else:
                break
        # Only perform a linear sweep when out-of-order timestamps have been recorded.
        if state.has_out_of_order:
            if not state.ports:
                state.has_out_of_order = False
                return
            stale: list[int] = []
            prev_ts = -1.0
            still_out_of_order = False
            for port, ts in state.ports.items():
                if ts < cutoff:
                    stale.append(port)
                else:
                    if ts < prev_ts:
                        still_out_of_order = True
                    prev_ts = ts
            for port in stale:
                state.ports.pop(port, None)
            state.has_out_of_order = still_out_of_order and bool(state.ports)


__all__ = ["WindowAggregator"]
