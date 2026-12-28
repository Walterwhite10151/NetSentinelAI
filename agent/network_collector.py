"""Cross-platform passive network collector implementing CollectorProtocol."""

from __future__ import annotations

import logging
import math
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

from detection.contracts import RawNetworkFlow

from agent.flow_aggregator import MAX_FLOW_DURATION_SEC, FlowAggregator
from agent.platform_adapter import (
    CaptureBackend,
    InterfaceInfo,
    ParsedPacket,
    PlatformAdapter,
    normalize_mac_address,
    normalize_mac_list,
    validate_parsed_packet,
)
from agent.window_aggregator import WindowAggregator

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CollectorConfig:
    """Configuration for passive cross-platform network flow collection."""

    interface: str | None = None
    bpf_filter: str | None = "ip or ip6"
    packet_queue_size: int = 10_000
    flow_queue_size: int = 5_000
    idle_timeout_sec: float = 60.0
    max_flow_duration_sec: float = MAX_FLOW_DURATION_SEC
    fin_timeout_sec: float = 2.0
    window_seconds: float = 60.0
    max_active_flows: int = 50_000
    max_tracked_sources: int = 10_000
    close_on_tcp_rst: bool = True
    close_on_single_fin: bool = False
    promiscuous: bool = False
    deployment_mode: Literal["endpoint", "network_sensor"] = "endpoint"
    capture_topology: Literal["local_nic", "span_mirror", "network_tap"] = "local_nic"
    flush_on_stop: bool = True
    expiration_poll_interval_sec: float = 0.25
    device_id: str | None = None
    local_macs: tuple[str, ...] = ()
    device_mac_map: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.deployment_mode not in ("endpoint", "network_sensor"):
            raise ValueError("deployment_mode must be 'endpoint' or 'network_sensor'.")
        if self.capture_topology not in ("local_nic", "span_mirror", "network_tap"):
            raise ValueError("capture_topology must be 'local_nic', 'span_mirror', or 'network_tap'.")
        if self.packet_queue_size < 1:
            raise ValueError("packet_queue_size must be >= 1.")
        if self.flow_queue_size < 1:
            raise ValueError("flow_queue_size must be >= 1.")
        if not math.isfinite(self.expiration_poll_interval_sec) or self.expiration_poll_interval_sec <= 0.0:
            raise ValueError("expiration_poll_interval_sec must be finite and > 0.")
        if not math.isfinite(self.idle_timeout_sec) or self.idle_timeout_sec <= 0.0:
            raise ValueError("idle_timeout_sec must be finite and > 0.")
        if not math.isfinite(self.max_flow_duration_sec) or not (0.0 < self.max_flow_duration_sec <= MAX_FLOW_DURATION_SEC):
            raise ValueError(f"max_flow_duration_sec must be in (0, {MAX_FLOW_DURATION_SEC}].")
        if not math.isfinite(self.fin_timeout_sec) or self.fin_timeout_sec < 0.0:
            raise ValueError("fin_timeout_sec must be finite and >= 0.")
        if not math.isfinite(self.window_seconds) or self.window_seconds <= 0.0:
            raise ValueError("window_seconds must be finite and > 0.")
        if self.max_active_flows < 1:
            raise ValueError("max_active_flows must be >= 1.")
        if self.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be >= 1.")
        norm_macs = normalize_mac_list(self.local_macs)
        object.__setattr__(self, "local_macs", norm_macs)
        clean_map: dict[str, str] = {}
        for raw_mac, raw_dev in (self.device_mac_map or {}).items():
            norm = normalize_mac_address(raw_mac)
            dev_str = str(raw_dev or "").strip()
            if norm is None or not dev_str:
                raise ValueError(f"Invalid device_mac_map entry: {raw_mac!r} -> {raw_dev!r}")
            clean_map[norm] = dev_str
        object.__setattr__(self, "device_mac_map", clean_map)


@dataclass(frozen=True)
class CollectorMetrics:
    """Diagnostic counters for packet capture, queue drops, and flow emission."""

    packets_captured: int = 0
    packets_dropped_queue_full: int = 0
    packets_invalid: int = 0
    flows_emitted: int = 0
    flows_dropped_queue_full: int = 0
    active_flows: int = 0
    tracked_window_sources: int = 0
    backend_packets_dropped: int | None = None
    backend_packets_ignored: int | None = None
    capture_errors: int = 0
    last_error: str | None = None
    is_running: bool = False
    interface_name: str = "default"
    packets_processed: int = 0
    packet_queue_high_water: int = 0
    flow_queue_high_water: int = 0
    flows_capacity_evicted: int = 0
    rsc_coalesced_packets: int = 0
    rsc_coalescing_detected: bool = False
    deployment_mode: str = "endpoint"
    capture_topology: str = "local_nic"
    promiscuous: bool = False


class NetworkCollector:
    """Passive, cross-platform network collector conforming to CollectorProtocol.

    Architecture:
        CaptureBackend -> bounded packet_queue -> worker thread (FlowAggregator +
        WindowAggregator) -> bounded flow_queue -> collect_batch() -> list[RawNetworkFlow].
    """

    def __init__(
        self,
        config: CollectorConfig | None = None,
        platform_adapter: PlatformAdapter | None = None,
        backend: CaptureBackend | None = None,
    ) -> None:
        self.config = config or CollectorConfig()
        self.platform_adapter = platform_adapter or PlatformAdapter()
        self._backend = backend

        self._window_aggregator = WindowAggregator(
            window_seconds=self.config.window_seconds,
            max_tracked_sources=self.config.max_tracked_sources,
        )
        self._flow_aggregator = FlowAggregator(
            idle_timeout_sec=self.config.idle_timeout_sec,
            max_flow_duration_sec=self.config.max_flow_duration_sec,
            fin_timeout_sec=self.config.fin_timeout_sec,
            max_active_flows=self.config.max_active_flows,
            close_on_tcp_rst=self.config.close_on_tcp_rst,
            close_on_single_fin=self.config.close_on_single_fin,
            window_aggregator=self._window_aggregator,
            default_device_id=self.config.device_id,
            local_macs=set(self.config.local_macs),
            device_mac_map=self.config.device_mac_map,
        )

        self._packet_queue: queue.Queue[ParsedPacket] = queue.Queue(maxsize=self.config.packet_queue_size)
        self._flow_queue: queue.Queue[RawNetworkFlow] = queue.Queue(maxsize=self.config.flow_queue_size)

        self._state_lock = threading.RLock()
        self._agg_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._running = False
        self._stopped_by_user = False
        self._resolved_interface: InterfaceInfo | None = None

        self._packets_captured = 0
        self._packets_processed = 0
        self._packets_dropped_queue_full = 0
        self._packets_invalid = 0
        self._flows_emitted = 0
        self._flows_dropped_queue_full = 0
        self._packet_queue_high_water = 0
        self._flow_queue_high_water = 0
        self._rsc_coalesced_packets = 0
        self._capture_errors = 0
        self._last_error: str | None = None

    def __enter__(self) -> "NetworkCollector":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return self._running

    @property
    def resolved_interface(self) -> InterfaceInfo | None:
        with self._state_lock:
            return self._resolved_interface

    def list_interfaces(self) -> list[InterfaceInfo]:
        """List available network interfaces on the host OS."""
        return self.platform_adapter.list_interfaces()

    def start(self) -> InterfaceInfo:
        """Resolve the target interface and start passive packet capture + worker thread."""
        failed_worker: threading.Thread | None = None
        start_exc: Exception | None = None
        with self._state_lock:
            if self._running:
                assert self._resolved_interface is not None
                return self._resolved_interface

            if self._backend is None:
                self._backend = self.platform_adapter.create_capture_backend()

            # Resolve OS interface before starting worker and backend
            iface_info = self._resolve_target_interface()
            self._resolved_interface = iface_info

            self._stop_event.clear()
            self._stopped_by_user = False
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name=f"netsentinel-collector-{iface_info.name}",
                daemon=True,
            )
            self._running = True
            self._worker_thread.start()

            try:
                self._backend.start(
                    interface=iface_info.name,
                    on_packet=self._on_backend_packet,
                    bpf_filter=self.config.bpf_filter,
                    promiscuous=self.config.promiscuous,
                    on_error=self._on_backend_error,
                )
            except Exception as exc:
                self._stop_event.set()
                failed_worker = self._worker_thread
                self._worker_thread = None
                self._running = False
                self._resolved_interface = None
                self._last_error = str(exc)
                self._capture_errors += 1
                logger.error("Failed to start capture on interface '%s': %s", iface_info.name, exc)
                start_exc = exc
            else:
                logger.info("Started passive capture on interface '%s'", iface_info.name)
                return iface_info

        # Join worker outside _state_lock so worker error handlers cannot contend with startup rollback
        if failed_worker is not None and failed_worker.is_alive():
            failed_worker.join(timeout=2.0)
        assert start_exc is not None
        raise start_exc

    def stop(self, flush: bool | None = None, timeout: float = 3.0) -> None:
        """Gracefully stop capture, drain queued packets, and release all resources."""
        with self._state_lock:
            if not self._running and self._worker_thread is None:
                return
            self._stop_event.set()
            self._stopped_by_user = True
            backend = self._backend
            worker = self._worker_thread
            self._worker_thread = None
            self._running = False

        if backend is not None:
            try:
                backend.stop()
            except Exception as exc:
                with self._state_lock:
                    self._capture_errors += 1
                    self._last_error = str(exc)

        if worker is not None and worker.is_alive():
            worker.join(timeout=max(0.1, float(timeout)))

        # Drain any remaining packets left in packet_queue after backend stopped
        self._drain_packet_queue()

        do_flush = self.config.flush_on_stop if flush is None else bool(flush)
        if do_flush:
            self.flush(enqueue=True)

    def ingest_packet(self, packet: ParsedPacket) -> bool:
        """Ingest a parsed packet directly (useful for replay or synthetic tests).

        Returns True if accepted, False if dropped due to a full bounded packet queue
        or invalid packet structure.
        """
        ok, _ = validate_parsed_packet(packet)
        if not ok:
            with self._state_lock:
                self._packets_invalid += 1
            return False

        if self.is_running:
            return self._enqueue_packet(packet)

        with self._state_lock:
            self._packets_captured += 1
            if packet.ip_len > 1514 and not self._is_loopback_iface():
                self._rsc_coalesced_packets += 1
        self._process_packet_sync(packet)
        return True

    def _is_loopback_iface(self) -> bool:
        if self._resolved_interface is not None:
            return bool(self._resolved_interface.is_loopback)
        iface = (self.config.interface or "").lower()
        return iface == "lo" or "loopback" in iface

    def flush_expired(self, now: float | None = None, enqueue: bool = True) -> list[RawNetworkFlow]:
        """Expire timed-out flows and optionally push them onto the output flow queue."""
        with self._agg_lock:
            flows = self._flow_aggregator.flush_expired(now=now)
        if enqueue and flows:
            self._enqueue_flows(flows)
        return flows

    def flush(self, enqueue: bool = True) -> list[RawNetworkFlow]:
        """Force-emit all currently active flows (e.g., before shutdown)."""
        self._drain_packet_queue()
        with self._agg_lock:
            flows = self._flow_aggregator.flush_all()
        if enqueue and flows:
            self._enqueue_flows(flows)
        return flows

    def collect_batch(self, max_flows: int = 100, timeout_sec: float = 5.0) -> list[RawNetworkFlow]:
        """Capture and assemble up to ``max_flows`` raw bidirectional flows.

        Conforms to ``detection.contracts.CollectorProtocol``.
        """
        if max_flows < 1:
            raise ValueError("max_flows must be >= 1.")
        if timeout_sec < 0.0:
            raise ValueError("timeout_sec must be >= 0.0.")

        # Auto-start live capture only if never stopped and idle with no buffered packets or flows
        with self._state_lock:
            should_check_autostart = not self._running and not self._stopped_by_user
        if (
            should_check_autostart
            and self._flow_queue.empty()
            and self._packet_queue.empty()
        ):
            with self._agg_lock:
                has_active = len(self._flow_aggregator) > 0
            if not has_active:
                self.start()

        collected: list[RawNetworkFlow] = []
        deadline = time.monotonic() + timeout_sec

        while len(collected) < max_flows:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                try:
                    collected.append(self._flow_queue.get_nowait())
                    continue
                except queue.Empty:
                    break

            wait_time = min(remaining, self.config.expiration_poll_interval_sec)
            try:
                flow = self._flow_queue.get(timeout=wait_time)
                collected.append(flow)
                # Greedily drain any additional already-ready flows up to max_flows
                while len(collected) < max_flows:
                    try:
                        collected.append(self._flow_queue.get_nowait())
                    except queue.Empty:
                        break
            except queue.Empty:
                if not self.is_running:
                    while len(collected) < max_flows:
                        try:
                            collected.append(self._flow_queue.get_nowait())
                        except queue.Empty:
                            break
                    break

        return collected

    def get_metrics(self) -> CollectorMetrics:
        """Return a consistent snapshot of collector & backend diagnostics."""
        with self._agg_lock:
            active_flows = len(self._flow_aggregator)
            agg_invalid = self._flow_aggregator.invalid_packet_count
            cap_evicted = self._flow_aggregator.capacity_evicted_count
            tracked_sources = self._window_aggregator.tracked_source_count

        with self._state_lock:
            backend = self._backend
        backend_dropped: int | None = None
        backend_ignored: int | None = None
        if backend is not None:
            try:
                stats = backend.get_stats()
                backend_dropped = stats.get("packets_dropped")
                backend_ignored = stats.get("ignored_packets")
            except Exception:
                pass

        with self._state_lock:
            iface_name = self._resolved_interface.name if self._resolved_interface else (self.config.interface or "default")
            return CollectorMetrics(
                packets_captured=self._packets_captured,
                packets_dropped_queue_full=self._packets_dropped_queue_full,
                packets_invalid=self._packets_invalid + agg_invalid,
                flows_emitted=self._flows_emitted,
                flows_dropped_queue_full=self._flows_dropped_queue_full,
                active_flows=active_flows,
                tracked_window_sources=tracked_sources,
                backend_packets_dropped=backend_dropped,
                backend_packets_ignored=backend_ignored,
                capture_errors=self._capture_errors,
                last_error=self._last_error,
                is_running=self._running,
                interface_name=iface_name,
                packets_processed=self._packets_processed,
                packet_queue_high_water=self._packet_queue_high_water,
                flow_queue_high_water=self._flow_queue_high_water,
                flows_capacity_evicted=cap_evicted,
                rsc_coalesced_packets=self._rsc_coalesced_packets,
                rsc_coalescing_detected=self._rsc_coalesced_packets > 0,
                deployment_mode=self.config.deployment_mode,
                capture_topology=self.config.capture_topology,
                promiscuous=bool(self.config.promiscuous),
            )

    def _resolve_target_interface(self) -> InterfaceInfo:
        return self.platform_adapter.resolve_interface(self.config.interface)

    def _on_backend_packet(self, packet: ParsedPacket) -> None:
        ok, _ = validate_parsed_packet(packet)
        if not ok:
            with self._state_lock:
                self._packets_invalid += 1
            return
        self._enqueue_packet(packet)

    def _on_backend_error(self, exc: Exception) -> None:
        with self._state_lock:
            self._capture_errors += 1
            self._last_error = str(exc)
        logger.warning("Capture backend reported async error: %s", exc)

    def _enqueue_packet(self, packet: ParsedPacket) -> bool:
        try:
            self._packet_queue.put_nowait(packet)
            qsize = self._packet_queue.qsize()
            with self._state_lock:
                self._packets_captured += 1
                if packet.ip_len > 1514 and not self._is_loopback_iface():
                    self._rsc_coalesced_packets += 1
                if qsize > self._packet_queue_high_water:
                    self._packet_queue_high_water = qsize
            return True
        except queue.Full:
            with self._state_lock:
                self._packets_dropped_queue_full += 1
                self._packet_queue_high_water = self.config.packet_queue_size
            return False

    def _process_packet_sync(self, packet: ParsedPacket) -> None:
        self._process_packet_burst([packet])

    def _process_packet_burst(self, packets: list[ParsedPacket]) -> None:
        emitted: list[RawNetworkFlow] = []
        with self._agg_lock:
            for pkt in packets:
                flows = self._flow_aggregator.process_packet(pkt)
                if flows:
                    emitted.extend(flows)
        with self._state_lock:
            self._packets_processed += len(packets)
        if emitted:
            self._enqueue_flows(emitted)

    def _enqueue_flows(self, flows: list[RawNetworkFlow]) -> None:
        for flow in flows:
            try:
                self._flow_queue.put_nowait(flow)
                qsize = self._flow_queue.qsize()
                with self._state_lock:
                    self._flows_emitted += 1
                    if qsize > self._flow_queue_high_water:
                        self._flow_queue_high_water = qsize
            except queue.Full:
                with self._state_lock:
                    self._flows_dropped_queue_full += 1
                    self._flow_queue_high_water = self.config.flow_queue_size

    def _drain_packet_queue(self) -> None:
        burst: list[ParsedPacket] = []
        while True:
            try:
                burst.append(self._packet_queue.get_nowait())
            except queue.Empty:
                break
            if len(burst) >= 128:
                self._process_packet_burst(burst)
                burst.clear()
        if burst:
            self._process_packet_burst(burst)

    def _worker_loop(self) -> None:
        poll_interval = self.config.expiration_poll_interval_sec
        last_expiry_check = time.monotonic()

        while not self._stop_event.is_set():
            try:
                pkt = self._packet_queue.get(timeout=poll_interval)
                burst = [pkt]
                # Process a bounded burst before checking expiration
                for _ in range(127):
                    if self._stop_event.is_set():
                        break
                    try:
                        burst.append(self._packet_queue.get_nowait())
                    except queue.Empty:
                        break
                self._process_packet_burst(burst)
            except queue.Empty:
                pass
            except Exception as exc:
                with self._state_lock:
                    self._capture_errors += 1
                    self._last_error = str(exc)

            now_mono = time.monotonic()
            if (now_mono - last_expiry_check) >= poll_interval:
                last_expiry_check = now_mono
                try:
                    self._expire_flows_safely()
                except Exception as exc:
                    with self._state_lock:
                        self._capture_errors += 1
                        self._last_error = str(exc)

    def _expire_flows_safely(self) -> None:
        with self._agg_lock:
            latest_ts = self._flow_aggregator.latest_timestamp
            wall_now = time.time()
            # Use wall clock for real-time idle expiry, but preserve synthetic/replay clocks
            # when packet timestamps are not near current wall time.
            expiry_now = wall_now if (latest_ts <= 0.0 or abs(wall_now - latest_ts) < 3600.0) else latest_ts
            expired = self._flow_aggregator.flush_expired(now=expiry_now)
        if expired:
            self._enqueue_flows(expired)


__all__ = [
    "CollectorConfig",
    "CollectorMetrics",
    "NetworkCollector",
]
