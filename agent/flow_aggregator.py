"""Bidirectional O(1) TCP/UDP/ICMP flow aggregation producing RawNetworkFlow records."""

from __future__ import annotations

import hashlib
import ipaddress
import math
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from detection.contracts import RawNetworkFlow

from agent.platform_adapter import MAX_IP_PACKET_BYTES, ParsedPacket, ProtocolName, validate_parsed_packet
from agent.window_aggregator import WindowAggregator

MAX_FLOW_DURATION_SEC = 86_400.0
MAX_FLOW_DURATION_MS = 86_400_000.0

FlowKey = tuple[ProtocolName, str, int, str, int]


@dataclass
class OnlineStats:
    """O(1) Welford accumulator for online mean and population std dev (ddof=0)."""

    count: int = 0
    mean: float = 0.0
    m2: float = 0.0

    def update(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2

    @property
    def std_pop(self) -> float:
        """Population standard deviation (ddof=0), 0.0 when count < 2."""
        if self.count < 2:
            return 0.0
        return math.sqrt(max(0.0, self.m2 / self.count))


def _is_private_or_local_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
        return bool(addr.is_private or addr.is_link_local)
    except ValueError:
        return False


def _is_global_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
        return bool(addr.is_global)
    except ValueError:
        return False


@dataclass
class FlowAccumulator:
    """Stateful O(1)-memory bidirectional flow accumulator."""

    flow_id: str
    key: FlowKey
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: ProtocolName
    interface_name: str
    first_ts: float
    last_ts: float
    src_mac: str | None = None
    dst_mac: str | None = None
    device_id: str | None = None
    verified_mac: str | None = None
    identity_status: str = "unverified_stateless"
    _saw_syn: bool = False
    _saw_synack: bool = False

    total_fwd_packets: int = 0
    total_bwd_packets: int = 0
    total_fwd_bytes: int = 0
    total_bwd_bytes: int = 0

    fwd_len_stats: OnlineStats = field(default_factory=OnlineStats)
    bwd_len_stats: OnlineStats = field(default_factory=OnlineStats)
    pkt_len_min: float = float("inf")
    pkt_len_max: float = 0.0

    flow_iat_stats: OnlineStats = field(default_factory=OnlineStats)
    fwd_iat_stats: OnlineStats = field(default_factory=OnlineStats)
    bwd_iat_stats: OnlineStats = field(default_factory=OnlineStats)
    last_fwd_ts: float | None = None
    last_bwd_ts: float | None = None

    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0

    fwd_fin_seen: bool = False
    bwd_fin_seen: bool = False
    fin_first_ts: float | None = None
    rst_seen: bool = False
    max_unique_dst_ports: int = 1

    def add_packet(self, packet: ParsedPacket, is_forward: bool) -> None:
        """Update flow accumulators in O(1) time and O(1) space."""
        ts = packet.timestamp
        ip_len = float(max(0, min(MAX_IP_PACKET_BYTES, packet.ip_len)))

        if self.total_fwd_packets + self.total_bwd_packets > 0:
            iat_ms = max(0.0, (ts - self.last_ts) * 1000.0)
            self.flow_iat_stats.update(iat_ms)

        if ts > self.last_ts:
            self.last_ts = ts
        if ts < self.first_ts:
            self.first_ts = ts

        if ip_len < self.pkt_len_min:
            self.pkt_len_min = ip_len
        if ip_len > self.pkt_len_max:
            self.pkt_len_max = ip_len

        if is_forward:
            if self.src_mac is None and packet.src_mac is not None:
                self.src_mac = packet.src_mac
            if self.dst_mac is None and packet.dst_mac is not None:
                self.dst_mac = packet.dst_mac
            if self.device_id is None and packet.device_id is not None:
                self.device_id = packet.device_id
            if self.last_fwd_ts is not None:
                self.fwd_iat_stats.update(max(0.0, (ts - self.last_fwd_ts) * 1000.0))
            self.last_fwd_ts = ts if self.last_fwd_ts is None else max(self.last_fwd_ts, ts)
            self.total_fwd_packets += 1
            self.total_fwd_bytes += int(ip_len)
            self.fwd_len_stats.update(ip_len)
        else:
            # Fill missing L2 endpoint observations consistently without mutating initiator proof
            if self.src_mac is None and packet.dst_mac is not None:
                self.src_mac = packet.dst_mac
            if self.dst_mac is None and packet.src_mac is not None:
                self.dst_mac = packet.src_mac
            if self.device_id is None and packet.device_id is not None:
                self.device_id = packet.device_id
            if self.last_bwd_ts is not None:
                self.bwd_iat_stats.update(max(0.0, (ts - self.last_bwd_ts) * 1000.0))
            self.last_bwd_ts = ts if self.last_bwd_ts is None else max(self.last_bwd_ts, ts)
            self.total_bwd_packets += 1
            self.total_bwd_bytes += int(ip_len)
            self.bwd_len_stats.update(ip_len)

        if self.protocol == "TCP":
            if packet.syn and not packet.ack:
                # Pure SYN packet explicitly identifies TCP client initiator regardless of packet arrival order
                self._saw_syn = True
                if self.device_id is None:
                    if packet.src_mac is not None:
                        self.verified_mac = packet.src_mac
                        self.identity_status = "verified_syn" if is_forward else "verified_syn_reversed"
                    elif packet.src_mac is None and self.verified_mac is None:
                        self.identity_status = "verified_syn_no_mac"
            elif packet.syn and packet.ack and not self._saw_syn:
                # Pure SYN+ACK proves sender is server responder; client endpoint is destination
                self._saw_synack = True
                if self.device_id is None:
                    client_mac = packet.dst_mac if is_forward else packet.src_mac
                    if client_mac is not None:
                        self.verified_mac = client_mac
                        self.identity_status = (
                            "verified_synack_reversed" if is_forward else "verified_synack_client"
                        )
                    else:
                        self.identity_status = "verified_synack_no_mac"
            elif (
                not self._saw_syn
                and not self._saw_synack
                and self.device_id is None
                and self.identity_status not in ("verified_local_outbound", "verified_local_inbound")
            ):
                self.verified_mac = None
                self.identity_status = "unverified_midstream"
            elif (
                self._saw_synack
                and not self._saw_syn
                and self.device_id is None
                and self.verified_mac is None
                and not is_forward
                and packet.src_mac is not None
            ):
                self.verified_mac = packet.src_mac
                self.identity_status = "verified_synack_client"

            if packet.syn:
                self.syn_count += 1
            if packet.ack:
                self.ack_count += 1
            if packet.fin:
                self.fin_count += 1
                if is_forward:
                    self.fwd_fin_seen = True
                else:
                    self.bwd_fin_seen = True
                if self.fin_first_ts is None:
                    self.fin_first_ts = ts
            if packet.rst:
                self.rst_count += 1
                self.rst_seen = True
            if packet.psh:
                self.psh_count += 1

    def to_raw_flow(self, unique_dst_ports_window: int) -> RawNetworkFlow:
        """Convert accumulator state into a validated RawNetworkFlow contract object."""
        duration_ms = min(MAX_FLOW_DURATION_MS, max(0.0, (self.last_ts - self.first_ts) * 1000.0))
        min_len = 0.0 if self.pkt_len_min == float("inf") else self.pkt_len_min
        unique_ports = max(1, min(65_535, max(self.max_unique_dst_ports, unique_dst_ports_window)))

        return RawNetworkFlow(
            flow_id=self.flow_id,
            timestamp_utc=datetime.fromtimestamp(self.first_ts, tz=timezone.utc),
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            src_port=self.src_port,
            dst_port=self.dst_port,
            protocol=self.protocol,
            interface_name=self.interface_name or "default",
            flow_duration_ms=duration_ms,
            total_fwd_packets=self.total_fwd_packets,
            total_bwd_packets=self.total_bwd_packets,
            total_fwd_bytes=self.total_fwd_bytes,
            total_bwd_bytes=self.total_bwd_bytes,
            fwd_pkt_len_mean=self.fwd_len_stats.mean if self.total_fwd_packets > 0 else 0.0,
            fwd_pkt_len_std=self.fwd_len_stats.std_pop,
            bwd_pkt_len_mean=self.bwd_len_stats.mean if self.total_bwd_packets > 0 else 0.0,
            bwd_pkt_len_std=self.bwd_len_stats.std_pop,
            pkt_len_min=min_len,
            pkt_len_max=self.pkt_len_max,
            flow_iat_mean_ms=self.flow_iat_stats.mean if self.flow_iat_stats.count > 0 else 0.0,
            flow_iat_std_ms=self.flow_iat_stats.std_pop,
            fwd_iat_mean_ms=self.fwd_iat_stats.mean if self.fwd_iat_stats.count > 0 else 0.0,
            bwd_iat_mean_ms=self.bwd_iat_stats.mean if self.bwd_iat_stats.count > 0 else 0.0,
            syn_count=self.syn_count,
            ack_count=self.ack_count,
            fin_count=self.fin_count,
            rst_count=self.rst_count,
            psh_count=self.psh_count,
            device_id=self.device_id,
            src_mac=self.src_mac,
            dst_mac=self.dst_mac,
            verified_mac=self.verified_mac,
            identity_status=("configured" if self.device_id else self.identity_status),
            src_unique_dst_ports_window=unique_ports,
        )


def make_bidirectional_key(packet: ParsedPacket) -> FlowKey:
    """Compute canonical order-independent bidirectional 5-tuple flow key."""
    fwd_ep = (packet.src_ip, packet.src_port)
    bwd_ep = (packet.dst_ip, packet.dst_port)
    if fwd_ep <= bwd_ep:
        return (packet.protocol, packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
    return (packet.protocol, packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port)


class FlowAggregator:
    """Assembles passive packets into bounded bidirectional RawNetworkFlow records."""

    def __init__(
        self,
        idle_timeout_sec: float = 60.0,
        max_flow_duration_sec: float = MAX_FLOW_DURATION_SEC,
        fin_timeout_sec: float = 2.0,
        max_active_flows: int = 50_000,
        close_on_tcp_rst: bool = True,
        close_on_single_fin: bool = False,
        window_aggregator: WindowAggregator | None = None,
        default_device_id: str | None = None,
        local_macs: set[str] | frozenset[str] | None = None,
    ) -> None:
        if idle_timeout_sec <= 0.0 or not math.isfinite(idle_timeout_sec):
            raise ValueError("idle_timeout_sec must be positive and finite.")
        if max_flow_duration_sec <= 0.0 or max_flow_duration_sec > MAX_FLOW_DURATION_SEC:
            raise ValueError(f"max_flow_duration_sec must be in (0, {MAX_FLOW_DURATION_SEC}].")
        if fin_timeout_sec < 0.0 or not math.isfinite(fin_timeout_sec):
            raise ValueError("fin_timeout_sec must be non-negative and finite.")
        if max_active_flows < 1:
            raise ValueError("max_active_flows must be >= 1.")

        self.idle_timeout_sec = float(idle_timeout_sec)
        self.max_flow_duration_sec = float(max_flow_duration_sec)
        self.fin_timeout_sec = float(fin_timeout_sec)
        self.max_active_flows = int(max_active_flows)
        self.close_on_tcp_rst = bool(close_on_tcp_rst)
        self.close_on_single_fin = bool(close_on_single_fin)
        self.window_aggregator = window_aggregator or WindowAggregator()
        self.default_device_id = (
            default_device_id.strip() if default_device_id and default_device_id.strip() else None
        )
        self.local_macs: frozenset[str] = frozenset(
            m.strip().lower() for m in (local_macs or ()) if m and m.strip()
        )

        self._active_flows: OrderedDict[FlowKey, FlowAccumulator] = OrderedDict()
        self._flow_seq: int = 0
        self._invalid_packets: int = 0
        self._evicted_flows_capacity: int = 0
        self._latest_ts: float = 0.0

    def __len__(self) -> int:
        return len(self._active_flows)

    @property
    def invalid_packet_count(self) -> int:
        return self._invalid_packets

    @property
    def capacity_evicted_count(self) -> int:
        return self._evicted_flows_capacity

    @property
    def latest_timestamp(self) -> float:
        """Latest packet timestamp observed by this aggregator (0.0 if none)."""
        return self._latest_ts

    def process_packet(self, packet: ParsedPacket) -> list[RawNetworkFlow]:
        """Ingest one packet, returning zero or more completed/expired RawNetworkFlow objects."""
        ok, _ = validate_parsed_packet(packet)
        if not ok:
            self._invalid_packets += 1
            return []

        if packet.timestamp > self._latest_ts:
            self._latest_ts = packet.timestamp

        emitted: list[RawNetworkFlow] = []
        key = make_bidirectional_key(packet)
        acc = self._active_flows.get(key)

        # Enforce idle, FIN-grace, and 24h maximum flow duration limits before adding packet
        if acc is not None:
            idle_expired = (packet.timestamp - acc.last_ts) >= self.idle_timeout_sec
            duration_expired = (packet.timestamp - acc.first_ts) > self.max_flow_duration_sec
            fin_expired = (
                acc.fin_first_ts is not None
                and (packet.timestamp - acc.fin_first_ts) >= self.fin_timeout_sec
            )
            if idle_expired or duration_expired or fin_expired:
                self._active_flows.pop(key, None)
                emitted.append(self._finalize_flow(acc))
                acc = None

        if acc is None:
            if len(self._active_flows) >= self.max_active_flows:
                _, oldest_acc = self._active_flows.popitem(last=False)
                self._evicted_flows_capacity += 1
                emitted.append(self._finalize_flow(oldest_acc))

            acc = self._create_accumulator(key, packet)
            self._active_flows[key] = acc
            is_forward = True
        else:
            self._active_flows.move_to_end(key)
            is_forward = (
                packet.src_ip == acc.src_ip
                and packet.src_port == acc.src_port
                and packet.dst_ip == acc.dst_ip
                and packet.dst_port == acc.dst_port
            )

        acc.add_packet(packet, is_forward=is_forward)

        # Update cross-flow 60s destination-port window only on forward initiator traffic
        if is_forward and packet.protocol in ("TCP", "UDP"):
            win_count = self.window_aggregator.record(acc.src_ip, acc.dst_port, packet.timestamp)
            if win_count > acc.max_unique_dst_ports:
                acc.max_unique_dst_ports = win_count

        # Immediate TCP teardown handling
        should_close = False
        if acc.protocol == "TCP":
            if self.close_on_tcp_rst and acc.rst_seen:
                should_close = True
            elif acc.fwd_fin_seen and acc.bwd_fin_seen:
                should_close = True
            elif self.close_on_single_fin and (acc.fwd_fin_seen or acc.bwd_fin_seen):
                should_close = True

        if should_close:
            self._active_flows.pop(key, None)
            emitted.append(self._finalize_flow(acc))

        return emitted

    def flush_expired(self, now: float | None = None) -> list[RawNetworkFlow]:
        """Emit and remove all flows that exceeded idle, FIN-grace, or max-duration limits."""
        ref_ts = float(now) if now is not None else self._latest_ts
        if ref_ts <= 0.0:
            return []

        expired_keys: list[FlowKey] = []
        for key, acc in self._active_flows.items():
            idle_age = ref_ts - acc.last_ts
            total_age = ref_ts - acc.first_ts
            fin_expired = (
                acc.fin_first_ts is not None and (ref_ts - acc.fin_first_ts) >= self.fin_timeout_sec
            )
            if (
                idle_age >= self.idle_timeout_sec
                or total_age >= self.max_flow_duration_sec
                or fin_expired
            ):
                expired_keys.append(key)

        emitted: list[RawNetworkFlow] = []
        for key in expired_keys:
            acc = self._active_flows.pop(key, None)
            if acc is not None:
                emitted.append(self._finalize_flow(acc))
        return emitted

    def flush_all(self) -> list[RawNetworkFlow]:
        """Emit and clear all currently active flows (e.g., on shutdown)."""
        emitted: list[RawNetworkFlow] = []
        while self._active_flows:
            _, acc = self._active_flows.popitem(last=False)
            emitted.append(self._finalize_flow(acc))
        return emitted

    def _create_accumulator(self, key: FlowKey, packet: ParsedPacket) -> FlowAccumulator:
        self._flow_seq += 1
        digest = hashlib.sha1(
            f"{key[0]}:{packet.src_ip}:{packet.src_port}->{packet.dst_ip}:{packet.dst_port}:{packet.timestamp:.6f}:{self._flow_seq}".encode(
                "utf-8"
            )
        ).hexdigest()[:12]
        flow_id = f"flow-{digest}-{self._flow_seq}"

        dev_id = packet.device_id or self.default_device_id
        verified_mac: str | None = None
        if dev_id is not None:
            identity_status = "configured"
            verified_mac = packet.src_mac
        elif self.local_macs and (packet.src_mac in self.local_macs) ^ (packet.dst_mac in self.local_macs):
            if packet.src_mac in self.local_macs:
                verified_mac = packet.src_mac
                identity_status = "verified_local_outbound"
            else:
                verified_mac = packet.dst_mac
                identity_status = "verified_local_inbound"
        elif packet.protocol == "UDP":
            # Distinguish outbound client -> external DNS/service from inbound server reply;
            # symmetric or peer-to-peer UDP stays unverified_stateless without local_macs.
            if (
                _is_private_or_local_ip(packet.src_ip)
                and _is_global_ip(packet.dst_ip)
                and packet.src_port >= 1024
                and packet.dst_port <= 1023
                and packet.src_mac is not None
            ):
                verified_mac = packet.src_mac
                identity_status = "verified_udp_client"
            elif (
                _is_global_ip(packet.src_ip)
                and _is_private_or_local_ip(packet.dst_ip)
                and packet.src_port <= 1023
                and packet.dst_port >= 1024
                and packet.dst_mac is not None
            ):
                verified_mac = packet.dst_mac
                identity_status = "verified_udp_server_reversed"
            else:
                identity_status = "unverified_stateless"
        elif packet.protocol == "TCP":
            # TCP proof is resolved strictly by SYN / SYN+ACK flags in add_packet()
            identity_status = "unverified_midstream"
        else:
            identity_status = "unverified_stateless"

        return FlowAccumulator(
            flow_id=flow_id,
            key=key,
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            src_port=packet.src_port,
            dst_port=packet.dst_port,
            protocol=packet.protocol,
            interface_name=packet.interface_name or "default",
            first_ts=packet.timestamp,
            last_ts=packet.timestamp,
            src_mac=packet.src_mac,
            dst_mac=packet.dst_mac,
            device_id=dev_id,
            verified_mac=verified_mac,
            identity_status=identity_status,
        )

    def _finalize_flow(self, acc: FlowAccumulator) -> RawNetworkFlow:
        win_count = self.window_aggregator.get_unique_port_count(acc.src_ip, now=acc.last_ts)
        return acc.to_raw_flow(unique_dst_ports_window=win_count)


__all__ = [
    "FlowAccumulator",
    "FlowAggregator",
    "FlowKey",
    "MAX_FLOW_DURATION_MS",
    "MAX_FLOW_DURATION_SEC",
    "OnlineStats",
    "make_bidirectional_key",
]
