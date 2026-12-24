"""Bidirectional O(1) TCP/UDP/ICMP flow aggregation producing RawNetworkFlow records."""

from __future__ import annotations

import hashlib
import ipaddress
import math
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from typing import Iterable, Mapping

from detection.contracts import RawNetworkFlow

from agent.platform_adapter import (
    MAX_IP_PACKET_BYTES,
    ParsedPacket,
    ProtocolName,
    normalize_mac_address,
    normalize_mac_list,
    validate_parsed_packet,
)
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


_RESERVED_DOC_NETS_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_CGNAT_NET_V4 = ipaddress.ip_network("100.64.0.0/10")
_RESERVED_DOC_NET_V6 = ipaddress.ip_network("2001:db8::/32")


def _is_private_or_local_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
        if addr.is_unspecified or addr.is_multicast:
            return False
        if isinstance(addr, ipaddress.IPv4Address):
            if any(addr in net for net in _RESERVED_DOC_NETS_V4):
                return False
            return bool(addr.is_private or addr.is_link_local or addr in _CGNAT_NET_V4)
        if addr in _RESERVED_DOC_NET_V6:
            return False
        return bool(addr.is_private or addr.is_link_local)
    except ValueError:
        return False


def _is_global_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
        if addr.is_unspecified or addr.is_multicast:
            return False
        if isinstance(addr, ipaddress.IPv4Address):
            if any(addr in net for net in _RESERVED_DOC_NETS_V4) or addr in _CGNAT_NET_V4:
                return False
            return bool(addr.is_global)
        if addr in _RESERVED_DOC_NET_V6:
            return False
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
    _saw_fwd_syn: bool = False
    _saw_bwd_syn: bool = False
    _saw_synack: bool = False
    _ambiguous_handshake: bool = False
    _direction_confirmed: bool = False
    _reoriented: bool = False
    _window_recorded: bool = False
    _explicit_packet_device_id: bool = False
    _configured_default_device: bool = False
    _local_mac_verified: bool = False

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

    def reorient_to_reverse(self) -> None:
        """Flip all flow endpoints and directional accumulators to canonical client->server orientation."""
        self.src_ip, self.dst_ip = self.dst_ip, self.src_ip
        self.src_port, self.dst_port = self.dst_port, self.src_port
        self.src_mac, self.dst_mac = self.dst_mac, self.src_mac
        self.total_fwd_packets, self.total_bwd_packets = self.total_bwd_packets, self.total_fwd_packets
        self.total_fwd_bytes, self.total_bwd_bytes = self.total_bwd_bytes, self.total_fwd_bytes
        self.fwd_len_stats, self.bwd_len_stats = self.bwd_len_stats, self.fwd_len_stats
        self.fwd_iat_stats, self.bwd_iat_stats = self.bwd_iat_stats, self.fwd_iat_stats
        self.last_fwd_ts, self.last_bwd_ts = self.last_bwd_ts, self.last_fwd_ts
        self.fwd_fin_seen, self.bwd_fin_seen = self.bwd_fin_seen, self.fwd_fin_seen
        self._saw_fwd_syn, self._saw_bwd_syn = self._saw_bwd_syn, self._saw_fwd_syn
        self._reoriented = not self._reoriented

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
                self._explicit_packet_device_id = True
                if not self._local_mac_verified:
                    self.identity_status = "configured"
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
                self._explicit_packet_device_id = True
                if not self._local_mac_verified:
                    self.identity_status = "configured"
            if self.last_bwd_ts is not None:
                self.bwd_iat_stats.update(max(0.0, (ts - self.last_bwd_ts) * 1000.0))
            self.last_bwd_ts = ts if self.last_bwd_ts is None else max(self.last_bwd_ts, ts)
            self.total_bwd_packets += 1
            self.total_bwd_bytes += int(ip_len)
            self.bwd_len_stats.update(ip_len)

        if self.protocol == "TCP":
            if packet.syn and not packet.ack:
                if is_forward:
                    # Same-direction SYN or SYN retransmission preserves client initiator proof
                    self._saw_fwd_syn = True
                    self._direction_confirmed = True
                    if not self._ambiguous_handshake and not self._local_mac_verified:
                        if self.src_mac is not None:
                            self.verified_mac = self.src_mac
                        elif packet.src_mac is not None:
                            self.verified_mac = packet.src_mac
                        if self._explicit_packet_device_id:
                            self.identity_status = "configured"
                        elif self._configured_default_device:
                            self.identity_status = "configured" if self.verified_mac else "configured_unverified_endpoint"
                        elif self.verified_mac is not None:
                            self.identity_status = (
                                "verified_syn_reversed"
                                if self._reoriented
                                else "verified_syn"
                            )
                        else:
                            self.identity_status = "verified_syn_no_mac"
                else:
                    # Reverse pure SYN when forward SYN already exists => simultaneous open ambiguity
                    self._saw_bwd_syn = True
                    if self._saw_fwd_syn:
                        self._ambiguous_handshake = True
                        self._direction_confirmed = False
                        if not self._local_mac_verified:
                            self.verified_mac = None
                        self.identity_status = "ambiguous_simultaneous_syn"
            elif packet.syn and packet.ack and not self._ambiguous_handshake:
                self._saw_synack = True
                self._direction_confirmed = True
                if not self._saw_fwd_syn and not self._local_mac_verified:
                    client_mac = self.src_mac if self.src_mac is not None else (
                        packet.src_mac if is_forward else packet.dst_mac
                    )
                    if client_mac is not None:
                        self.verified_mac = client_mac
                    if self._explicit_packet_device_id:
                        self.identity_status = "configured"
                    elif self._configured_default_device:
                        self.identity_status = "configured" if self.verified_mac else "configured_unverified_endpoint"
                    elif self.verified_mac is not None:
                        self.identity_status = (
                            "verified_synack_reversed" if not is_forward else "verified_synack_client"
                        )
                    else:
                        self.identity_status = "verified_synack_no_mac"
            elif (
                not self._saw_fwd_syn
                and not self._saw_bwd_syn
                and not self._saw_synack
                and not self._local_mac_verified
            ):
                self.verified_mac = None
                if self._explicit_packet_device_id:
                    self.identity_status = "configured"
                elif self._configured_default_device:
                    self.identity_status = "configured_unverified_endpoint"
                else:
                    self.identity_status = "unverified_midstream"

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
            identity_status=self.identity_status,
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
        local_macs: Iterable[str] | None = None,
        device_mac_map: Mapping[str, str] | None = None,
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
        self.local_macs: frozenset[str] = frozenset(normalize_mac_list(local_macs))
        clean_map: dict[str, str] = {}
        for raw_mac, raw_dev in (device_mac_map or {}).items():
            norm = normalize_mac_address(raw_mac)
            dev_str = str(raw_dev or "").strip()
            if norm is None or not dev_str:
                raise ValueError(f"Invalid device_mac_map entry: {raw_mac!r} -> {raw_dev!r}")
            clean_map[norm] = dev_str
        self.device_mac_map: dict[str, str] = clean_map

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
            is_forward = (
                packet.src_ip == acc.src_ip
                and packet.src_port == acc.src_port
                and packet.dst_ip == acc.dst_ip
                and packet.dst_port == acc.dst_port
            )
        else:
            self._active_flows.move_to_end(key)
            is_forward = (
                packet.src_ip == acc.src_ip
                and packet.src_port == acc.src_port
                and packet.dst_ip == acc.dst_ip
                and packet.dst_port == acc.dst_port
            )
            # Reorient multi-packet unconfirmed TCP flows once handshake proof resolves initiator
            if (
                acc.protocol == "TCP"
                and not acc._direction_confirmed
                and not acc._ambiguous_handshake
            ):
                if packet.syn and not packet.ack and not is_forward:
                    acc.reorient_to_reverse()
                    is_forward = True
                elif packet.syn and packet.ack and is_forward:
                    acc.reorient_to_reverse()
                    is_forward = False

        acc.add_packet(packet, is_forward=is_forward)

        # Update cross-flow 60s destination-port window only after canonical client direction is confirmed
        if (
            acc.protocol in ("TCP", "UDP")
            and acc._direction_confirmed
            and not acc._ambiguous_handshake
            and (is_forward or not acc._window_recorded)
        ):
            win_count = self.window_aggregator.record(acc.src_ip, acc.dst_port, packet.timestamp)
            acc._window_recorded = True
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

        pkt_src_mac = normalize_mac_address(packet.src_mac) if packet.src_mac else None
        pkt_dst_mac = normalize_mac_address(packet.dst_mac) if packet.dst_mac else None
        in_local_src = pkt_src_mac is not None and (pkt_src_mac in self.local_macs or pkt_src_mac in self.device_mac_map)
        in_local_dst = pkt_dst_mac is not None and (pkt_dst_mac in self.local_macs or pkt_dst_mac in self.device_mac_map)

        initial_reversed = False
        local_mac_verified = False
        verified_mac: str | None = None
        direction_confirmed = False
        identity_status = "unverified_stateless"

        matched_local_mac: str | None = None
        if in_local_src ^ in_local_dst:
            local_mac_verified = True
            direction_confirmed = True
            if in_local_src:
                matched_local_mac = pkt_src_mac
                verified_mac = pkt_src_mac
                identity_status = "verified_local_outbound"
            else:
                matched_local_mac = pkt_dst_mac
                verified_mac = pkt_dst_mac
                identity_status = "verified_local_inbound"
                initial_reversed = True
        elif packet.protocol == "TCP":
            if packet.syn and not packet.ack:
                direction_confirmed = True
                if pkt_src_mac is not None:
                    verified_mac = pkt_src_mac
                    identity_status = "verified_syn"
                else:
                    identity_status = "verified_syn_no_mac"
            elif packet.syn and packet.ack:
                # Server SYN+ACK observed first -> flip canonical flow to client->server immediately
                initial_reversed = True
                direction_confirmed = True
                if pkt_dst_mac is not None:
                    verified_mac = pkt_dst_mac
                    identity_status = "verified_synack_reversed"
                else:
                    identity_status = "verified_synack_no_mac"
            else:
                identity_status = "unverified_midstream"
        elif packet.protocol == "UDP":
            # Only conservative outbound private/local ephemeral client -> public well-known service
            # establishes client role without independent local_macs evidence; unsolicited inbound UDP
            # from remote well-known ports stays unverified_stateless.
            if (
                _is_private_or_local_ip(packet.src_ip)
                and _is_global_ip(packet.dst_ip)
                and packet.src_port >= 1024
                and packet.dst_port <= 1023
            ):
                direction_confirmed = True
                if pkt_src_mac is not None:
                    verified_mac = pkt_src_mac
                    identity_status = "verified_udp_client"
                else:
                    identity_status = "verified_udp_client_no_mac"
            else:
                identity_status = "unverified_stateless"

        # Resolve logical configured device_id safely without merging unrelated endpoints or stamping server MACs
        explicit_pkt_dev = packet.device_id.strip() if packet.device_id and packet.device_id.strip() else None
        dev_id: str | None = None
        configured_default = False

        if matched_local_mac is not None and matched_local_mac in self.device_mac_map:
            dev_id = self.device_mac_map[matched_local_mac]
            identity_status = "configured"
        elif explicit_pkt_dev is not None:
            dev_id = explicit_pkt_dev
            if not local_mac_verified and not direction_confirmed:
                verified_mac = None
            identity_status = "configured"
        elif self.default_device_id is not None:
            configured_known_macs = self.local_macs | frozenset(self.device_mac_map.keys())
            if len(configured_known_macs) == 1:
                if matched_local_mac is not None:
                    dev_id = self.default_device_id
                    configured_default = True
                    identity_status = "configured"
            elif len(configured_known_macs) > 1:
                # Never collapse multiple configured local MACs under one default_device_id
                dev_id = None
            else:
                dev_id = self.default_device_id
                configured_default = True
                if not direction_confirmed:
                    verified_mac = None
                    identity_status = "configured_unverified_endpoint"
                else:
                    identity_status = "configured" if verified_mac is not None else "configured_unverified_endpoint"

        if initial_reversed:
            acc_src_ip, acc_dst_ip = packet.dst_ip, packet.src_ip
            acc_src_port, acc_dst_port = packet.dst_port, packet.src_port
            acc_src_mac, acc_dst_mac = pkt_dst_mac, pkt_src_mac
        else:
            acc_src_ip, acc_dst_ip = packet.src_ip, packet.dst_ip
            acc_src_port, acc_dst_port = packet.src_port, packet.dst_port
            acc_src_mac, acc_dst_mac = pkt_src_mac, pkt_dst_mac

        return FlowAccumulator(
            flow_id=flow_id,
            key=key,
            src_ip=acc_src_ip,
            dst_ip=acc_dst_ip,
            src_port=acc_src_port,
            dst_port=acc_dst_port,
            protocol=packet.protocol,
            interface_name=packet.interface_name or "default",
            first_ts=packet.timestamp,
            last_ts=packet.timestamp,
            src_mac=acc_src_mac,
            dst_mac=acc_dst_mac,
            device_id=dev_id,
            verified_mac=verified_mac,
            identity_status=identity_status,
            _direction_confirmed=direction_confirmed,
            _reoriented=initial_reversed,
            _explicit_packet_device_id=explicit_pkt_dev is not None,
            _configured_default_device=configured_default,
            _local_mac_verified=local_mac_verified,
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
