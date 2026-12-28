"""Cross-platform packet capture, interface discovery, and OS backend adapters.

Supports Windows (Npcap/WinPcap via Scapy), Linux (AF_PACKET/libpcap via Scapy),
and macOS (BPF/libpcap via Scapy) in strictly passive monitoring mode.
"""

from __future__ import annotations

import ctypes.util
import errno
import inspect
import ipaddress
import logging
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Protocol, Sequence, runtime_checkable

ProtocolName = Literal["TCP", "UDP", "ICMP", "OTHER"]
DeploymentMode = Literal["endpoint", "network_sensor"]

MAX_IP_PACKET_BYTES = 65_535

logger = logging.getLogger(__name__)


class CaptureError(RuntimeError):
    """Base exception for network capture and adapter failures."""


class CaptureDependencyError(CaptureError):
    """Raised when a required capture dependency (e.g., Scapy, Npcap, libpcap) is missing."""


class CapturePermissionError(CaptureError):
    """Raised when the process lacks privileges to capture packets on an interface."""


class InterfaceNotFoundError(CaptureError):
    """Raised when a requested network interface does not exist or is unavailable."""


class CaptureBackendError(CaptureError):
    """Raised when the underlying packet capture backend fails at runtime."""


@dataclass(frozen=True)
class InterfaceInfo:
    """Cross-platform network interface descriptor."""

    name: str
    description: str = ""
    addresses: tuple[str, ...] = ()
    is_up: bool = True
    is_loopback: bool = False
    mac_address: str | None = None


_MAC_HEX_RE = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac_address(raw_mac: Any) -> str | None:
    """Normalize valid unicast IEEE 802 MAC address strings to ``aa:bb:cc:dd:ee:ff``."""
    if raw_mac is None:
        return None
    cleaned = str(raw_mac).strip().lower().replace(":", "").replace("-", "").replace(".", "")
    if not _MAC_HEX_RE.match(cleaned):
        return None
    if cleaned in ("000000000000", "ffffffffffff"):
        return None
    first_octet = int(cleaned[:2], 16)
    # Reject multicast/group L2 destination/source frames as device identifiers
    if first_octet & 0x01:
        return None
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered_mac(mac: str | None) -> bool:
    """Return True if a MAC carries the IEEE 802 LAA bit (often randomized OS MACs)."""
    norm = normalize_mac_address(mac)
    if norm is None:
        return False
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02)


def normalize_mac_list(raw_macs: Iterable[Any] | None) -> tuple[str, ...]:
    """Normalize configured local MAC strings, rejecting malformed or multicast/broadcast values."""
    if not raw_macs:
        return ()
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_macs:
        text = "" if item is None else str(item).strip()
        if not text:
            raise ValueError("Empty/whitespace MAC entry is not permitted in local_macs.")
        norm = normalize_mac_address(text)
        if norm is None:
            raise ValueError(f"Invalid or non-unicast MAC address in local_macs: {item!r}")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return tuple(cleaned)


@dataclass(frozen=True)
class ParsedPacket:
    """Normalized L2/L3/L4 packet metadata (strictly passive: never stores L4 payload).

    Attributes:
        timestamp: Packet arrival timestamp in epoch seconds.
        src_ip: Source IPv4/IPv6 address string.
        dst_ip: Destination IPv4/IPv6 address string.
        src_port: Transport source port (0 for non-TCP/UDP).
        dst_port: Transport destination port (0 for non-TCP/UDP).
        protocol: Canonical protocol literal ("TCP", "UDP", "ICMP", "OTHER").
        ip_len: IP-layer total length in bytes (L3 header + L4 header + L4 payload),
            excluding L2 Ethernet framing and clamped to [0, 65535].
        syn: TCP SYN flag.
        ack: TCP ACK flag.
        fin: TCP FIN flag.
        rst: TCP RST flag.
        psh: TCP PSH flag.
        interface_name: Capture interface name.
        src_mac: Optional normalized source MAC from L2 Ethernet frame (interface identity only).
        dst_mac: Optional normalized destination MAC from L2 Ethernet frame.
        device_id: Optional configured stable endpoint identifier.
    """

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: ProtocolName
    ip_len: int
    syn: bool = False
    ack: bool = False
    fin: bool = False
    rst: bool = False
    psh: bool = False
    interface_name: str = "default"
    src_mac: str | None = None
    dst_mac: str | None = None
    device_id: str | None = None


PacketCallback = Callable[[ParsedPacket], None]


@runtime_checkable
class CaptureBackend(Protocol):
    """Backend protocol for live or synthetic packet sources."""

    def start(
        self,
        interface: str,
        on_packet: PacketCallback,
        bpf_filter: str | None = None,
        promiscuous: bool = False,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        """Start capturing packets asynchronously and forward them to ``on_packet``."""
        ...

    def stop(self) -> None:
        """Stop packet capture and release OS capture handles."""
        ...

    @property
    def is_running(self) -> bool:
        """Return True while the backend is actively capturing."""
        ...

    def get_stats(self) -> dict[str, int | None]:
        """Return backend diagnostics (e.g., packets_dropped, ignored_packets)."""
        ...


def normalize_os_name(system_name: str | None = None) -> Literal["windows", "linux", "macos", "unknown"]:
    """Return canonical lowercase OS identifier."""
    raw = (system_name if system_name is not None else platform.system()).strip().lower()
    if raw.startswith("win"):
        return "windows"
    if raw == "linux":
        return "linux"
    if raw in ("darwin", "macos", "mac"):
        return "macos"
    return "unknown"


def validate_parsed_packet(packet: ParsedPacket) -> tuple[bool, str | None]:
    """Validate structural integrity of a ParsedPacket."""
    if not isinstance(packet.timestamp, (int, float)) or not math.isfinite(packet.timestamp) or packet.timestamp < 0.0:
        return False, "Invalid packet timestamp."
    if not packet.src_ip or not packet.dst_ip:
        return False, "Missing source or destination IP."
    try:
        ipaddress.ip_address(packet.src_ip)
        ipaddress.ip_address(packet.dst_ip)
    except ValueError:
        return False, "Malformed IP address."
    if not (0 <= packet.src_port <= 65535 and 0 <= packet.dst_port <= 65535):
        return False, "Port out of valid [0, 65535] range."
    if packet.protocol not in ("TCP", "UDP", "ICMP", "OTHER"):
        return False, f"Unsupported protocol label: {packet.protocol!r}"
    if packet.ip_len < 0:
        return False, "Negative IP packet length."
    if packet.src_mac is not None and normalize_mac_address(packet.src_mac) is None:
        return False, f"Malformed or invalid unicast src_mac: {packet.src_mac!r}"
    if packet.dst_mac is not None and normalize_mac_address(packet.dst_mac) is None:
        return False, f"Malformed or invalid unicast dst_mac: {packet.dst_mac!r}"
    return True, None


def _extract_tcp_flags(tcp_layer: Any) -> tuple[bool, bool, bool, bool, bool]:
    """Extract (syn, ack, fin, rst, psh) booleans from a Scapy TCP layer."""
    flags = getattr(tcp_layer, "flags", 0)
    try:
        mask = int(flags)
        return (
            bool(mask & 0x02),  # SYN
            bool(mask & 0x10),  # ACK
            bool(mask & 0x01),  # FIN
            bool(mask & 0x04),  # RST
            bool(mask & 0x08),  # PSH
        )
    except (TypeError, ValueError):
        flag_str = str(flags)
        return (
            "S" in flag_str,
            "A" in flag_str,
            "F" in flag_str,
            "R" in flag_str,
            "P" in flag_str,
        )


def _extract_l2_macs(packet: Any) -> tuple[str | None, str | None]:
    """Passively extract normalized source and destination MAC addresses if an L2 Ethernet header exists."""
    for layer_name in ("Ether", "Dot3"):
        try:
            has_l2 = hasattr(packet, "haslayer") and packet.haslayer(layer_name)
        except Exception:
            has_l2 = False
        if has_l2:
            l2 = packet.getlayer(layer_name)
            return (
                normalize_mac_address(getattr(l2, "src", None)),
                normalize_mac_address(getattr(l2, "dst", None)),
            )
    return None, None


def parse_raw_packet_bytes(
    raw_bytes: bytes,
    *,
    timestamp: float,
    linktype: int = 1,
    interface_name: str = "default",
    device_id: str | None = None,
) -> ParsedPacket | None:
    """Fast O(1)-allocation L2/L3/L4 packet header parser matching parse_scapy_packet() semantics."""
    buf = raw_bytes
    n = len(buf)
    if not math.isfinite(timestamp) or timestamp < 0.0:
        timestamp = time.time()

    src_mac: str | None = None
    dst_mac: str | None = None
    l3_off = 0
    ether_type: int | None = None

    if linktype == 1:  # DLT_EN10MB (Ethernet)
        if n < 14:
            return None
        dst_mac = normalize_mac_address(":".join(f"{b:02x}" for b in buf[0:6]))
        src_mac = normalize_mac_address(":".join(f"{b:02x}" for b in buf[6:12]))
        ether_type = int.from_bytes(buf[12:14], "big")
        l3_off = 14
        # Handle 802.1Q / QinQ VLAN tags
        while ether_type in (0x8100, 0x88A8) and l3_off + 4 <= n:
            ether_type = int.from_bytes(buf[l3_off + 2 : l3_off + 4], "big")
            l3_off += 4
    elif linktype == 113:  # DLT_LINUX_SLL
        if n < 16:
            return None
        ether_type = int.from_bytes(buf[14:16], "big")
        l3_off = 16
    elif linktype in (12, 101):  # DLT_RAW (Raw IPv4/IPv6)
        if n < 1:
            return None
        ip_ver = buf[0] >> 4
        ether_type = 0x0800 if ip_ver == 4 else (0x86DD if ip_ver == 6 else None)
        l3_off = 0
    else:
        return None

    import socket

    if ether_type == 0x0800:  # IPv4
        if l3_off + 20 > n:
            return None
        ihl = (buf[l3_off] & 0x0F) * 4
        if ihl < 20 or l3_off + ihl > n:
            return None
        tot_len = int.from_bytes(buf[l3_off + 2 : l3_off + 4], "big")
        ip_len = tot_len if tot_len > 0 else (n - l3_off)
        proto_num = buf[l3_off + 9]
        src_ip = socket.inet_ntop(socket.AF_INET, buf[l3_off + 12 : l3_off + 16])
        dst_ip = socket.inet_ntop(socket.AF_INET, buf[l3_off + 16 : l3_off + 20])
        l4_off = l3_off + ihl
    elif ether_type == 0x86DD:  # IPv6
        if l3_off + 40 > n:
            return None
        plen = int.from_bytes(buf[l3_off + 4 : l3_off + 6], "big")
        ip_len = 40 + plen if plen > 0 else (n - l3_off)
        proto_num = buf[l3_off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, buf[l3_off + 8 : l3_off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, buf[l3_off + 24 : l3_off + 40])
        l4_off = l3_off + 40
    else:
        return None

    ip_len = max(0, min(MAX_IP_PACKET_BYTES, int(ip_len)))
    protocol: ProtocolName = "OTHER"
    src_port = 0
    dst_port = 0
    syn = ack = fin = rst = psh = False

    if proto_num == 6:
        protocol = "TCP"
        if l4_off + 4 <= n:
            src_port = int.from_bytes(buf[l4_off : l4_off + 2], "big")
            dst_port = int.from_bytes(buf[l4_off + 2 : l4_off + 4], "big")
        if l4_off + 14 <= n:
            flags = buf[l4_off + 13]
            fin = bool(flags & 0x01)
            syn = bool(flags & 0x02)
            rst = bool(flags & 0x04)
            psh = bool(flags & 0x08)
            ack = bool(flags & 0x10)
    elif proto_num == 17:
        protocol = "UDP"
        if l4_off + 4 <= n:
            src_port = int.from_bytes(buf[l4_off : l4_off + 2], "big")
            dst_port = int.from_bytes(buf[l4_off + 2 : l4_off + 4], "big")
    elif proto_num in (1, 58):
        protocol = "ICMP"

    parsed = ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=max(0, min(65535, src_port)),
        dst_port=max(0, min(65535, dst_port)),
        protocol=protocol,
        ip_len=ip_len,
        syn=syn,
        ack=ack,
        fin=fin,
        rst=rst,
        psh=psh,
        interface_name=interface_name or "default",
        src_mac=src_mac,
        dst_mac=dst_mac,
        device_id=device_id.strip() if device_id and device_id.strip() else None,
    )
    ok, _ = validate_parsed_packet(parsed)
    return parsed if ok else None


def parse_scapy_packet(
    packet: Any,
    interface_name: str = "default",
    device_id: str | None = None,
) -> ParsedPacket | None:
    """Parse a Scapy packet into a passive ParsedPacket without copying payload bytes.

    Extracts L2 source/destination MAC addresses passively when an Ethernet/802.3 header
    is present, and degrades safely to ``src_mac=None`` for pure L3 packets.
    IP byte length strictly measures IP-layer total length (L3 + L4 + payload),
    excluding L2 Ethernet framing and clamped to [0, 65535] to handle TSO/GSO frames.
    """
    if packet is None:
        return None

    try:
        raw_ts = getattr(packet, "time", None)
        timestamp = float(raw_ts) if raw_ts is not None else time.time()
        if not math.isfinite(timestamp) or timestamp < 0.0:
            timestamp = time.time()

        src_mac, dst_mac = _extract_l2_macs(packet)

        ip_layer = None
        is_ipv6 = False
        if packet.haslayer("IP"):
            ip_layer = packet.getlayer("IP")
        elif packet.haslayer("IPv6"):
            ip_layer = packet.getlayer("IPv6")
            is_ipv6 = True
        else:
            return None

        src_ip = str(getattr(ip_layer, "src", "") or "")
        dst_ip = str(getattr(ip_layer, "dst", "") or "")
        if not src_ip or not dst_ip:
            return None

        # L3 total length excluding L2 header (handle TSO ip.len/ipv6.plen == 0 offload edge case)
        if is_ipv6:
            plen = getattr(ip_layer, "plen", None)
            if plen is not None and int(plen) > 0:
                ip_len = 40 + int(plen)
            elif hasattr(ip_layer, "__len__") and len(ip_layer) > 40:
                ip_len = len(ip_layer)
            elif plen is not None and int(plen) == 0:
                ip_len = 40
            elif hasattr(ip_layer, "__len__"):
                ip_len = len(ip_layer)
            else:
                ip_len = 0
        else:
            raw_len = getattr(ip_layer, "len", None)
            if raw_len is not None and int(raw_len) > 0:
                ip_len = int(raw_len)
            elif hasattr(ip_layer, "__len__"):
                ip_len = len(ip_layer)
            else:
                ip_len = 0
        ip_len = max(0, min(MAX_IP_PACKET_BYTES, int(ip_len)))

        protocol: ProtocolName = "OTHER"
        src_port = 0
        dst_port = 0
        syn = ack = fin = rst = psh = False

        if packet.haslayer("TCP"):
            tcp_layer = packet.getlayer("TCP")
            protocol = "TCP"
            src_port = int(getattr(tcp_layer, "sport", 0) or 0)
            dst_port = int(getattr(tcp_layer, "dport", 0) or 0)
            syn, ack, fin, rst, psh = _extract_tcp_flags(tcp_layer)
        elif packet.haslayer("UDP"):
            udp_layer = packet.getlayer("UDP")
            protocol = "UDP"
            src_port = int(getattr(udp_layer, "sport", 0) or 0)
            dst_port = int(getattr(udp_layer, "dport", 0) or 0)
        elif any(
            packet.haslayer(layer)
            for layer in (
                "ICMP",
                "ICMPv6EchoRequest",
                "ICMPv6EchoReply",
                "ICMPv6ND_NS",
                "ICMPv6ND_NA",
                "ICMPv6DestUnreach",
                "ICMPv6TimeExceeded",
                "ICMPv6PacketTooBig",
            )
        ):
            protocol = "ICMP"
        else:
            proto_num = getattr(ip_layer, "nh" if is_ipv6 else "proto", None)
            if proto_num in (1, 58):
                protocol = "ICMP"
            elif proto_num == 6:
                protocol = "TCP"
            elif proto_num == 17:
                protocol = "UDP"

        parsed = ParsedPacket(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=max(0, min(65535, src_port)),
            dst_port=max(0, min(65535, dst_port)),
            protocol=protocol,
            ip_len=ip_len,
            syn=syn,
            ack=ack,
            fin=fin,
            rst=rst,
            psh=psh,
            interface_name=interface_name or "default",
            src_mac=src_mac,
            dst_mac=dst_mac,
            device_id=device_id.strip() if device_id and device_id.strip() else None,
        )
        ok, _ = validate_parsed_packet(parsed)
        return parsed if ok else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def classify_capture_exception(exc: Exception, os_name: str, interface: str) -> CaptureError:
    """Translate low-level Scapy/OS errors into clear permission, dependency, or interface errors."""
    if isinstance(exc, CaptureError):
        return exc

    msg = str(exc)
    lower = msg.lower()

    if isinstance(exc, ImportError) or any(
        token in lower for token in ("npcap", "winpcap", "libpcap", "wpcap", "pcap not found", "no module named 'scapy'")
    ):
        if os_name == "windows":
            hint = "Install Scapy (`pip install scapy`) and Npcap (https://npcap.com/) with WinPcap API-compatible mode."
        elif os_name == "linux":
            hint = "Install Scapy (`pip install scapy`) and libpcap (`sudo apt install libpcap-dev` or equivalent)."
        elif os_name == "macos":
            hint = "Install Scapy (`pip install scapy`) and ensure macOS libpcap is available."
        else:
            hint = "Install Scapy (`pip install scapy`) and system libpcap."
        return CaptureDependencyError(f"Packet capture dependency unavailable on {os_name}: {msg}. {hint}")

    is_perm = isinstance(exc, PermissionError)
    if isinstance(exc, OSError) and exc.errno in (errno.EPERM, errno.EACCES):
        is_perm = True
    if any(
        token in lower
        for token in (
            "permission denied",
            "operation not permitted",
            "access is denied",
            "/dev/bpf",
            "cap_net_raw",
            "requires administrator",
            "you don't have permission",
        )
    ):
        is_perm = True

    if is_perm:
        if os_name == "linux":
            remedy = (
                "Run with elevated privileges or grant capabilities: "
                "`sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`."
            )
        elif os_name == "macos":
            remedy = (
                "Run with `sudo` or install Wireshark/ChmodBPF so `/dev/bpf*` is readable by your user."
            )
        elif os_name == "windows":
            remedy = (
                "Run Python in an Administrator terminal or reinstall Npcap without restricting capture to Administrators."
            )
        else:
            remedy = "Run with sufficient OS packet-capture privileges."
        return CapturePermissionError(
            f"Permission denied capturing on interface '{interface}' ({os_name}): {msg}. {remedy}"
        )

    if (
        any(
            token in lower
            for token in (
                "no such device",
                "no such file or directory",
                "unknown interface",
                "interface not found",
                "cannot find interface",
                "device not found",
                "is not a valid interface",
            )
        )
        or re.search(r"interface\s+.+\s+not found", lower) is not None
    ):
        return InterfaceNotFoundError(f"Interface '{interface}' is unavailable on {os_name}: {msg}")

    return CaptureBackendError(f"Capture backend error on '{interface}' ({os_name}): {msg}")


class ScapyCaptureBackend:
    """Scapy AsyncSniffer backend configured for passive, bounded-memory capture."""

    def __init__(self, os_name: str | None = None) -> None:
        self._os_name = normalize_os_name(os_name)
        self._lock = threading.Lock()
        self._sniffer: Any = None
        self._running = False
        self._ignored_packets = 0
        self._callback_errors = 0
        self._interface = "default"

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def get_stats(self) -> dict[str, int | None]:
        with self._lock:
            return {
                "packets_dropped": None,
                "ignored_packets": self._ignored_packets,
                "callback_errors": self._callback_errors,
            }

    def _import_scapy(self) -> tuple[Any, Any]:
        try:
            from scapy.all import AsyncSniffer, conf  # type: ignore[import-untyped]
        except Exception as exc:
            raise classify_capture_exception(exc, self._os_name, self._interface) from exc
        return AsyncSniffer, conf

    def start(
        self,
        interface: str,
        on_packet: PacketCallback,
        bpf_filter: str | None = None,
        promiscuous: bool = False,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        with self._lock:
            if self._running:
                return
            self._interface = interface
            self._ignored_packets = 0
            self._callback_errors = 0

            AsyncSniffer, conf = self._import_scapy()
            try:
                conf.sniff_promisc = bool(promiscuous)
                if self._os_name == "windows" and hasattr(conf, "use_pcap"):
                    conf.use_pcap = True
            except Exception as exc:
                raise classify_capture_exception(exc, self._os_name, interface) from exc

            def _handle_raw(pkt: Any) -> None:
                parsed = parse_scapy_packet(pkt, interface_name=interface)
                if parsed is None:
                    with self._lock:
                        self._ignored_packets += 1
                    return
                try:
                    on_packet(parsed)
                except Exception as cb_exc:
                    with self._lock:
                        self._callback_errors += 1
                    logger.warning("Packet callback error on '%s': %s", interface, cb_exc)
                    if on_error is not None:
                        on_error(cb_exc)

            started_event = threading.Event()
            kwargs: dict[str, Any] = {
                "iface": interface,
                "prn": _handle_raw,
                "store": False,  # Crucial: never retain raw packets in Scapy memory
                "promisc": bool(promiscuous),
            }
            if bpf_filter:
                kwargs["filter"] = bpf_filter
            try:
                run_target = getattr(AsyncSniffer, "_run", None)
                if run_target is not None and "started_callback" in inspect.signature(run_target).parameters:
                    kwargs["started_callback"] = started_event.set
            except (TypeError, ValueError):
                pass

            try:
                sniffer = AsyncSniffer(**kwargs)
                sniffer.start()
                sniffer_thread = getattr(sniffer, "thread", None)
                if sniffer_thread is not None:
                    deadline = time.monotonic() + 1.5
                    while time.monotonic() < deadline:
                        if getattr(sniffer, "exception", None) is not None:
                            break
                        if started_event.is_set() or not sniffer_thread.is_alive():
                            break
                        time.sleep(0.01)
                async_exc = getattr(sniffer, "exception", None)
                if async_exc is not None:
                    raise async_exc
            except Exception as exc:
                self._sniffer = None
                self._running = False
                raise classify_capture_exception(exc, self._os_name, interface) from exc

            self._sniffer = sniffer
            self._running = True

    def stop(self) -> None:
        with self._lock:
            sniffer = self._sniffer
            self._sniffer = None
            was_running = self._running
            self._running = False

        if sniffer is not None and was_running:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=True)
            except Exception:
                # Best-effort shutdown; avoid raising during cleanup
                pass


class PlatformAdapter:
    """Cross-platform network interface discovery and backend factory."""

    def __init__(self, os_name: str | None = None) -> None:
        self.os_name = normalize_os_name(os_name)

    def list_interfaces(self) -> list[InterfaceInfo]:
        """Discover available network interfaces without requiring elevated privileges."""
        interfaces = self._list_via_psutil()
        if interfaces:
            return interfaces

        interfaces = self._list_via_scapy()
        if interfaces:
            return interfaces

        return self._list_via_os_fallback()

    def _list_via_psutil(self) -> list[InterfaceInfo]:
        try:
            import psutil  # type: ignore[import-untyped]
        except ImportError:
            return []

        try:
            addrs_map = psutil.net_if_addrs()
            stats_map = psutil.net_if_stats()
        except Exception:
            return []

        results: list[InterfaceInfo] = []
        link_family = getattr(psutil, "AF_LINK", None)
        packet_family = getattr(socket, "AF_PACKET", None)

        for name, addr_list in addrs_map.items():
            ip_addrs: list[str] = []
            mac: str | None = None
            is_loopback = name.lower().startswith("lo")
            for addr in addr_list:
                if addr.family in (socket.AF_INET, socket.AF_INET6):
                    clean_ip = addr.address.split("%", 1)[0]
                    if clean_ip:
                        ip_addrs.append(clean_ip)
                        try:
                            if ipaddress.ip_address(clean_ip).is_loopback:
                                is_loopback = True
                        except ValueError:
                            pass
                elif addr.family in (link_family, packet_family):
                    mac = addr.address or mac

            st = stats_map.get(name)
            is_up = bool(st.isup) if st is not None else True
            results.append(
                InterfaceInfo(
                    name=name,
                    description=name,
                    addresses=tuple(ip_addrs),
                    is_up=is_up,
                    is_loopback=is_loopback,
                    mac_address=mac,
                )
            )
        return results

    def _list_via_scapy(self) -> list[InterfaceInfo]:
        try:
            from scapy.all import get_if_list  # type: ignore[import-untyped]
        except ImportError:
            return []

        results: list[InterfaceInfo] = []
        if self.os_name == "windows":
            try:
                from scapy.arch.windows import get_windows_if_list  # type: ignore[import-untyped]

                try:
                    raw_if_list = [str(item) for item in get_if_list()]
                except Exception:
                    raw_if_list = []

                npf_entries = [x.lower() for x in raw_if_list if "\\device\\npf_" in x.lower()]
                has_npf_filter = bool(npf_entries)
                has_npf_loopback = any("npf_loopback" in x for x in npf_entries)
                filter_markers = (
                    "-wfp native mac layer",
                    "-npcap packet driver",
                    "-qos packet scheduler",
                    "-wfp 802.3 mac layer",
                )

                win_entries = list(get_windows_if_list())
                for entry in win_entries:
                    name = str(entry.get("name") or entry.get("guid") or "")
                    if not name:
                        continue
                    ips = tuple(str(ip) for ip in entry.get("ips", []) if ip)
                    guid = str(entry.get("guid") or "").strip().lower()
                    is_loop = "loopback" in name.lower() or any(ip in ("127.0.0.1", "::1") for ip in ips)
                    if has_npf_filter:
                        guid_match = bool(guid and any(guid in x for x in npf_entries))
                        loop_match = is_loop and has_npf_loopback
                        if not guid_match and not loop_match:
                            continue
                    if not ips and any(marker in name.lower() for marker in filter_markers):
                        continue
                    results.append(
                        InterfaceInfo(
                            name=name,
                            description=str(entry.get("description") or name),
                            addresses=ips,
                            is_up=True,
                            is_loopback=is_loop,
                            mac_address=entry.get("mac"),
                        )
                    )
                if results:
                    return results
            except Exception:
                pass

        try:
            for name in get_if_list():
                is_loop = str(name).lower().startswith("lo")
                results.append(InterfaceInfo(name=str(name), description=str(name), is_loopback=is_loop))
        except Exception:
            return []
        return results

    def _list_via_os_fallback(self) -> list[InterfaceInfo]:
        results: list[InterfaceInfo] = []
        if self.os_name == "linux":
            try:
                from pathlib import Path

                net_dir = Path("/sys/class/net")
                if net_dir.is_dir():
                    for item in sorted(net_dir.iterdir()):
                        name = item.name
                        oper_file = item / "operstate"
                        is_up = True
                        if oper_file.is_file():
                            state = oper_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
                            is_up = state in ("up", "unknown")
                        results.append(
                            InterfaceInfo(
                                name=name,
                                description=name,
                                is_up=is_up,
                                is_loopback=name == "lo",
                            )
                        )
                    return results
            except OSError:
                pass

        if self.os_name == "macos" and shutil.which("ifconfig"):
            try:
                out = subprocess.check_output(["ifconfig", "-l"], text=True, timeout=2.0)
                for name in out.strip().split():
                    results.append(
                        InterfaceInfo(
                            name=name,
                            description=name,
                            is_up=True,
                            is_loopback=name.startswith("lo"),
                        )
                    )
                if results:
                    return results
            except Exception:
                pass

        # Standard-library cross-platform fallback (Windows, Linux, macOS)
        if hasattr(socket, "if_nameindex"):
            try:
                for _, name in socket.if_nameindex():
                    is_loop = name.lower().startswith("lo") or "loopback" in name.lower()
                    results.append(
                        InterfaceInfo(
                            name=name,
                            description=name,
                            is_up=True,
                            is_loopback=is_loop,
                        )
                    )
            except Exception:
                pass
        return results

    def resolve_interface(
        self,
        interface: str | None = None,
        interfaces: Sequence[InterfaceInfo] | None = None,
    ) -> InterfaceInfo:
        """Resolve an interface name (or auto-select the best active NIC).

        Raises:
            InterfaceNotFoundError: If no matching or usable interface is available.
        """
        discovered = list(interfaces) if interfaces is not None else self.list_interfaces()
        if not discovered:
            raise InterfaceNotFoundError(
                f"No network interfaces discovered on {self.os_name}."
            )

        if interface is not None and interface.strip().lower() not in ("", "auto"):
            target = interface.strip()
            if self.os_name == "linux" and target == "any":
                return InterfaceInfo(name="any", description="Linux cooked-mode any", is_up=True)
            for info in discovered:
                if info.name == target or info.description == target:
                    if not info.is_up:
                        raise InterfaceNotFoundError(
                            f"Network interface '{target}' exists on {self.os_name} but is currently down."
                        )
                    return info
            if self.os_name == "windows":
                target_lower = target.lower()
                for info in discovered:
                    if info.name.lower() == target_lower or info.description.lower() == target_lower:
                        if not info.is_up:
                            raise InterfaceNotFoundError(
                                f"Network interface '{target}' exists on {self.os_name} but is currently down."
                            )
                        return info
            available = ", ".join(i.name for i in discovered)
            raise InterfaceNotFoundError(
                f"Network interface '{target}' not found on {self.os_name}. Available: [{available}]"
            )

        # Auto-select: prefer up, non-loopback interface with IP addresses
        candidates = [i for i in discovered if i.is_up and not i.is_loopback and len(i.addresses) > 0]
        if not candidates:
            no_addr_up = [i for i in discovered if i.is_up and not i.is_loopback]
            if no_addr_up:
                virtual_prefixes = ("gif", "stf", "anpi", "awdl", "llw", "utun", "tun", "tap", "docker", "veth", "virbr", "bridge")
                primary_prefixes = ("en", "eth", "wl", "wlan", "wi-fi", "ethernet")

                def _iface_rank(info: InterfaceInfo) -> tuple[int, int, str]:
                    lname = info.name.lower()
                    is_virtual = lname.startswith(virtual_prefixes)
                    is_primary = lname.startswith(primary_prefixes) and not is_virtual
                    tier = 0 if is_primary else (2 if is_virtual else 1)
                    suffix = "".join(ch for ch in lname if ch.isdigit())
                    num = int(suffix) if suffix else 999
                    return (tier, num, lname)

                candidates = sorted(no_addr_up, key=_iface_rank)
        if not candidates:
            candidates = [i for i in discovered if i.is_up]
        if not candidates:
            raise InterfaceNotFoundError(
                f"All discovered interfaces on {self.os_name} are down: {[i.name for i in discovered]}"
            )
        return candidates[0]

    def create_capture_backend(self) -> CaptureBackend:
        """Create the appropriate passive capture backend for the current platform."""
        if self.os_name not in ("windows", "linux", "macos"):
            raise CaptureBackendError(f"Unsupported operating system: {platform.system()}")
        return ScapyCaptureBackend(os_name=self.os_name)

    def check_capture_environment(
        self,
        *,
        interface: str | None = None,
        deployment_mode: DeploymentMode = "endpoint",
        promiscuous: bool | None = None,
    ) -> dict[str, Any]:
        """Non-destructively inspect cross-platform capture dependencies, privileges, and visibility limits."""
        os_name = self.os_name
        eff_promisc = (deployment_mode == "network_sensor") if promiscuous is None else bool(promiscuous)
        scapy_available = False
        try:
            __import__("scapy")
            scapy_available = True
        except ImportError:
            scapy_available = False

        lib_ok = False
        priv_ok: bool | None = None
        priv_detail = "unknown"

        if os_name == "windows":
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            npcap_dll = Path(sys_root) / "System32" / "Npcap" / "wpcap.dll"
            winpcap_dll = Path(sys_root) / "System32" / "wpcap.dll"
            lib_ok = npcap_dll.is_file() or winpcap_dll.is_file()
            try:
                is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            except Exception:
                is_admin = False
            priv_ok = True if is_admin else (True if lib_ok else None)
            priv_detail = "administrator" if is_admin else ("standard_user_npcap_check_required" if lib_ok else "npcap_missing")
        elif os_name == "linux":
            lib_ok = ctypes.util.find_library("pcap") is not None
            euid = getattr(os, "geteuid", lambda: 1)()
            cap_eff = 0
            try:
                status_text = Path("/proc/self/status").read_text(encoding="utf-8", errors="ignore")
                for line in status_text.splitlines():
                    if line.startswith("CapEff:"):
                        cap_eff = int(line.split(":", 1)[1].strip(), 16)
                        break
            except OSError:
                cap_eff = 0
            has_raw_cap = bool((cap_eff & (1 << 13)) or (cap_eff & (1 << 12)))
            priv_ok = bool(euid == 0 or has_raw_cap)
            priv_detail = "root" if euid == 0 else ("cap_net_raw" if has_raw_cap else "unprivileged")
        elif os_name == "macos":
            lib_ok = ctypes.util.find_library("pcap") is not None
            bpf0 = Path("/dev/bpf0")
            if bpf0.exists():
                priv_ok = os.access(bpf0, os.R_OK)
                priv_detail = "bpf_readable" if priv_ok else "bpf_permission_denied"
            else:
                euid = getattr(os, "geteuid", lambda: 1)()
                priv_ok = euid == 0
                priv_detail = "root" if euid == 0 else "bpf_device_unverified"

        interfaces = [i.name for i in self.list_interfaces()]
        visibility_note = (
            "Network sensor mode (promiscuous capture): requires wired SPAN/mirror port or network TAP; "
            "ordinary Wi-Fi client adapters only observe local host/broadcast frames."
            if deployment_mode == "network_sensor"
            else "Endpoint mode: captures passive traffic terminating at or originating from the host interface."
        )
        return {
            "os_name": os_name,
            "deployment_mode": deployment_mode,
            "promiscuous": eff_promisc,
            "scapy_available": scapy_available,
            "pcap_driver_available": lib_ok,
            "privilege_likely_sufficient": priv_ok,
            "privilege_detail": priv_detail,
            "discovered_interfaces": interfaces,
            "selected_interface": interface,
            "visibility_limitation": visibility_note,
            "passive_only": True,
        }


__all__ = [
    "CaptureBackend",
    "CaptureBackendError",
    "CaptureDependencyError",
    "CaptureError",
    "CapturePermissionError",
    "DeploymentMode",
    "InterfaceInfo",
    "InterfaceNotFoundError",
    "MAX_IP_PACKET_BYTES",
    "PacketCallback",
    "ParsedPacket",
    "PlatformAdapter",
    "ProtocolName",
    "ScapyCaptureBackend",
    "classify_capture_exception",
    "is_locally_administered_mac",
    "normalize_mac_address",
    "normalize_mac_list",
    "normalize_os_name",
    "parse_scapy_packet",
    "validate_parsed_packet",
]
