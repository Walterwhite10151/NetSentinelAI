"""Focused unit tests for Vivek's passive network collector, aggregators, and platform adapter."""

from __future__ import annotations

import math
import sys
import threading
import types
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import (
    MAX_FLOW_DURATION_SEC,
    CaptureBackendError,
    CaptureDependencyError,
    CapturePermissionError,
    CollectorConfig,
    FlowAggregator,
    InterfaceInfo,
    InterfaceNotFoundError,
    NetworkCollector,
    ParsedPacket,
    PlatformAdapter,
    ScapyCaptureBackend,
    WindowAggregator,
    classify_capture_exception,
    normalize_os_name,
    parse_scapy_packet,
)
from detection.contracts import CollectorProtocol, RawNetworkFlow
from detection.schema import CANONICAL_FEATURE_NAMES, validate_feature_matrix


class _MockCaptureBackend:
    """In-memory synthetic backend simulating asynchronous packet delivery."""

    def __init__(self, packets: list[ParsedPacket] | None = None, fail_on_start: Exception | None = None) -> None:
        self._packets = list(packets or [])
        self._fail_on_start = fail_on_start
        self._running = False
        self._thread: threading.Thread | None = None
        self.done_event = threading.Event()
        self.started_interface: str | None = None
        self.stop_calls = 0

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, interface: str, on_packet, bpf_filter=None, promiscuous: bool = False, on_error=None) -> None:
        if self._fail_on_start is not None:
            raise self._fail_on_start
        self.started_interface = interface
        self._running = True
        self.done_event.clear()

        def _emit() -> None:
            try:
                for pkt in self._packets:
                    if not self._running:
                        break
                    on_packet(pkt)
            finally:
                self.done_event.set()

        self._thread = threading.Thread(target=_emit, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self.stop_calls += 1
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def get_stats(self) -> dict[str, int | None]:
        return {"packets_dropped": 0, "ignored_packets": 0}


class _FakeAdapter(PlatformAdapter):
    """PlatformAdapter returning deterministic synthetic interfaces."""

    def __init__(self, interfaces: list[InterfaceInfo], os_name: str = "linux") -> None:
        super().__init__(os_name=os_name)
        self._interfaces = interfaces

    def list_interfaces(self) -> list[InterfaceInfo]:
        return list(self._interfaces)


def _tcp_pkt(
    ts: float,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "93.184.216.34",
    src_port: int = 50000,
    dst_port: int = 443,
    ip_len: int = 60,
    syn: bool = False,
    ack: bool = False,
    fin: bool = False,
    rst: bool = False,
    psh: bool = False,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="TCP",
        ip_len=ip_len,
        syn=syn,
        ack=ack,
        fin=fin,
        rst=rst,
        psh=psh,
        interface_name="eth0",
    )


def _udp_pkt(
    ts: float,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "8.8.8.8",
    src_port: int = 5353,
    dst_port: int = 53,
    ip_len: int = 72,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="UDP",
        ip_len=ip_len,
        interface_name="eth0",
    )


def test_tcp_flow_creation_bidirectional_stats_and_teardown() -> None:
    agg = FlowAggregator(idle_timeout_sec=60.0)

    # Forward SYN (t=100.000s, len=60)
    assert agg.process_packet(_tcp_pkt(100.000, ip_len=60, syn=True)) == []
    # Backward SYN+ACK (t=100.010s, len=64)
    assert agg.process_packet(
        _tcp_pkt(100.010, src_ip="93.184.216.34", dst_ip="192.168.1.10", src_port=443, dst_port=50000, ip_len=64, syn=True, ack=True)
    ) == []
    # Forward PSH+ACK (t=100.030s, len=140)
    assert agg.process_packet(_tcp_pkt(100.030, ip_len=140, ack=True, psh=True)) == []
    # Backward PSH+ACK (t=100.060s, len=264)
    assert agg.process_packet(
        _tcp_pkt(100.060, src_ip="93.184.216.34", dst_ip="192.168.1.10", src_port=443, dst_port=50000, ip_len=264, ack=True, psh=True)
    ) == []
    # Forward FIN+ACK (t=100.080s, len=52)
    assert agg.process_packet(_tcp_pkt(100.080, ip_len=52, fin=True, ack=True)) == []
    # Backward FIN+ACK (t=100.100s, len=52) -> bidirectional FIN completes flow
    emitted = agg.process_packet(
        _tcp_pkt(100.100, src_ip="93.184.216.34", dst_ip="192.168.1.10", src_port=443, dst_port=50000, ip_len=52, fin=True, ack=True)
    )

    assert len(emitted) == 1
    assert len(agg) == 0

    flow = emitted[0]
    assert isinstance(flow, RawNetworkFlow)
    assert flow.src_ip == "192.168.1.10"
    assert flow.dst_ip == "93.184.216.34"
    assert flow.src_port == 50000
    assert flow.dst_port == 443
    assert flow.protocol == "TCP"

    assert flow.total_fwd_packets == 3
    assert flow.total_bwd_packets == 3
    assert flow.total_fwd_bytes == 60 + 140 + 52
    assert flow.total_bwd_bytes == 64 + 264 + 52

    assert flow.pkt_len_min == pytest.approx(52.0)
    assert flow.pkt_len_max == pytest.approx(264.0)

    # Population std dev (ddof=0) checks
    fwd_lens = [60.0, 140.0, 52.0]
    fwd_mean = sum(fwd_lens) / 3.0
    fwd_std = math.sqrt(sum((x - fwd_mean) ** 2 for x in fwd_lens) / 3.0)
    assert flow.fwd_pkt_len_mean == pytest.approx(fwd_mean)
    assert flow.fwd_pkt_len_std == pytest.approx(fwd_std)

    bwd_lens = [64.0, 264.0, 52.0]
    bwd_mean = sum(bwd_lens) / 3.0
    bwd_std = math.sqrt(sum((x - bwd_mean) ** 2 for x in bwd_lens) / 3.0)
    assert flow.bwd_pkt_len_mean == pytest.approx(bwd_mean)
    assert flow.bwd_pkt_len_std == pytest.approx(bwd_std)

    assert flow.flow_duration_ms == pytest.approx(100.0)
    # IATs: 10, 20, 30, 20, 20 ms -> mean 20.0 ms
    iats = [10.0, 20.0, 30.0, 20.0, 20.0]
    iat_mean = sum(iats) / len(iats)
    iat_std = math.sqrt(sum((x - iat_mean) ** 2 for x in iats) / len(iats))
    assert flow.flow_iat_mean_ms == pytest.approx(iat_mean)
    assert flow.flow_iat_std_ms == pytest.approx(iat_std)
    # Fwd IATs: 30ms, 50ms -> mean 40ms; Bwd IATs: 50ms, 40ms -> mean 45ms
    assert flow.fwd_iat_mean_ms == pytest.approx(40.0)
    assert flow.bwd_iat_mean_ms == pytest.approx(45.0)

    # TCP flags (SYN+ACK increments both syn_count and ack_count)
    assert flow.syn_count == 2
    assert flow.ack_count == 5
    assert flow.fin_count == 2
    assert flow.rst_count == 0
    assert flow.psh_count == 2


def test_udp_flow_creation_and_rst_teardown() -> None:
    agg = FlowAggregator(idle_timeout_sec=30.0)
    assert agg.process_packet(_udp_pkt(10.0, ip_len=70)) == []
    assert agg.process_packet(
        _udp_pkt(10.05, src_ip="8.8.8.8", dst_ip="10.0.0.5", src_port=53, dst_port=5353, ip_len=150)
    ) == []

    # Flush after idle timeout
    expired = agg.flush_expired(now=40.1)
    assert len(expired) == 1
    udp_flow = expired[0]
    assert udp_flow.protocol == "UDP"
    assert udp_flow.total_fwd_packets == 1
    assert udp_flow.total_bwd_packets == 1
    assert udp_flow.total_fwd_bytes == 70
    assert udp_flow.total_bwd_bytes == 150
    assert udp_flow.fwd_pkt_len_std == 0.0
    assert udp_flow.bwd_pkt_len_std == 0.0
    assert udp_flow.syn_count == 0
    assert udp_flow.ack_count == 0
    assert udp_flow.fin_count == 0
    assert udp_flow.rst_count == 0
    assert udp_flow.psh_count == 0

    # Immediate RST closes TCP flow
    agg.process_packet(_tcp_pkt(50.0, syn=True))
    rst_emitted = agg.process_packet(_tcp_pkt(50.01, rst=True, ack=True))
    assert len(rst_emitted) == 1
    assert rst_emitted[0].rst_count == 1
    assert len(agg) == 0


def test_flow_expiration_24h_cap_and_bounded_flow_table() -> None:
    agg = FlowAggregator(idle_timeout_sec=300.0, max_active_flows=2)

    # 24-hour cap splits overly long flow before exceeding 86,400,000 ms
    agg.process_packet(_tcp_pkt(1000.0, syn=True))
    split = agg.process_packet(_tcp_pkt(1000.0 + MAX_FLOW_DURATION_SEC + 1.0, ack=True))
    assert len(split) == 1
    assert split[0].flow_duration_ms <= 86_400_000.0
    assert len(agg) == 1

    # Bounded active flows evicts oldest when max_active_flows=2 is exceeded
    agg.process_packet(_udp_pkt(2000.0, dst_port=53))
    evicted = agg.process_packet(_udp_pkt(2001.0, dst_port=123))
    assert len(evicted) == 1
    assert agg.capacity_evicted_count == 1
    assert len(agg) == 2


def test_window_aggregator_unique_ports_expiration_and_bounds() -> None:
    win = WindowAggregator(window_seconds=60.0, max_tracked_sources=3)

    count = 0
    for port in (22, 80, 443, 80):  # 3 unique ports
        count = win.record("192.168.1.50", port, timestamp=100.0)
    assert count == 3
    assert win.get_unique_port_count("192.168.1.50", now=159.0) == 3

    # Advance past 60s window; port 22, 80, 443 expire, port 8080 remains
    assert win.record("192.168.1.50", 8080, timestamp=161.0) == 1
    assert win.get_unique_port_count("192.168.1.50", now=161.0) == 1

    # Bounded max_tracked_sources=3 evicts oldest source
    win.record("10.0.0.1", 80, timestamp=162.0)
    win.record("10.0.0.2", 80, timestamp=163.0)
    win.record("10.0.0.3", 80, timestamp=164.0)
    assert win.tracked_source_count == 3
    assert win.get_stats()["evicted_sources_capacity"] >= 1

    # Explicit cleanup removes expired sources
    removed = win.cleanup(now=300.0)
    assert removed == 3
    assert win.tracked_source_count == 0


def test_window_aggregator_does_not_inflate_from_server_replies() -> None:
    agg = FlowAggregator(idle_timeout_sec=120.0)
    # Two clients connect to server 10.0.0.99:443, server replies to two ephemeral ports
    agg.process_packet(_tcp_pkt(10.0, src_ip="1.1.1.1", dst_ip="10.0.0.99", src_port=40001, dst_port=443, syn=True))
    agg.process_packet(_tcp_pkt(10.1, src_ip="10.0.0.99", dst_ip="1.1.1.1", src_port=443, dst_port=40001, syn=True, ack=True))
    agg.process_packet(_tcp_pkt(11.0, src_ip="1.1.1.2", dst_ip="10.0.0.99", src_port=40002, dst_port=443, syn=True))
    agg.process_packet(_tcp_pkt(11.1, src_ip="10.0.0.99", dst_ip="1.1.1.2", src_port=443, dst_port=40002, syn=True, ack=True))

    # Server's reply ports (40001, 40002) must NOT make server look like a port scanner
    assert agg.window_aggregator.get_unique_port_count("10.0.0.99", now=11.1) == 1


def test_invalid_incomplete_and_scapy_synthetic_packets() -> None:
    agg = FlowAggregator()

    bad_packets = [
        ParsedPacket(timestamp=-1.0, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=100, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=float("nan"), src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=100, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=1.0, src_ip="not-an-ip", dst_ip="2.2.2.2", src_port=100, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=1.0, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=70000, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=1.0, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=100, dst_port=80, protocol="TCP", ip_len=-5),
    ]
    for bad in bad_packets:
        assert agg.process_packet(bad) == []
    assert agg.invalid_packet_count == len(bad_packets)
    assert len(agg) == 0

    # Non-IP or None Scapy packet returns None
    assert parse_scapy_packet(None) is None
    arp_like = SimpleNamespace(time=10.0, haslayer=lambda name: name == "ARP")
    assert parse_scapy_packet(arp_like) is None

    # Synthetic IPv4 + TCP packet with TSO/GSO oversized length clamps to 65535
    ip_layer = SimpleNamespace(src="192.168.1.2", dst="93.184.216.34", len=90_000, proto=6)
    tcp_layer = SimpleNamespace(sport=12345, dport=443, flags="SA")
    pkt_v4 = SimpleNamespace(
        time=123.45,
        haslayer=lambda name: name in ("IP", "TCP"),
        getlayer=lambda name: ip_layer if name == "IP" else tcp_layer,
    )
    parsed = parse_scapy_packet(pkt_v4, interface_name="en0")
    assert parsed is not None
    assert parsed.ip_len == 65_535
    assert parsed.protocol == "TCP"
    assert parsed.syn is True and parsed.ack is True and parsed.fin is False

    # Synthetic IPv6 + ICMPv6 packet
    ip6_layer = SimpleNamespace(src="2001:db8::1", dst="2001:db8::2", plen=24, nh=58)
    pkt_v6 = SimpleNamespace(
        time=124.0,
        haslayer=lambda name: name == "IPv6",
        getlayer=lambda name: ip6_layer,
    )
    parsed_v6 = parse_scapy_packet(pkt_v6, interface_name="en0")
    assert parsed_v6 is not None
    assert parsed_v6.protocol == "ICMP"
    assert parsed_v6.ip_len == 40 + 24


def test_missing_interfaces_and_platform_adapter_errors() -> None:
    empty_adapter = _FakeAdapter(interfaces=[], os_name="linux")
    with pytest.raises(InterfaceNotFoundError, match="No network interfaces"):
        empty_adapter.resolve_interface(None)

    adapter = _FakeAdapter(
        interfaces=[
            InterfaceInfo(name="lo", is_up=True, is_loopback=True, addresses=("127.0.0.1",)),
            InterfaceInfo(name="eth0", is_up=True, is_loopback=False, addresses=("192.168.1.20",)),
            InterfaceInfo(name="eth1", is_up=False, is_loopback=False, addresses=()),
        ],
        os_name="linux",
    )
    assert adapter.resolve_interface("auto").name == "eth0"
    assert adapter.resolve_interface("any").name == "any"

    # Without IP addresses, auto-select prefers primary physical NICs over virtual/tunnel devices
    macos_fallback_ifaces = [
        InterfaceInfo(name="lo0", is_up=True, is_loopback=True),
        InterfaceInfo(name="gif0", is_up=True, is_loopback=False),
        InterfaceInfo(name="stf0", is_up=True, is_loopback=False),
        InterfaceInfo(name="en3", is_up=True, is_loopback=False),
        InterfaceInfo(name="en0", is_up=True, is_loopback=False),
    ]
    assert PlatformAdapter(os_name="macos").resolve_interface("auto", interfaces=macos_fallback_ifaces).name == "en0"

    with pytest.raises(InterfaceNotFoundError, match="not found"):
        adapter.resolve_interface("wlan99")

    with pytest.raises(InterfaceNotFoundError, match="currently down"):
        adapter.resolve_interface("eth1")

    assert normalize_os_name("Windows") == "windows"
    assert normalize_os_name("Darwin") == "macos"
    assert normalize_os_name("Linux") == "linux"

    # Cross-platform error classification
    perm_linux = classify_capture_exception(PermissionError("Operation not permitted"), "linux", "eth0")
    assert isinstance(perm_linux, CapturePermissionError)
    assert "cap_net_raw" in str(perm_linux)

    perm_mac = classify_capture_exception(OSError(13, "Permission denied /dev/bpf0"), "macos", "en0")
    assert isinstance(perm_mac, CapturePermissionError)
    assert "ChmodBPF" in str(perm_mac)

    dep_win = classify_capture_exception(RuntimeError("Npcap is not installed"), "windows", "Ethernet")
    assert isinstance(dep_win, CaptureDependencyError)
    assert "Npcap" in str(dep_win)

    scapy_not_found = classify_capture_exception(ValueError("Interface 'Wi-Fi' not found !"), "windows", "Wi-Fi")
    assert isinstance(scapy_not_found, InterfaceNotFoundError)

    generic = classify_capture_exception(RuntimeError("unexpected socket failure"), "linux", "eth0")
    assert isinstance(generic, CaptureBackendError)


def test_scapy_backend_uses_store_false_and_handles_missing_scapy() -> None:
    captured_kwargs: dict[str, object] = {}

    class _FakeSniffer:
        def __init__(self, **kwargs) -> None:
            captured_kwargs.update(kwargs)
            self.running = False

        def start(self) -> None:
            self.running = True

        def stop(self, join: bool = True) -> None:
            self.running = False

    fake_conf = SimpleNamespace(sniff_promisc=False, use_pcap=False)
    fake_scapy_all = types.ModuleType("scapy.all")
    setattr(fake_scapy_all, "AsyncSniffer", _FakeSniffer)
    setattr(fake_scapy_all, "conf", fake_conf)
    fake_scapy_pkg = types.ModuleType("scapy")
    setattr(fake_scapy_pkg, "all", fake_scapy_all)

    with patch.dict(sys.modules, {"scapy": fake_scapy_pkg, "scapy.all": fake_scapy_all}):
        backend = ScapyCaptureBackend(os_name="windows")
        backend.start(interface="Ethernet", on_packet=lambda p: None, bpf_filter="ip", promiscuous=False)
        assert backend.is_running is True
        assert captured_kwargs["store"] is False
        assert captured_kwargs["promisc"] is False
        assert captured_kwargs["iface"] == "Ethernet"
        assert fake_conf.use_pcap is True
        backend.stop()
        assert backend.is_running is False

    # Async sniffer startup failure (e.g. /dev/bpf0 permission denied) raises CapturePermissionError
    class _FailingAsyncSniffer:
        def __init__(self, **kwargs) -> None:
            self.running = True
            self.exception = PermissionError("Permission denied: could not open /dev/bpf0")
            self.thread = threading.Thread(target=lambda: None)

        def start(self) -> None:
            self.thread.start()
            self.thread.join()

        def stop(self, join: bool = True) -> None:
            self.running = False

    setattr(fake_scapy_all, "AsyncSniffer", _FailingAsyncSniffer)
    with patch.dict(sys.modules, {"scapy": fake_scapy_pkg, "scapy.all": fake_scapy_all}):
        backend = ScapyCaptureBackend(os_name="macos")
        with pytest.raises(CapturePermissionError, match="/dev/bpf"):
            backend.start(interface="en0", on_packet=lambda p: None)
        assert backend.is_running is False

    # Missing Scapy yields clear CaptureDependencyError
    with patch.dict(sys.modules, {"scapy": None, "scapy.all": None}):
        backend = ScapyCaptureBackend(os_name="macos")
        with pytest.raises(CaptureDependencyError):
            backend.start(interface="en0", on_packet=lambda p: None)


def test_network_collector_protocol_conformance_and_graceful_shutdown() -> None:
    adapter = _FakeAdapter(
        interfaces=[InterfaceInfo(name="eth0", is_up=True, is_loopback=False, addresses=("192.168.1.10",))],
        os_name="linux",
    )
    pkts = [
        _tcp_pkt(100.0, syn=True, ip_len=60),
        _tcp_pkt(100.1, src_ip="93.184.216.34", dst_ip="192.168.1.10", src_port=443, dst_port=50000, syn=True, ack=True, ip_len=64),
        _tcp_pkt(100.2, rst=True, ack=True, ip_len=52),
        _udp_pkt(100.3, ip_len=88),
    ]
    backend = _MockCaptureBackend(packets=pkts)
    config = CollectorConfig(
        interface="eth0",
        packet_queue_size=16,
        flow_queue_size=16,
        idle_timeout_sec=60.0,
        expiration_poll_interval_sec=0.05,
        flush_on_stop=True,
    )

    collector = NetworkCollector(config=config, platform_adapter=adapter, backend=backend)
    assert isinstance(collector, CollectorProtocol)

    # collect_batch auto-starts backend and collects completed RST flow
    batch1 = collector.collect_batch(max_flows=1, timeout_sec=2.0)
    assert len(batch1) == 1
    assert batch1[0].protocol == "TCP"
    assert batch1[0].rst_count == 1
    assert backend.done_event.wait(timeout=1.0)

    # Graceful shutdown flushes remaining active UDP flow
    collector.stop()
    collector.stop()  # idempotent
    assert collector.is_running is False
    assert backend.stop_calls >= 1

    batch2 = collector.collect_batch(max_flows=10, timeout_sec=0.2)
    assert len(batch2) == 1
    assert batch2[0].protocol == "UDP"

    # Subsequent collect_batch after stop() must NOT auto-restart capture
    batch3 = collector.collect_batch(max_flows=10, timeout_sec=0.05)
    assert batch3 == []
    assert collector.is_running is False

    metrics = collector.get_metrics()
    assert metrics.packets_captured == 4
    assert metrics.packets_processed == 4
    assert metrics.flows_emitted == 2
    assert metrics.packets_dropped_queue_full == 0
    assert metrics.packet_queue_high_water >= 1
    assert metrics.flow_queue_high_water >= 1
    assert metrics.active_flows == 0


def test_collector_bounded_queue_and_start_failure_cleanup() -> None:
    adapter = _FakeAdapter(
        interfaces=[InterfaceInfo(name="eth0", is_up=True, is_loopback=False, addresses=("192.168.1.10",))],
        os_name="linux",
    )

    # Failed backend start cleans up worker thread and propagates permission error
    failing_backend = _MockCaptureBackend(fail_on_start=PermissionError("Permission denied"))
    collector = NetworkCollector(
        config=CollectorConfig(interface="eth0", expiration_poll_interval_sec=0.05),
        platform_adapter=adapter,
        backend=failing_backend,
    )
    with pytest.raises(PermissionError):
        collector.start()
    assert collector.is_running is False

    # Bounded packet queue drops excess packets without raising or blocking
    small_collector = NetworkCollector(
        config=CollectorConfig(interface="eth0", packet_queue_size=2, flow_queue_size=2),
        platform_adapter=adapter,
    )
    # Simulate running state to test bounded _packet_queue drop accounting directly
    small_collector._running = True
    try:
        assert small_collector.ingest_packet(_udp_pkt(1.0, dst_port=53)) is True
        assert small_collector.ingest_packet(_udp_pkt(1.1, dst_port=54)) is True
        assert small_collector.ingest_packet(_udp_pkt(1.2, dst_port=55)) is False
        assert small_collector.get_metrics().packets_dropped_queue_full == 1
    finally:
        small_collector._running = False


def test_interface_discovery_across_os_backends_and_fallbacks() -> None:
    # Real macOS host discovery via PlatformAdapter (unprivileged)
    host_ifaces = PlatformAdapter().list_interfaces()
    assert isinstance(host_ifaces, list)
    assert len(host_ifaces) >= 1

    # Mocked Windows Scapy interface list + case-insensitive Windows resolution
    win_scapy_arch = types.ModuleType("scapy.arch")
    win_scapy_windows = types.ModuleType("scapy.arch.windows")
    setattr(
        win_scapy_windows,
        "get_windows_if_list",
        lambda: [
            {
                "name": "Ethernet",
                "description": "Intel(R) PRO/1000 MT",
                "ips": ["192.168.10.15"],
                "mac": "00:11:22:33:44:55",
            }
        ],
    )
    fake_scapy_all = types.ModuleType("scapy.all")
    setattr(fake_scapy_all, "get_if_list", lambda: ["Ethernet"])
    fake_scapy = types.ModuleType("scapy")
    setattr(fake_scapy, "all", fake_scapy_all)
    setattr(fake_scapy, "arch", win_scapy_arch)
    setattr(win_scapy_arch, "windows", win_scapy_windows)

    with patch.dict(
        sys.modules,
        {
            "psutil": None,
            "scapy": fake_scapy,
            "scapy.all": fake_scapy_all,
            "scapy.arch": win_scapy_arch,
            "scapy.arch.windows": win_scapy_windows,
        },
    ):
        win_adapter = PlatformAdapter(os_name="windows")
        win_ifaces = win_adapter.list_interfaces()
        assert len(win_ifaces) == 1
        assert win_ifaces[0].name == "Ethernet"
        assert win_adapter.resolve_interface("ethernet", interfaces=win_ifaces).name == "Ethernet"

    # Standard-library socket.if_nameindex fallback works on Windows/Linux/macOS when psutil & scapy absent
    with patch.dict(sys.modules, {"psutil": None, "scapy": None, "scapy.all": None}):
        with patch("agent.platform_adapter.socket.if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            fallback_win = PlatformAdapter(os_name="windows")
            ifaces = fallback_win._list_via_os_fallback()
            assert [i.name for i in ifaces] == ["lo", "eth0"]
            assert ifaces[0].is_loopback is True
            assert ifaces[1].is_loopback is False


def test_tso_zero_ip_len_fallback_udp_scapy_parsing_and_no_payload_stored() -> None:
    # IPv4 packet with TSO ip.len == 0 falls back to len(ip_layer)
    class _FakeIpZeroLen:
        src = "10.1.1.2"
        dst = "10.1.1.3"
        len = 0
        proto = 17

        def __len__(self) -> int:
            return 128

    udp_layer = SimpleNamespace(sport=5000, dport=5353)
    pkt_udp = SimpleNamespace(
        time=200.5,
        payload=b"SENSITIVE_SECRET_PAYLOAD_DO_NOT_STORE",
        haslayer=lambda name: name in ("IP", "UDP"),
        getlayer=lambda name: _FakeIpZeroLen() if name == "IP" else udp_layer,
    )
    parsed = parse_scapy_packet(pkt_udp, interface_name="en0")
    assert parsed is not None
    assert parsed.protocol == "UDP"
    assert parsed.ip_len == 128
    assert parsed.src_port == 5000
    assert parsed.dst_port == 5353
    assert not hasattr(parsed, "payload")


def test_fin_grace_timeout_repeated_packets_out_of_order_and_single_packet_flow() -> None:
    agg = FlowAggregator(idle_timeout_sec=60.0, fin_timeout_sec=2.0)

    # Single-packet incomplete flow emits cleanly via flush_expired / flush_all with 0 duration & 0 std
    agg.process_packet(_udp_pkt(10.0, dst_port=161, ip_len=64))
    expired_single = agg.flush_expired(now=75.0)
    assert len(expired_single) == 1
    assert expired_single[0].flow_duration_ms == 0.0
    assert expired_single[0].flow_iat_mean_ms == 0.0
    assert expired_single[0].flow_iat_std_ms == 0.0

    # Half-closed TCP FIN expires after fin_timeout_sec even before idle_timeout_sec
    agg.process_packet(_tcp_pkt(100.0, syn=True, ip_len=60))
    # Repeated duplicate packet + slightly out-of-order forward packet
    agg.process_packet(_tcp_pkt(100.05, ack=True, ip_len=60))
    agg.process_packet(_tcp_pkt(100.02, ack=True, ip_len=60))
    agg.process_packet(_tcp_pkt(100.10, fin=True, ack=True, ip_len=52))
    assert agg.flush_expired(now=101.5) == []
    fin_emitted = agg.flush_expired(now=102.2)
    assert len(fin_emitted) == 1
    assert fin_emitted[0].fin_count == 1
    assert fin_emitted[0].total_fwd_packets == 4
    assert fin_emitted[0].flow_duration_ms == pytest.approx(100.0)


def test_window_aggregator_out_of_order_and_multi_source_isolation() -> None:
    win = WindowAggregator(window_seconds=60.0, max_tracked_sources=10)
    assert win.record("192.168.1.10", 22, 100.0) == 1
    assert win.record("192.168.1.10", 80, 110.0) == 2
    # Out-of-order packet older than 60s window from 110.0 (110 - 60 = 50) is evicted immediately
    assert win.record("192.168.1.10", 443, 40.0) == 2
    # Different source IP is isolated
    assert win.record("192.168.1.20", 443, 110.0) == 1
    assert win.get_unique_port_count("192.168.1.10", now=110.0) == 2
    assert win.get_unique_port_count("192.168.1.20", now=110.0) == 1


def test_repeated_start_stop_flow_queue_overflow_and_error_cleanup() -> None:
    adapter = _FakeAdapter(
        interfaces=[InterfaceInfo(name="en0", is_up=True, is_loopback=False, addresses=("192.168.1.10",))],
        os_name="macos",
    )
    pkts = [_tcp_pkt(100.0, rst=True, ip_len=60)]
    backend = _MockCaptureBackend(packets=pkts)
    collector = NetworkCollector(
        config=CollectorConfig(interface="en0", expiration_poll_interval_sec=0.05),
        platform_adapter=adapter,
        backend=backend,
    )

    # Context manager + repeated start/stop cycle
    with collector as active_collector:
        assert active_collector.resolved_interface is not None
        assert active_collector.resolved_interface.name == "en0"
        assert backend.done_event.wait(timeout=1.0)
    assert collector.is_running is False
    first_batch = collector.collect_batch(max_flows=5, timeout_sec=0.1)
    assert len(first_batch) == 1

    # Second start/stop cycle reuses collector cleanly
    collector.start()
    assert backend.done_event.wait(timeout=1.0)
    collector.stop()
    assert collector.is_running is False
    second_batch = collector.collect_batch(max_flows=5, timeout_sec=0.1)
    assert len(second_batch) == 1

    # Failed start clears resolved_interface and captures error state
    bad_collector = NetworkCollector(
        config=CollectorConfig(interface="en0"),
        platform_adapter=adapter,
        backend=_MockCaptureBackend(fail_on_start=RuntimeError("boom")),
    )
    with pytest.raises(RuntimeError, match="boom"):
        bad_collector.start()
    assert bad_collector.is_running is False
    assert bad_collector.resolved_interface is None
    assert bad_collector.get_metrics().capture_errors == 1

    # Bounded flow_queue drops excess emitted flows cleanly without blocking shutdown
    bounded_flow_collector = NetworkCollector(
        config=CollectorConfig(interface="en0", flow_queue_size=1),
        platform_adapter=adapter,
    )
    bounded_flow_collector.ingest_packet(_tcp_pkt(1.0, dst_port=80, rst=True))
    bounded_flow_collector.ingest_packet(_tcp_pkt(1.1, dst_port=443, rst=True))
    assert bounded_flow_collector.get_metrics().flows_dropped_queue_full == 1
    assert len(bounded_flow_collector.collect_batch(max_flows=5, timeout_sec=0.1)) == 1


def test_raw_network_flow_downstream_canonical_schema_compatibility() -> None:
    """Verify RawNetworkFlow outputs map cleanly to the 28-feature canonical matrix."""
    agg = FlowAggregator(idle_timeout_sec=60.0)
    agg.process_packet(_tcp_pkt(10.000, ip_len=60, syn=True))
    agg.process_packet(
        _tcp_pkt(10.020, src_ip="93.184.216.34", dst_ip="192.168.1.10", src_port=443, dst_port=50000, ip_len=140, syn=True, ack=True)
    )
    flows = agg.process_packet(_tcp_pkt(10.050, ip_len=52, rst=True, ack=True))
    assert len(flows) == 1
    raw = flows[0]

    total_pkts = max(raw.total_fwd_packets + raw.total_bwd_packets, 1)
    dur_sec = max(raw.flow_duration_ms / 1000.0, 1e-3)
    dst_bucket = 0.0 if raw.dst_port <= 1023 else (1.0 if raw.dst_port <= 49151 else 2.0)
    row = [
        raw.flow_duration_ms,
        float(raw.total_fwd_packets),
        float(raw.total_bwd_packets),
        float(raw.total_fwd_bytes),
        float(raw.total_bwd_bytes),
        (raw.total_fwd_bytes + raw.total_bwd_bytes) / dur_sec,
        (raw.total_fwd_packets + raw.total_bwd_packets) / dur_sec,
        raw.fwd_pkt_len_mean,
        raw.fwd_pkt_len_std,
        raw.bwd_pkt_len_mean,
        raw.bwd_pkt_len_std,
        raw.pkt_len_min,
        raw.pkt_len_max,
        raw.flow_iat_mean_ms,
        raw.flow_iat_std_ms,
        raw.fwd_iat_mean_ms,
        raw.bwd_iat_mean_ms,
        raw.syn_count / total_pkts,
        raw.ack_count / total_pkts,
        raw.fin_count / total_pkts,
        raw.rst_count / total_pkts,
        raw.psh_count / total_pkts,
        min(1000.0, raw.total_bwd_bytes / max(float(raw.total_fwd_bytes), 1.0)),
        dst_bucket,
        1.0 if raw.protocol == "TCP" else 0.0,
        1.0 if raw.protocol == "UDP" else 0.0,
        1.0 if raw.protocol == "ICMP" else 0.0,
        float(raw.src_unique_dst_ports_window),
    ]
    assert len(row) == len(CANONICAL_FEATURE_NAMES) == 28
    matrix = validate_feature_matrix([row], check_bounds=True)
    assert matrix.shape == (1, 28)


def test_window_aggregator_port_scan_o1_and_out_of_order_recovery() -> None:
    """Verify high-volume port scans remain fast (no O(P^2) scan) and out-of-order eviction recovers."""
    win = WindowAggregator(window_seconds=60.0, max_tracked_sources=16)

    for port in range(1, 5001):
        count = win.record("198.51.100.10", port, timestamp=1000.0 + port * 0.001)
    assert count == 5000
    assert win.get_unique_port_count("198.51.100.10", now=1005.0) == 5000

    # Insert an out-of-order port still within window (1005.0 - 60.0 = 945.0), then advance past its expiry
    assert win.record("198.51.100.10", 60000, timestamp=960.0) == 5001
    # At t=1025.0, cutoff=965.0 -> port 60000 (ts=960.0) expires while 1..5000 (ts>=1000.001) remain
    assert win.record("198.51.100.10", 60001, timestamp=1025.0) == 5001
    assert win.get_unique_port_count("198.51.100.10", now=1025.0) == 5001
    assert win._sources["198.51.100.10"].has_out_of_order is False


def test_flow_aggregator_splits_idle_and_fin_gaps_without_manual_flush() -> None:
    """Verify offline PCAP replay splits flows on idle_timeout_sec and fin_timeout_sec inside process_packet."""
    agg = FlowAggregator(idle_timeout_sec=60.0, fin_timeout_sec=2.0)

    # Same UDP 5-tuple separated by 300s must split into two flows
    assert agg.process_packet(_udp_pkt(1000.0, dst_port=53, ip_len=64)) == []
    split_idle = agg.process_packet(_udp_pkt(1300.0, dst_port=53, ip_len=80))
    assert len(split_idle) == 1
    assert split_idle[0].total_fwd_packets == 1
    assert split_idle[0].total_fwd_bytes == 64
    assert split_idle[0].flow_duration_ms == 0.0

    # Active flow holds only the new packet
    remaining = agg.flush_all()
    assert len(remaining) == 1
    assert remaining[0].total_fwd_packets == 1
    assert remaining[0].total_fwd_bytes == 80

    # Half-closed TCP FIN followed by a reused 5-tuple packet after fin_timeout_sec splits cleanly
    assert agg.process_packet(_tcp_pkt(2000.0, syn=True, ip_len=60)) == []
    assert agg.process_packet(_tcp_pkt(2000.1, fin=True, ack=True, ip_len=52)) == []
    split_fin = agg.process_packet(_tcp_pkt(2005.0, syn=True, ip_len=60))
    assert len(split_fin) == 1
    assert split_fin[0].fin_count == 1
    assert split_fin[0].total_fwd_packets == 2
    assert len(agg) == 1


def test_ipv6_tso_zero_plen_fallback_and_clamping() -> None:
    """Verify IPv6 TSO/GSO plen==0 falls back to len(ip_layer) and clamps to 65535."""
    class _FakeIpv6ZeroPlen:
        def __init__(self, actual_len: int) -> None:
            self.src = "2001:db8::10"
            self.dst = "2001:db8::20"
            self.plen = 0
            self.nh = 6
            self._actual_len = actual_len

        def __len__(self) -> int:
            return self._actual_len

    tcp_layer = SimpleNamespace(sport=443, dport=55555, flags="A")

    pkt_tso = SimpleNamespace(
        time=500.0,
        haslayer=lambda name: name in ("IPv6", "TCP"),
        getlayer=lambda name: _FakeIpv6ZeroPlen(72_000) if name == "IPv6" else tcp_layer,
    )
    parsed_tso = parse_scapy_packet(pkt_tso, interface_name="eth0")
    assert parsed_tso is not None
    assert parsed_tso.ip_len == 65_535

    pkt_small_tso = SimpleNamespace(
        time=501.0,
        haslayer=lambda name: name in ("IPv6", "TCP"),
        getlayer=lambda name: _FakeIpv6ZeroPlen(128) if name == "IPv6" else tcp_layer,
    )
    parsed_small = parse_scapy_packet(pkt_small_tso, interface_name="eth0")
    assert parsed_small is not None
    assert parsed_small.ip_len == 128

    pkt_hdr_only = SimpleNamespace(
        time=502.0,
        haslayer=lambda name: name in ("IPv6", "TCP"),
        getlayer=lambda name: _FakeIpv6ZeroPlen(40) if name == "IPv6" else tcp_layer,
    )
    parsed_hdr = parse_scapy_packet(pkt_hdr_only, interface_name="eth0")
    assert parsed_hdr is not None
    assert parsed_hdr.ip_len == 40
