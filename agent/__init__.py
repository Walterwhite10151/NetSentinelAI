"""NetSentinel AI 2.0 — Cross-platform passive network collection package (Vivek Trivedi)."""

from __future__ import annotations

from agent.flow_aggregator import (
    MAX_FLOW_DURATION_MS,
    MAX_FLOW_DURATION_SEC,
    FlowAccumulator,
    FlowAggregator,
    FlowKey,
    OnlineStats,
    make_bidirectional_key,
)
from agent.network_collector import CollectorConfig, CollectorMetrics, NetworkCollector
from agent.platform_adapter import (
    MAX_IP_PACKET_BYTES,
    CaptureBackend,
    CaptureBackendError,
    CaptureDependencyError,
    CaptureError,
    CapturePermissionError,
    InterfaceInfo,
    InterfaceNotFoundError,
    PacketCallback,
    ParsedPacket,
    PlatformAdapter,
    ProtocolName,
    ScapyCaptureBackend,
    classify_capture_exception,
    normalize_os_name,
    parse_scapy_packet,
    validate_parsed_packet,
)
from agent.window_aggregator import WindowAggregator

__all__ = [
    "CaptureBackend",
    "CaptureBackendError",
    "CaptureDependencyError",
    "CaptureError",
    "CapturePermissionError",
    "CollectorConfig",
    "CollectorMetrics",
    "FlowAccumulator",
    "FlowAggregator",
    "FlowKey",
    "InterfaceInfo",
    "InterfaceNotFoundError",
    "MAX_FLOW_DURATION_MS",
    "MAX_FLOW_DURATION_SEC",
    "MAX_IP_PACKET_BYTES",
    "NetworkCollector",
    "OnlineStats",
    "PacketCallback",
    "ParsedPacket",
    "PlatformAdapter",
    "ProtocolName",
    "ScapyCaptureBackend",
    "WindowAggregator",
    "classify_capture_exception",
    "make_bidirectional_key",
    "normalize_os_name",
    "parse_scapy_packet",
    "validate_parsed_packet",
]
