"""Permanent end-to-end integration tests: ParsedPacket -> FlowAggregator -> FlowPreprocessor -> DetectionEngine."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent.flow_aggregator import FlowAggregator
from agent.network_collector import CollectorConfig, NetworkCollector
from agent.platform_adapter import InterfaceInfo, ParsedPacket, PlatformAdapter
from detection import (
    BatchDetectionReport,
    DetectionEngine,
    DetectionResult,
    LocalBaselineTracker,
    ModelManager,
    ProcessedFlowBatch,
    RawNetworkFlow,
    RecommendedAction,
    Verdict,
)
from detection.contracts import CollectorProtocol, PreprocessorProtocol
from detection.schema import (
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    SchemaValidationError,
    validate_feature_matrix,
    verify_schema_compatibility,
)
from data_pipeline.config import PreprocessingConfig
from data_pipeline.preprocessing import FlowPreprocessor


class _SyntheticPacketBackend:
    """Deterministic in-memory capture backend requiring zero OS capture privileges."""

    def __init__(self, packets: list[ParsedPacket]) -> None:
        self._packets = list(packets)
        self._running = False
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, interface: str, on_packet, bpf_filter=None, promiscuous: bool = False, on_error=None) -> None:
        self._running = True

        def _deliver() -> None:
            for pkt in self._packets:
                if not self._running:
                    break
                on_packet(pkt)

        self._thread = threading.Thread(target=_deliver, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def get_stats(self) -> dict[str, int | None]:
        return {"packets_dropped": 0, "ignored_packets": 0}


class _StaticAdapter(PlatformAdapter):
    """Deterministic interface resolver for offline tests."""

    def __init__(self) -> None:
        super().__init__(os_name="linux")

    def list_interfaces(self) -> list[InterfaceInfo]:
        return [
            InterfaceInfo(
                name="eth0",
                description="Synthetic Test NIC",
                addresses=("192.168.1.10",),
                is_up=True,
                is_loopback=False,
            )
        ]


def _deterministic_tcp_and_udp_packets() -> list[ParsedPacket]:
    """Build deterministic bidirectional TCP and UDP packet sequences."""
    base_ts = 1_700_000_000.0
    return [
        # Flow 1: Bidirectional TCP HTTPS session (tears down cleanly on dual FIN)
        ParsedPacket(
            timestamp=base_ts + 0.000,
            src_ip="192.168.1.10",
            dst_ip="93.184.216.34",
            src_port=51200,
            dst_port=443,
            protocol="TCP",
            ip_len=60,
            syn=True,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 0.015,
            src_ip="93.184.216.34",
            dst_ip="192.168.1.10",
            src_port=443,
            dst_port=51200,
            protocol="TCP",
            ip_len=60,
            syn=True,
            ack=True,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 0.030,
            src_ip="192.168.1.10",
            dst_ip="93.184.216.34",
            src_port=51200,
            dst_port=443,
            protocol="TCP",
            ip_len=180,
            ack=True,
            psh=True,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 0.055,
            src_ip="93.184.216.34",
            dst_ip="192.168.1.10",
            src_port=443,
            dst_port=51200,
            protocol="TCP",
            ip_len=720,
            ack=True,
            psh=True,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 0.090,
            src_ip="192.168.1.10",
            dst_ip="93.184.216.34",
            src_port=51200,
            dst_port=443,
            protocol="TCP",
            ip_len=52,
            fin=True,
            ack=True,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 0.110,
            src_ip="93.184.216.34",
            dst_ip="192.168.1.10",
            src_port=443,
            dst_port=51200,
            protocol="TCP",
            ip_len=52,
            fin=True,
            ack=True,
            interface_name="eth0",
        ),
        # Flow 2: Bidirectional UDP DNS query/response
        ParsedPacket(
            timestamp=base_ts + 1.000,
            src_ip="192.168.1.10",
            dst_ip="8.8.8.8",
            src_port=53530,
            dst_port=53,
            protocol="UDP",
            ip_len=74,
            interface_name="eth0",
        ),
        ParsedPacket(
            timestamp=base_ts + 1.012,
            src_ip="8.8.8.8",
            dst_ip="192.168.1.10",
            src_port=53,
            dst_port=53530,
            protocol="UDP",
            ip_len=142,
            interface_name="eth0",
        ),
        # Flow 3: Second UDP port from same initiator to exercise 60s WindowAggregator
        ParsedPacket(
            timestamp=base_ts + 2.000,
            src_ip="192.168.1.10",
            dst_ip="8.8.4.4",
            src_port=53531,
            dst_port=123,
            protocol="UDP",
            ip_len=76,
            interface_name="eth0",
        ),
    ]


def test_parsed_packet_to_detection_engine_end_to_end(
    trained_model_manager: ModelManager, tmp_path: Path
) -> None:
    """Verify full pipeline: ParsedPacket -> FlowAggregator -> RawNetworkFlow -> FlowPreprocessor -> ProcessedFlowBatch -> DetectionEngine."""
    packets = _deterministic_tcp_and_udp_packets()
    aggregator = FlowAggregator(idle_timeout_sec=60.0, fin_timeout_sec=2.0)

    raw_flows: list[RawNetworkFlow] = []
    for pkt in packets:
        raw_flows.extend(aggregator.process_packet(pkt))
    raw_flows.extend(aggregator.flush_all())

    assert len(raw_flows) == 3
    assert all(isinstance(f, RawNetworkFlow) for f in raw_flows)
    assert [f.protocol for f in raw_flows] == ["TCP", "UDP", "UDP"]
    assert raw_flows[0].total_fwd_packets == 3
    assert raw_flows[0].total_bwd_packets == 3
    # Three distinct forward dst_ports (443, 53, 123) for 192.168.1.10 within 60s window
    assert raw_flows[2].src_unique_dst_ports_window == 3

    preprocessor = FlowPreprocessor(
        config=PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="reject",
            scaling_strategy="none",
        )
    )
    assert isinstance(preprocessor, PreprocessorProtocol)

    batch = preprocessor.transform(raw_flows)
    assert isinstance(batch, ProcessedFlowBatch)
    assert batch.schema_version == SCHEMA_VERSION
    assert batch.schema_hash == CANONICAL_SCHEMA_HASH
    assert batch.feature_names == CANONICAL_FEATURE_NAMES
    verify_schema_compatibility(batch.schema_version, batch.schema_hash)

    matrix = validate_feature_matrix(batch.features, check_bounds=True)
    assert matrix.shape == (3, len(CANONICAL_FEATURE_NAMES))
    assert len(batch.records) == 3

    for raw_flow, meta in zip(raw_flows, batch.records):
        assert meta.flow_id == raw_flow.flow_id
        assert meta.timestamp_utc == raw_flow.timestamp_utc
        assert meta.src_ip == raw_flow.src_ip
        assert meta.dst_ip == raw_flow.dst_ip
        assert meta.src_port == raw_flow.src_port
        assert meta.dst_port == raw_flow.dst_port
        assert meta.protocol == raw_flow.protocol
        assert meta.host_scope == raw_flow.interface_name

    baseline = LocalBaselineTracker(db_path=tmp_path / "e2e_collector_baseline.db")
    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=baseline,
        explain_mode="flagged_only",
    )
    try:
        report = engine.analyze_batch(batch)
    finally:
        baseline.close()

    assert isinstance(report, BatchDetectionReport)
    assert report.schema_version == SCHEMA_VERSION
    assert report.total_flows == 3
    assert len(report.results) == 3

    for raw_flow, result in zip(raw_flows, report.results):
        assert isinstance(result, DetectionResult)
        assert result.flow_id == raw_flow.flow_id
        assert result.timestamp_utc == raw_flow.timestamp_utc
        assert result.src_ip == raw_flow.src_ip
        assert result.dst_ip == raw_flow.dst_ip
        assert result.src_port == raw_flow.src_port
        assert result.dst_port == raw_flow.dst_port
        assert result.protocol == raw_flow.protocol
        assert result.host_scope == raw_flow.interface_name
        assert isinstance(result.verdict, Verdict)
        assert result.recommended_action in {
            RecommendedAction.LOG_ONLY,
            RecommendedAction.MONITOR,
            RecommendedAction.ANALYST_REVIEW,
            RecommendedAction.HIGH_PRIORITY_ALERT,
        }
        assert 0.0 <= result.calibrated_confidence <= 1.0
        assert 0.0 <= result.uncertainty_score <= 1.0


def test_network_collector_to_detection_engine_via_mock_backend(
    trained_model_manager: ModelManager,
) -> None:
    """Exercise NetworkCollector (CollectorProtocol) -> FlowPreprocessor -> DetectionEngine."""
    packets = _deterministic_tcp_and_udp_packets()
    collector = NetworkCollector(
        config=CollectorConfig(interface="eth0", expiration_poll_interval_sec=0.05),
        platform_adapter=_StaticAdapter(),
        backend=_SyntheticPacketBackend(packets),
    )
    assert isinstance(collector, CollectorProtocol)

    with collector:
        # TCP flow closes immediately on dual FIN; flush_all emits remaining UDP flows
        first_batch = collector.collect_batch(max_flows=1, timeout_sec=2.0)
        flushed = collector.flush(enqueue=False)
        raw_flows = first_batch + flushed

    assert len(raw_flows) >= 1
    assert all(isinstance(f, RawNetworkFlow) for f in raw_flows)

    batch = FlowPreprocessor().transform(raw_flows)
    assert len(batch.records) == len(raw_flows)
    verify_schema_compatibility(batch.schema_version, batch.schema_hash)

    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=None,
        explain_mode="none",
    )
    report = engine.analyze_batch(batch, update_baseline=False)
    assert report.total_flows == len(raw_flows)
    assert [r.flow_id for r in report.results] == [f.flow_id for f in raw_flows]


def test_end_to_end_empty_batch_handling(trained_model_manager: ModelManager) -> None:
    """Empty collector output yields an empty ProcessedFlowBatch and triggers explicit guard behavior."""
    aggregator = FlowAggregator(idle_timeout_sec=60.0)
    raw_flows = aggregator.flush_all()
    assert raw_flows == []

    preprocessor = FlowPreprocessor()
    batch = preprocessor.transform(raw_flows)
    assert isinstance(batch, ProcessedFlowBatch)
    assert batch.schema_version == SCHEMA_VERSION
    assert batch.schema_hash == CANONICAL_SCHEMA_HASH
    assert batch.records == []
    assert batch.features == []
    assert preprocessor.last_batch_report is not None
    assert preprocessor.last_batch_report.total_rows == 0

    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=None,
        explain_mode="none",
    )
    with pytest.raises(SchemaValidationError, match="at least one flow"):
        engine.analyze_batch(batch, update_baseline=False)


def test_end_to_end_invalid_input_handling(trained_model_manager: ModelManager) -> None:
    """Invalid packets are dropped by FlowAggregator and invalid flow rows are rejected/quarantined safely."""
    aggregator = FlowAggregator(idle_timeout_sec=60.0)

    bad_packets = [
        ParsedPacket(timestamp=-5.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1000, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=100.0, src_ip="invalid-ip", dst_ip="10.0.0.2", src_port=1000, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=100.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=70000, dst_port=80, protocol="TCP", ip_len=60),
        ParsedPacket(timestamp=100.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1000, dst_port=80, protocol="TCP", ip_len=-10),
    ]
    for pkt in bad_packets:
        assert aggregator.process_packet(pkt) == []
    assert aggregator.invalid_packet_count == len(bad_packets)

    # Now feed one valid TCP sequence through the same aggregator
    valid_flows: list[RawNetworkFlow] = []
    for pkt in _deterministic_tcp_and_udp_packets()[:6]:
        valid_flows.extend(aggregator.process_packet(pkt))
    valid_flows.extend(aggregator.flush_all())
    assert len(valid_flows) == 1

    # Simulate an upstream flow exceeding the 24h canonical max duration alongside the valid collector flow
    out_of_bounds_flow = RawNetworkFlow(
        flow_id="invalid-duration-flow",
        timestamp_utc=datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc),
        src_ip="10.0.0.99",
        dst_ip="10.0.0.100",
        src_port=45000,
        dst_port=22,
        protocol="TCP",
        flow_duration_ms=90_000_000.0,  # > 86,400,000 ms (24h cap)
        total_fwd_packets=2,
        total_bwd_packets=1,
        total_fwd_bytes=120,
        total_bwd_bytes=60,
    )

    preprocessor = FlowPreprocessor(PreprocessingConfig(bound_violation_policy="reject"))
    batch = preprocessor.transform(valid_flows + [out_of_bounds_flow])
    assert len(batch.records) == 1
    assert batch.records[0].flow_id == valid_flows[0].flow_id
    assert preprocessor.last_batch_report is not None
    assert preprocessor.last_batch_report.rejected_rows == 1

    # Verify DetectionEngine also quarantines malformed rows if flag_only policy lets one through
    flag_prep = FlowPreprocessor(PreprocessingConfig(bound_violation_policy="flag_only"))
    unfiltered_batch = flag_prep.transform(valid_flows + [out_of_bounds_flow])
    assert len(unfiltered_batch.records) == 2

    engine = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=None,
        explain_mode="none",
    )
    report = engine.analyze_batch(unfiltered_batch, update_baseline=False)
    assert report.total_flows == 2
    by_id = {r.flow_id: r for r in report.results}
    assert by_id["invalid-duration-flow"].verdict is Verdict.UNKNOWN_OOD
    assert "INVALID_ROW_SCHEMA_REJECTION" in by_id["invalid-duration-flow"].decision_breakdown.triggered_gates
