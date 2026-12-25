"""Tests for NetSentinel AI 2.0 M2 Dashboard service, contracts, and UI rendering."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dashboard.models import DashboardMode
from dashboard.service import (
    BoundedDashboardConsumer,
    DashboardDataService,
    build_airr_placeholder,
    classify_device_identity,
    compute_overview_metrics,
    filter_activity_events,
    filter_alerts,
    filter_incidents,
)
from detection.contracts import (
    DashboardConsumerProtocol,
    DashboardSnapshot,
    DeviceProfileSummary,
    RawNetworkFlow,
)
from detection.dashboard_fixtures import build_sample_dashboard_snapshot
from detection.local_baseline import LocalBaselineTracker
from detection.pipeline import NetSentinelPipeline
from detection.schema import Severity, Verdict


def _make_raw_flow(
    flow_id: str,
    *,
    src_ip: str = "192.168.1.50",
    dst_ip: str = "93.184.216.34",
    dst_port: int = 443,
    protocol: str = "TCP",
    offset_sec: int = 0,
) -> RawNetworkFlow:
    ts = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_sec)
    return RawNetworkFlow(
        flow_id=flow_id,
        timestamp_utc=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=52000,
        dst_port=dst_port,
        protocol=protocol,  # type: ignore[arg-type]
        interface_name="eth0",
        flow_duration_ms=120.0,
        total_fwd_packets=8,
        total_bwd_packets=6,
        total_fwd_bytes=1200,
        total_bwd_bytes=3600,
        fwd_pkt_len_mean=150.0,
        bwd_pkt_len_mean=600.0,
        pkt_len_min=60.0,
        pkt_len_max=1400.0,
        flow_iat_mean_ms=10.0,
        syn_count=1,
        ack_count=12,
        fin_count=1,
    )


def test_demo_mode_uses_m1_fixtures_and_flags_demo_origin() -> None:
    service = DashboardDataService(mode=DashboardMode.DEMO)
    state = service.get_state()

    assert state.mode is DashboardMode.DEMO
    assert state.snapshot is not None
    assert state.is_live_ready is False
    assert state.live_error is None
    assert len(state.snapshot.recent_activity) >= 2
    assert len(state.snapshot.device_inventory) >= 2
    assert len(state.snapshot.incident_history) >= 1

    metrics = compute_overview_metrics(state.snapshot, is_demo_data=True)
    assert metrics.is_demo_data is True
    assert metrics.active_devices == len(state.snapshot.device_inventory)
    assert metrics.confirmed_malicious_count == 0
    assert metrics.suspicious_anomaly_count >= 1


def test_live_mode_failure_does_not_silently_substitute_demo_data() -> None:
    def _failing_factory() -> NetSentinelPipeline:
        raise RuntimeError("collector permission denied")

    service = DashboardDataService(mode=DashboardMode.LIVE, pipeline_factory=_failing_factory)
    state = service.get_state()

    assert state.mode is DashboardMode.LIVE
    assert state.is_live_ready is False
    assert state.snapshot is None
    assert state.live_error is not None
    assert "collector permission denied" in state.live_error


def test_live_mode_without_model_bundle_reports_ml_unavailable(tmp_path: Path) -> None:
    baseline = LocalBaselineTracker(db_path=tmp_path / "baseline.db", min_warmup_flows=5)
    try:
        pipeline = NetSentinelPipeline(
            baseline_tracker=baseline,
            auto_discover_models=False,
        )
        pipeline.process_flows([_make_raw_flow("live-flow-1")])

        service = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipeline)
        state = service.get_state()

        assert state.mode is DashboardMode.LIVE
        assert state.is_live_ready is True
        assert state.snapshot is not None
        assert state.snapshot.ml_available is False
        assert state.snapshot.model_evidence_summary is not None
        assert state.snapshot.model_evidence_summary.bundle_version == "unavailable-baseline-only"
        assert any("ML unavailable" in w for w in state.warnings)
    finally:
        baseline.close()


def test_empty_state_overview_metrics() -> None:
    empty_snap = DashboardSnapshot(
        ml_available=False,
        passive_only=True,
        pipeline_health={"flows_processed": 0},
    )
    metrics = compute_overview_metrics(empty_snap, is_demo_data=False)
    assert metrics.active_devices == 0
    assert metrics.total_flows_processed == 0
    assert metrics.confirmed_malicious_count == 0
    assert metrics.ml_available is False
    assert compute_overview_metrics(None, is_demo_data=False).active_devices == 0


def test_filtering_activity_alerts_and_incidents() -> None:
    snap = build_sample_dashboard_snapshot()

    tcp_events = filter_activity_events(snap.recent_activity, protocol="TCP")
    assert len(tcp_events) == len(snap.recent_activity)

    udp_events = filter_activity_events(snap.recent_activity, protocol="UDP")
    assert udp_events == []

    med_events = filter_activity_events(snap.recent_activity, severity=Severity.MEDIUM.value)
    assert len(med_events) == 1
    assert med_events[0].verdict is Verdict.UNUSUAL_BEHAVIOUR

    port22_events = filter_activity_events(snap.recent_activity, search="203.0.113.45")
    assert len(port22_events) == 1

    alerts_med = filter_alerts(snap.active_alerts, severity=Severity.MEDIUM.value)
    assert len(alerts_med) == 1
    assert filter_alerts(snap.active_alerts, verdict=Verdict.MALICIOUS.value) == []

    inc_updated = filter_incidents(snap.incident_history, status="UPDATED")
    assert len(inc_updated) == 1
    assert filter_incidents(snap.incident_history, status="RESOLVED") == []


def test_device_identity_provenance_distinguishes_unverified_scopes() -> None:
    verified = DeviceProfileSummary(
        host_scope="device:ws-01",
        device_id="ws-01",
        verified_mac="aa:bb:cc:dd:ee:01",
        identity_source="configured_device_id",
        baseline_status="READY",
        observed_flows=210,
        warmup_required_flows=200,
    )
    mac_only = DeviceProfileSummary(
        host_scope="mac:aa:bb:cc:dd:ee:02",
        device_id=None,
        verified_mac="aa:bb:cc:dd:ee:02",
        identity_source="mac_derived",
        baseline_status="WARMING_UP",
        observed_flows=10,
        warmup_required_flows=200,
    )
    iface_scope = DeviceProfileSummary(
        host_scope="interface:eth0",
        device_id=None,
        verified_mac=None,
        identity_source="interface_fallback",
        baseline_status="WARMING_UP",
        observed_flows=5,
        warmup_required_flows=200,
    )

    assert classify_device_identity(verified).is_verified_device is True
    assert classify_device_identity(verified).tier == "VERIFIED"
    assert classify_device_identity(mac_only).is_verified_device is False
    assert classify_device_identity(mac_only).tier == "MAC_DERIVED"
    assert classify_device_identity(iface_scope).is_verified_device is False
    assert classify_device_identity(iface_scope).tier == "INTERFACE_FALLBACK"


def test_device_identity_four_tiers_sec04_and_kpi_consistency(tmp_path: Path) -> None:
    """Verify all 4 identity categories, SEC-04 default_device_id isolation, and OverviewMetrics KPI math."""
    from agent.flow_aggregator import FlowAggregator
    from agent.platform_adapter import ParsedPacket

    # 1. Verified device mapping
    verified = DeviceProfileSummary(
        host_scope="device:ws-01",
        device_id="ws-01",
        verified_mac="aa:bb:cc:dd:ee:01",
        identity_source="configured_device_id",
        baseline_status="READY",
        observed_flows=50,
        warmup_required_flows=20,
    )
    dhcp_verified = DeviceProfileSummary(
        host_scope="device:printer-02",
        device_id="printer-02",
        verified_mac="aa:bb:cc:dd:ee:09",
        identity_source="dhcp_rebound_alias",
        baseline_status="READY",
        observed_flows=30,
        warmup_required_flows=20,
    )
    # 2. MAC-derived identities (never counted as verified devices!)
    mac_derived = DeviceProfileSummary(
        host_scope="mac:aa:bb:cc:dd:ee:02",
        device_id=None,
        verified_mac="aa:bb:cc:dd:ee:02",
        identity_source="mac_derived",
        baseline_status="WARMING_UP",
        observed_flows=10,
        warmup_required_flows=20,
    )
    mac_laa = DeviceProfileSummary(
        host_scope="mac:02:11:22:33:44:55",
        device_id="spoofed-if-unverified-source",
        verified_mac="02:11:22:33:44:55",
        identity_source="mac_randomized_warning",
        baseline_status="WARMING_UP",
        observed_flows=4,
        warmup_required_flows=20,
    )
    # 3. Unverified identities (ambiguous attribution, unknown endpoints, ephemeral IP)
    ambiguous = DeviceProfileSummary(
        host_scope="ambiguous_ip:192.168.1.50",
        device_id=None,
        verified_mac=None,
        identity_source="ambiguous_alias_conflict",
        baseline_status="WARMING_UP",
        observed_flows=2,
        warmup_required_flows=20,
    )
    unknown_ep = DeviceProfileSummary(
        host_scope="unknown:midstream-1",
        device_id=None,
        verified_mac=None,
        identity_source="unverified_midstream_fallback",
        baseline_status="WARMING_UP",
        observed_flows=3,
        warmup_required_flows=20,
    )
    # 4. Interface / fallback scopes
    iface_fb = DeviceProfileSummary(
        host_scope="eth0",
        device_id=None,
        verified_mac=None,
        identity_source="interface_fallback_unverified",
        baseline_status="WARMING_UP",
        observed_flows=5,
        warmup_required_flows=20,
    )

    assert classify_device_identity(verified).tier == "VERIFIED"
    assert classify_device_identity(verified).is_verified_device is True
    assert classify_device_identity(dhcp_verified).tier == "VERIFIED"
    assert classify_device_identity(dhcp_verified).is_verified_device is True
    assert classify_device_identity(mac_derived).tier == "MAC_DERIVED"
    assert classify_device_identity(mac_derived).is_verified_device is False
    assert classify_device_identity(mac_laa).tier == "MAC_DERIVED"
    assert classify_device_identity(mac_laa).is_verified_device is False
    assert classify_device_identity(ambiguous).tier == "UNVERIFIED"
    assert classify_device_identity(ambiguous).is_verified_device is False
    assert classify_device_identity(unknown_ep).tier == "UNVERIFIED"
    assert classify_device_identity(unknown_ep).is_verified_device is False
    assert classify_device_identity(iface_fb).tier == "INTERFACE_FALLBACK"
    assert classify_device_identity(iface_fb).is_verified_device is False

    snap = DashboardSnapshot(
        ml_available=False,
        passive_only=True,
        device_inventory=[verified, dhcp_verified, mac_derived, mac_laa, ambiguous, unknown_ep, iface_fb],
    )
    metrics = compute_overview_metrics(snap, is_demo_data=False)
    assert metrics.active_devices == 7
    assert metrics.verified_devices == 2
    assert metrics.mac_derived_devices == 2
    assert metrics.unverified_identities == 2
    assert metrics.interface_fallback_scopes == 1
    assert metrics.unverified_scopes == 5
    assert (
        metrics.verified_devices
        + metrics.mac_derived_devices
        + metrics.unverified_identities
        + metrics.interface_fallback_scopes
        == metrics.active_devices
    )
    assert metrics.verified_devices + metrics.unverified_scopes == metrics.active_devices

    # SEC-04: default_device_id alone on collector must NOT establish verified ownership
    agg = FlowAggregator(default_device_id="sensor-host-01")
    flows = agg.process_packet(
        ParsedPacket(
            timestamp=1000.0,
            src_ip="192.168.1.99",
            dst_ip="93.184.216.34",
            src_port=51111,
            dst_port=443,
            protocol="TCP",
            ip_len=60,
            syn=True,
            rst=True,
            interface_name="eth0",
            src_mac="aa:bb:cc:dd:ee:77",
            dst_mac="00:11:22:33:44:55",
        )
    )
    assert len(flows) == 1
    assert flows[0].device_id is None
    baseline = LocalBaselineTracker(db_path=tmp_path / "sec04.db", min_warmup_flows=5)
    try:
        pipe = NetSentinelPipeline(baseline_tracker=baseline, auto_discover_models=False)
        out = pipe.process_flows(flows)
        assert out.snapshot is not None
        assert len(out.snapshot.device_inventory) == 1
        cls = classify_device_identity(out.snapshot.device_inventory[0])
        assert cls.tier == "MAC_DERIVED"
        assert cls.is_verified_device is False
    finally:
        baseline.close()


def test_live_capture_lifecycle_states_duplicate_prevention_and_error_handling(tmp_path: Path) -> None:
    """Verify LIVE mode initializes passive collector, pumps flows, handles errors, and stops cleanly."""
    import threading
    from agent.network_collector import CollectorConfig, NetworkCollector
    from agent.platform_adapter import (
        CapturePermissionError,
        InterfaceInfo,
        ParsedPacket,
        PlatformAdapter,
    )
    from detection.pipeline import CaptureState

    class _StaticAdapter(PlatformAdapter):
        def __init__(self) -> None:
            super().__init__(os_name="linux")

        def list_interfaces(self) -> list[InterfaceInfo]:
            return [
                InterfaceInfo(name="eth0", description="Primary NIC", addresses=("192.168.1.10",), is_up=True),
                InterfaceInfo(name="wlan0", description="Wireless NIC", addresses=("192.168.1.20",), is_up=True),
            ]

    class _LiveMockBackend:
        def __init__(self, fail_exc: Exception | None = None) -> None:
            self._fail_exc = fail_exc
            self._running = False
            self.start_count = 0
            self.stop_count = 0
            self._thread: threading.Thread | None = None

        @property
        def is_running(self) -> bool:
            return self._running

        def start(self, interface: str, on_packet, bpf_filter=None, promiscuous: bool = False, on_error=None) -> None:
            if self._fail_exc is not None:
                raise self._fail_exc
            self.start_count += 1
            self._running = True

            def _send() -> None:
                on_packet(
                    ParsedPacket(
                        timestamp=1_700_000_000.0,
                        src_ip="192.168.1.10",
                        dst_ip="93.184.216.34",
                        src_port=52001,
                        dst_port=443,
                        protocol="TCP",
                        ip_len=120,
                        syn=True,
                        rst=True,
                        interface_name=interface,
                        src_mac="aa:bb:cc:dd:ee:01",
                        dst_mac="00:11:22:33:44:55",
                    )
                )

            self._thread = threading.Thread(target=_send, daemon=True)
            self._thread.start()

        def stop(self) -> None:
            self._running = False
            self.stop_count += 1
            if self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=1.0)

        def get_stats(self) -> dict[str, int | None]:
            return {"packets_dropped": 0, "ignored_packets": 0}

    backend = _LiveMockBackend()
    adapter = _StaticAdapter()
    service = DashboardDataService(
        mode=DashboardMode.LIVE,
        platform_adapter=adapter,
        baseline_db_path=tmp_path / "live_dash.db",
        collector_factory=lambda iface: NetworkCollector(
            config=CollectorConfig(interface=iface, expiration_poll_interval_sec=0.05),
            platform_adapter=adapter,
            backend=backend,
        ),
    )
    try:
        assert service.pipeline is not None
        assert service.pipeline.capture_state is CaptureState.RUNNING
        assert backend.start_count == 1

        # Duplicate start_live_capture on same interface must NOT spawn a second collector
        service.start_live_capture()
        assert backend.start_count == 1

        # Wait for real-time flow propagation into dashboard snapshot
        import time

        deadline = time.monotonic() + 3.0
        state = service.get_state()
        while time.monotonic() < deadline and (
            state.snapshot is None or len(state.snapshot.recent_activity) == 0
        ):
            time.sleep(0.05)
            state = service.get_state()

        assert state.mode is DashboardMode.LIVE
        assert state.is_live_ready is True
        assert state.capture_state == "running"
        assert state.active_interface == "eth0"
        assert "eth0" in state.available_interfaces
        assert state.snapshot is not None
        assert len(state.snapshot.recent_activity) >= 1

        # Switching to DEMO stops live capture cleanly without mixing DEMO into LIVE
        demo_state = service.set_mode(DashboardMode.DEMO)
        assert demo_state.mode is DashboardMode.DEMO
        assert service.pipeline.capture_state is CaptureState.STOPPED
        assert backend.stop_count >= 1
    finally:
        service.shutdown()

    # Permission error during LIVE capture yields explicit error state and never falls back to DEMO
    err_service = DashboardDataService(
        mode=DashboardMode.LIVE,
        platform_adapter=adapter,
        baseline_db_path=tmp_path / "live_err.db",
        collector_factory=lambda iface: NetworkCollector(
            config=CollectorConfig(interface=iface),
            platform_adapter=adapter,
            backend=_LiveMockBackend(fail_exc=CapturePermissionError("Permission denied capturing on eth0")),
        ),
    )
    try:
        err_state = err_service.get_state()
        assert err_state.mode is DashboardMode.LIVE
        assert err_state.capture_state == "error"
        assert err_state.capture_error is not None
        assert "Permission denied" in err_state.capture_error
        assert err_service.pipeline is not None
        assert err_service.pipeline.capture_state is CaptureState.ERROR
    finally:
        err_service.shutdown()


def test_airr_placeholder_and_bounded_consumer() -> None:
    snap = build_sample_dashboard_snapshot()
    inc = snap.incident_history[0]
    airr = build_airr_placeholder(inc)

    assert airr.incident_id == inc.incident_id
    assert airr.recommended_response == inc.latest_alert.recommended_action.value
    assert airr.approval_status == "NOT_APPLICABLE_PASSIVE_ONLY"
    assert airr.action_execution_status == "PASSIVE_ONLY_DISABLED"

    consumer = BoundedDashboardConsumer(max_reports=2, max_snapshots=2)
    assert isinstance(consumer, DashboardConsumerProtocol)
    consumer.publish_snapshot(snap)
    assert consumer.latest_snapshot() is snap


def test_streamlit_app_smoke_render() -> None:
    """Verify Streamlit AppTest renders DEMO mode and navigates pages without error."""
    from streamlit.testing.v1 import AppTest

    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)
    assert not at.exception

    for page_name in (
        "Live Network Monitor",
        "Device Behaviour",
        "Threat Detection",
        "Incident History",
        "Model Insights",
    ):
        at.sidebar.radio[1].set_value(page_name).run(timeout=15)
        assert not at.exception


def test_streamlit_app_live_mode_smoke_render_and_cleanup(tmp_path: Path) -> None:
    """Verify Streamlit AppTest renders LIVE mode cleanly without falling back to DEMO."""
    from streamlit.testing.v1 import AppTest

    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    at = AppTest.from_file(str(app_path))
    at.session_state["dashboard_service"] = DashboardDataService(
        mode=DashboardMode.DEMO,
        baseline_db_path=tmp_path / "ui_live.db",
        auto_start_capture=False,
    )
    at.run(timeout=15)
    assert not at.exception

    # Switch Data Mode radio to LIVE
    at.sidebar.radio[0].set_value(DashboardMode.LIVE.value).run(timeout=15)
    assert not at.exception
    svc = at.session_state["dashboard_service"]
    try:
        assert svc.mode is DashboardMode.LIVE
        for page_name in (
            "Overview",
            "Live Network Monitor",
            "Device Behaviour",
            "Threat Detection",
            "Incident History",
            "Model Insights",
        ):
            at.sidebar.radio[1].set_value(page_name).run(timeout=15)
            assert not at.exception
    finally:
        svc.shutdown()
