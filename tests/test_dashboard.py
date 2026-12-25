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
    assert classify_device_identity(mac_only).is_verified_device is True
    assert classify_device_identity(mac_only).tier == "MAC_DERIVED"
    assert classify_device_identity(iface_scope).is_verified_device is False
    assert classify_device_identity(iface_scope).tier == "UNVERIFIED"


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
