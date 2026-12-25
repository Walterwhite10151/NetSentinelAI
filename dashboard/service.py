"""Dashboard data adapter/service decoupling Streamlit UI from detection internals."""

from __future__ import annotations

import logging
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from dashboard.models import (
    AIRRCompatibilityRecord,
    DashboardMode,
    DashboardState,
    DeviceIdentityClassification,
    OverviewMetrics,
)
from detection.contracts import (
    BatchDetectionReport,
    DashboardConsumerProtocol,
    DashboardSnapshot,
    DeviceProfileSummary,
    IncidentHistoryRecord,
    ModelBundleMetadata,
    NetworkActivityEvent,
    StructuredThreatAlert,
    utc_now,
)
from detection.dashboard_fixtures import build_sample_dashboard_snapshot
from detection.pipeline import NetSentinelPipeline
from detection.schema import Severity, Verdict

logger = logging.getLogger(__name__)

_VERIFIED_IDENTITY_SOURCES = frozenset({"configured_device_id", "verified_dhcp_alias"})
_MAC_DERIVED_SOURCES = frozenset({"mac_derived"})
_UNVERIFIED_PREFIXES = ("interface:", "ephemeral:", "unknown:")


class BoundedDashboardConsumer(DashboardConsumerProtocol):
    """Thread-safe bounded consumer implementing M1 DashboardConsumerProtocol."""

    def __init__(self, max_reports: int = 50, max_snapshots: int = 20) -> None:
        if max_reports < 1 or max_snapshots < 1:
            raise ValueError("max_reports and max_snapshots must be >= 1.")
        self._lock = threading.Lock()
        self._reports: deque[BatchDetectionReport] = deque(maxlen=max_reports)
        self._snapshots: deque[DashboardSnapshot] = deque(maxlen=max_snapshots)

    def publish_report(self, report: BatchDetectionReport) -> None:
        with self._lock:
            self._reports.append(report)

    def publish_snapshot(self, snapshot: DashboardSnapshot) -> None:
        with self._lock:
            self._snapshots.append(snapshot)

    def latest_snapshot(self) -> DashboardSnapshot | None:
        with self._lock:
            return self._snapshots[-1] if self._snapshots else None

    def recent_reports(self, limit: int = 20) -> list[BatchDetectionReport]:
        with self._lock:
            items = list(self._reports)
        items.reverse()
        return items[:limit]


def classify_device_identity(profile: DeviceProfileSummary) -> DeviceIdentityClassification:
    """Distinguish verified device identities from MAC-derived or interface-level scopes."""
    scope_lower = profile.host_scope.lower()
    src = (profile.identity_source or "").lower()

    if any(scope_lower.startswith(prefix) for prefix in _UNVERIFIED_PREFIXES) or src in (
        "interface_fallback",
        "ephemeral_ip",
        "unknown",
        "unspecified",
    ):
        return DeviceIdentityClassification(
            tier="UNVERIFIED",
            label="Unverified / Interface Scope",
            is_verified_device=False,
            reason=f"Scope '{profile.host_scope}' ({profile.identity_source}) is not a verified device identity.",
        )

    if src in _VERIFIED_IDENTITY_SOURCES and (profile.device_id or profile.verified_mac):
        return DeviceIdentityClassification(
            tier="VERIFIED",
            label="Verified Device",
            is_verified_device=True,
            reason=f"Identity backed by {profile.identity_source}.",
        )

    if src in _MAC_DERIVED_SOURCES and profile.verified_mac:
        return DeviceIdentityClassification(
            tier="MAC_DERIVED",
            label="MAC-Derived Identity",
            is_verified_device=True,
            reason="Identity derived from observed source MAC address.",
        )

    if profile.device_id and profile.verified_mac:
        return DeviceIdentityClassification(
            tier="VERIFIED",
            label="Verified Device",
            is_verified_device=True,
            reason=f"Explicit device ID with verified MAC ({profile.identity_source}).",
        )

    return DeviceIdentityClassification(
        tier="UNVERIFIED",
        label="Unverified Scope",
        is_verified_device=False,
        reason=f"Insufficient identity provenance ({profile.identity_source}).",
    )


def build_airr_placeholder(incident: IncidentHistoryRecord) -> AIRRCompatibilityRecord:
    """Build passive-only AIRR compatibility metadata for an incident."""
    alert = incident.latest_alert
    return AIRRCompatibilityRecord(
        incident_id=incident.incident_id,
        recommended_response=alert.recommended_action.value,
    )


def compute_overview_metrics(
    snapshot: DashboardSnapshot | None,
    *,
    is_demo_data: bool,
) -> OverviewMetrics:
    """Compute bounded overview KPIs from a DashboardSnapshot."""
    if snapshot is None:
        return OverviewMetrics(
            active_devices=0,
            verified_devices=0,
            unverified_scopes=0,
            total_flows_processed=0,
            confirmed_malicious_count=0,
            analyst_review_count=0,
            suspicious_anomaly_count=0,
            critical_alerts=0,
            high_alerts=0,
            medium_alerts=0,
            low_or_info_alerts=0,
            total_incidents=0,
            open_incidents=0,
            ml_available=False,
            bundle_version="unavailable",
            is_demo_data=is_demo_data,
        )

    verified = 0
    unverified = 0
    for dev in snapshot.device_inventory:
        if classify_device_identity(dev).is_verified_device:
            verified += 1
        else:
            unverified += 1

    flows_processed = int(
        snapshot.pipeline_health.get("flows_processed", len(snapshot.recent_activity))
    )

    confirmed_malicious = 0
    analyst_review = 0
    suspicious_anomaly = 0
    crit = 0
    high = 0
    med = 0
    low_info = 0

    for alert in snapshot.active_alerts:
        if alert.verdict is Verdict.MALICIOUS:
            confirmed_malicious += 1
        elif alert.verdict is Verdict.UNCERTAIN_REVIEW:
            analyst_review += 1
        elif alert.verdict in (Verdict.UNUSUAL_BEHAVIOUR, Verdict.UNKNOWN_OOD):
            suspicious_anomaly += 1

        if alert.severity is Severity.CRITICAL:
            crit += 1
        elif alert.severity is Severity.HIGH:
            high += 1
        elif alert.severity is Severity.MEDIUM:
            med += 1
        else:
            low_info += 1

    open_inc = sum(1 for inc in snapshot.incident_history if inc.status in ("OPEN", "UPDATED"))
    bundle_ver = (
        snapshot.model_evidence_summary.bundle_version
        if snapshot.model_evidence_summary is not None
        else "unavailable"
    )

    return OverviewMetrics(
        active_devices=len(snapshot.device_inventory),
        verified_devices=verified,
        unverified_scopes=unverified,
        total_flows_processed=flows_processed,
        confirmed_malicious_count=confirmed_malicious,
        analyst_review_count=analyst_review,
        suspicious_anomaly_count=suspicious_anomaly,
        critical_alerts=crit,
        high_alerts=high,
        medium_alerts=med,
        low_or_info_alerts=low_info,
        total_incidents=len(snapshot.incident_history),
        open_incidents=open_inc,
        ml_available=snapshot.ml_available,
        bundle_version=bundle_ver,
        is_demo_data=is_demo_data,
    )


def _in_time_range(
    ts: datetime,
    start_utc: datetime | None,
    end_utc: datetime | None,
) -> bool:
    norm_ts = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    if start_utc is not None:
        s = start_utc if start_utc.tzinfo is not None else start_utc.replace(tzinfo=timezone.utc)
        if norm_ts < s:
            return False
    if end_utc is not None:
        e = end_utc if end_utc.tzinfo is not None else end_utc.replace(tzinfo=timezone.utc)
        if norm_ts > e:
            return False
    return True


def filter_activity_events(
    events: Sequence[NetworkActivityEvent],
    *,
    protocol: str = "ALL",
    device: str = "ALL",
    severity: str = "ALL",
    verdict: str = "ALL",
    search: str = "",
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
) -> list[NetworkActivityEvent]:
    """Filter bounded NetworkActivityEvent records without mutating source list."""
    q = search.strip().lower()
    filtered: list[NetworkActivityEvent] = []
    for evt in events:
        if protocol != "ALL" and evt.protocol.upper() != protocol.upper():
            continue
        dev_label = evt.device_id or evt.host_scope
        if device != "ALL" and dev_label != device and evt.host_scope != device:
            continue
        if severity != "ALL" and evt.severity.value != severity:
            continue
        if verdict != "ALL" and evt.verdict.value != verdict:
            continue
        if not _in_time_range(evt.timestamp_utc, start_utc, end_utc):
            continue
        if q:
            haystack = " ".join(
                [
                    evt.flow_id,
                    evt.src_ip,
                    evt.dst_ip,
                    str(evt.src_port),
                    str(evt.dst_port),
                    evt.protocol,
                    evt.host_scope,
                    evt.device_id or "",
                    evt.verdict.value,
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(evt)
    return filtered


def filter_alerts(
    alerts: Sequence[StructuredThreatAlert],
    *,
    verdict: str = "ALL",
    severity: str = "ALL",
    device: str = "ALL",
    search: str = "",
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
) -> list[StructuredThreatAlert]:
    """Filter StructuredThreatAlert records by verdict, severity, device, search, and time."""
    q = search.strip().lower()
    filtered: list[StructuredThreatAlert] = []
    for alert in alerts:
        if verdict != "ALL" and alert.verdict.value != verdict:
            continue
        if severity != "ALL" and alert.severity.value != severity:
            continue
        dev_label = alert.device_id or alert.host_scope
        if device != "ALL" and dev_label != device and alert.host_scope != device:
            continue
        if not _in_time_range(alert.timestamp_utc, start_utc, end_utc):
            continue
        if q:
            haystack = " ".join(
                [
                    alert.alert_id,
                    alert.flow_id,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.protocol,
                    alert.host_scope,
                    alert.device_id or "",
                    alert.predicted_class or "",
                    alert.verdict.value,
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(alert)
    return filtered


def filter_incidents(
    incidents: Sequence[IncidentHistoryRecord],
    *,
    status: str = "ALL",
    severity: str = "ALL",
    device: str = "ALL",
    search: str = "",
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
) -> list[IncidentHistoryRecord]:
    """Filter IncidentHistoryRecord entries."""
    q = search.strip().lower()
    filtered: list[IncidentHistoryRecord] = []
    for inc in incidents:
        alert = inc.latest_alert
        if status != "ALL" and inc.status != status:
            continue
        if severity != "ALL" and alert.severity.value != severity:
            continue
        dev_label = alert.device_id or alert.host_scope
        if device != "ALL" and dev_label != device and alert.host_scope != device:
            continue
        if not _in_time_range(inc.last_seen_utc, start_utc, end_utc):
            continue
        if q:
            haystack = " ".join(
                [
                    inc.incident_id,
                    inc.incident_key,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.host_scope,
                    alert.device_id or "",
                    alert.predicted_class or "",
                    alert.verdict.value,
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(inc)
    return filtered


class DashboardDataService:
    """Adapter bridging NetSentinelPipeline (LIVE) and deterministic fixtures (DEMO)."""

    def __init__(
        self,
        *,
        mode: DashboardMode = DashboardMode.DEMO,
        pipeline: NetSentinelPipeline | None = None,
        pipeline_factory: Callable[[], NetSentinelPipeline] | None = None,
        activity_limit: int = 250,
        incident_limit: int = 250,
    ) -> None:
        self._mode = mode
        self._pipeline = pipeline
        self._pipeline_factory = pipeline_factory
        self._activity_limit = max(1, min(int(activity_limit), 1000))
        self._incident_limit = max(1, min(int(incident_limit), 1000))
        self._live_error: str | None = None
        self._consumer = BoundedDashboardConsumer()

        if self._mode is DashboardMode.LIVE and self._pipeline is None:
            self._initialize_live_pipeline()

    @property
    def mode(self) -> DashboardMode:
        return self._mode

    @property
    def live_error(self) -> str | None:
        return self._live_error

    @property
    def pipeline(self) -> NetSentinelPipeline | None:
        return self._pipeline

    @property
    def consumer(self) -> BoundedDashboardConsumer:
        return self._consumer

    def set_mode(self, mode: DashboardMode) -> DashboardState:
        """Switch explicitly between DEMO and LIVE mode without silent fallback."""
        self._mode = mode
        if mode is DashboardMode.LIVE and self._pipeline is None:
            self._initialize_live_pipeline()
        return self.get_state()

    def attach_pipeline(self, pipeline: NetSentinelPipeline) -> None:
        """Attach a pre-initialized NetSentinelPipeline for LIVE mode."""
        self._pipeline = pipeline
        self._live_error = None
        if self._consumer not in pipeline.dashboard_consumers:
            pipeline.dashboard_consumers.append(self._consumer)

    def _initialize_live_pipeline(self) -> None:
        """Attempt live pipeline initialization; record explicit error on failure."""
        try:
            if self._pipeline_factory is not None:
                pipe = self._pipeline_factory()
            else:
                pipe = NetSentinelPipeline(
                    auto_discover_models=True,
                    dashboard_consumers=[self._consumer],
                )
            self._pipeline = pipe
            self._live_error = None
        except Exception as exc:
            self._pipeline = None
            self._live_error = f"Live pipeline initialization failed: {exc}"
            logger.warning("%s", self._live_error)

    def retry_live_initialization(self) -> DashboardState:
        """Explicitly retry live pipeline initialization."""
        self._pipeline = None
        self._initialize_live_pipeline()
        return self.get_state()

    def get_state(self) -> DashboardState:
        """Retrieve the current DashboardState for the active mode.

        In DEMO mode: returns deterministic sample fixtures.
        In LIVE mode: returns live pipeline snapshot or explicit error state (never demo fallback).
        """
        if self._mode is DashboardMode.DEMO:
            snapshot = build_sample_dashboard_snapshot()
            return DashboardState(
                mode=DashboardMode.DEMO,
                snapshot=snapshot,
                is_live_ready=False,
                live_error=None,
                last_refreshed_utc=utc_now(),
                warnings=["DEMO MODE active: displaying deterministic M1 fixture data."],
            )

        if self._pipeline is None:
            return DashboardState(
                mode=DashboardMode.LIVE,
                snapshot=None,
                is_live_ready=False,
                live_error=self._live_error or "Live pipeline is not initialized.",
                last_refreshed_utc=utc_now(),
            )

        try:
            snapshot = self._pipeline.get_dashboard_snapshot(
                activity_limit=self._activity_limit,
                incident_limit=self._incident_limit,
            )
            warnings: list[str] = []
            if not snapshot.ml_available:
                err_detail = self._pipeline.model_load_error or "No trained model bundle loaded."
                warnings.append(f"ML unavailable — running in passive local-baseline-only mode ({err_detail}).")
            return DashboardState(
                mode=DashboardMode.LIVE,
                snapshot=snapshot,
                is_live_ready=True,
                live_error=None,
                last_refreshed_utc=utc_now(),
                warnings=warnings,
            )
        except Exception as exc:
            err_msg = f"Failed to retrieve live pipeline snapshot: {exc}"
            logger.warning("%s", err_msg)
            return DashboardState(
                mode=DashboardMode.LIVE,
                snapshot=None,
                is_live_ready=False,
                live_error=err_msg,
                last_refreshed_utc=utc_now(),
            )

    def get_model_metadata(self) -> ModelBundleMetadata | None:
        """Expose model bundle metadata when a live ModelManager is loaded."""
        if self._mode is DashboardMode.LIVE and self._pipeline is not None:
            if self._pipeline.model_manager is not None:
                return self._pipeline.model_manager.get_bundle_metadata()
        return None
