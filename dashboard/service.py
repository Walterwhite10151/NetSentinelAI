"""Dashboard data adapter/service decoupling Streamlit UI from detection internals."""

from __future__ import annotations

import os
import logging
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from agent.network_collector import CollectorConfig, NetworkCollector
from agent.platform_adapter import InterfaceInfo, PlatformAdapter
from dashboard.models import (
    AIRRCompatibilityRecord,
    DashboardMode,
    DashboardState,
    DeviceIdentityClassification,
    ModelProfileOption,
    OverviewMetrics,
)
from detection.contracts import (
    BatchDetectionReport,
    CollectorProtocol,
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
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.model_selection import (
    DeploymentMode,
    ModelSelectionDecision,
    ModelSelectionPolicy,
)
from detection.pipeline import CaptureState, NetSentinelPipeline
from detection.schema import Severity, Verdict

logger = logging.getLogger(__name__)

_VERIFIED_IDENTITY_SOURCES = frozenset(
    {"configured_device_id", "verified_dhcp_alias", "dhcp_rebound_alias", "verified_alias"}
)
_MAC_DERIVED_SOURCES = frozenset({"mac_derived", "mac_randomized_warning"})
_INTERFACE_FALLBACK_SOURCES = frozenset(
    {"interface_fallback", "interface_fallback_unverified", "missing_identity_fallback", "interface"}
)
_INTERFACE_FALLBACK_SCOPES = frozenset({"global", "default", "unidentified_device"})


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
    """Classify device identity strictly across 4 tiers: VERIFIED, MAC_DERIVED, UNVERIFIED, INTERFACE_FALLBACK.

    A MAC observation alone or collector default_device_id alone (SEC-04) never establishes verified ownership.
    """
    scope_lower = profile.host_scope.strip().lower()
    src = (profile.identity_source or "").strip().lower()

    if (
        scope_lower.startswith("interface:")
        or scope_lower in _INTERFACE_FALLBACK_SCOPES
        or src in _INTERFACE_FALLBACK_SOURCES
    ):
        return DeviceIdentityClassification(
            tier="INTERFACE_FALLBACK",
            label="Interface / Fallback Scope",
            is_verified_device=False,
            reason=f"Scope '{profile.host_scope}' ({profile.identity_source}) is an interface-level fallback, not a device.",
        )

    if src in _MAC_DERIVED_SOURCES or (
        scope_lower.startswith("mac:") and src not in _VERIFIED_IDENTITY_SOURCES
    ):
        return DeviceIdentityClassification(
            tier="MAC_DERIVED",
            label="MAC-Derived Identity",
            is_verified_device=False,
            reason=(
                f"Identity derived solely from observed L2 MAC ({profile.identity_source}); "
                "MAC observation alone does not establish verified device ownership."
            ),
        )

    has_verified_anchor = bool(profile.device_id and profile.device_id.strip()) or scope_lower.startswith(
        "device:"
    )
    if src in _VERIFIED_IDENTITY_SOURCES and has_verified_anchor:
        return DeviceIdentityClassification(
            tier="VERIFIED",
            label="Verified Device",
            is_verified_device=True,
            reason=f"Explicit verified device mapping backed by {profile.identity_source}.",
        )

    return DeviceIdentityClassification(
        tier="UNVERIFIED",
        label="Unverified Identity",
        is_verified_device=False,
        reason=f"Unverified or ambiguous identity provenance ({profile.identity_source or 'unspecified'}).",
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
    mac_derived = 0
    unverified_id = 0
    iface_fallback = 0
    for dev in snapshot.device_inventory:
        cls = classify_device_identity(dev)
        if cls.tier == "VERIFIED":
            verified += 1
        elif cls.tier == "MAC_DERIVED":
            mac_derived += 1
        elif cls.tier == "INTERFACE_FALLBACK":
            iface_fallback += 1
        else:
            unverified_id += 1
    warming_up_cnt = sum(1 for d in snapshot.device_inventory if d.baseline_status != "READY")
    ready_cnt = len(snapshot.device_inventory) - warming_up_cnt
    unverified = mac_derived + unverified_id + iface_fallback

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
        mac_derived_devices=mac_derived,
        unverified_identities=unverified_id,
        interface_fallback_scopes=iface_fallback,
        degraded_monitoring=bool(snapshot.pipeline_health.get("degraded_monitoring", False)),
        dropped_batches=int(snapshot.pipeline_health.get("batches_dropped_queue_full", 0)),
        dropped_flows=int(snapshot.pipeline_health.get("flows_dropped_queue_full", 0)),
        pending_batches=int(snapshot.pipeline_health.get("pending_batches", 0)),
        queue_high_water_mark=int(snapshot.pipeline_health.get("queue_high_water_mark", 0)),
        processing_errors=int(snapshot.pipeline_health.get("processing_errors", snapshot.pipeline_health.get("inference_errors", 0))),
        active_overload=bool(snapshot.pipeline_health.get("active_overload", False)),
        recovered_since_overflow=bool(snapshot.pipeline_health.get("recovered_since_overflow", False)),
        warming_up_devices=warming_up_cnt,
        ready_devices=ready_cnt,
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
    verdict: str = "ALL",
    detection_origin: str = "ALL",
    device: str = "ALL",
    search: str = "",
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
) -> list[IncidentHistoryRecord]:
    """Filter IncidentHistoryRecord entries across status, severity, verdict, origin, device, and search."""
    q = search.strip().lower()
    filtered: list[IncidentHistoryRecord] = []
    for inc in incidents:
        alert = inc.latest_alert
        if status != "ALL" and inc.status != status:
            continue
        if severity != "ALL" and alert.severity.value != severity:
            continue
        if verdict != "ALL" and alert.verdict.value != verdict:
            continue
        origin = alert.decision_breakdown.detection_origin or "unknown"
        if detection_origin != "ALL" and origin != detection_origin:
            continue
        dev_label = alert.device_id or alert.host_scope
        if device != "ALL" and dev_label != device and alert.host_scope != device:
            continue
        if not _in_time_range(inc.last_seen_utc, start_utc, end_utc):
            continue
        if q:
            bundle_ver = str((alert.supervised_evidence or {}).get("bundle_version") or "")
            gates = " ".join(alert.decision_breakdown.triggered_gates or ())
            haystack = " ".join(
                [
                    inc.incident_id,
                    inc.incident_key,
                    alert.src_ip,
                    alert.dst_ip,
                    str(alert.dst_port),
                    alert.protocol,
                    alert.host_scope,
                    alert.device_id or "",
                    alert.predicted_class or "",
                    alert.verdict.value,
                    origin,
                    bundle_ver,
                    gates,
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
        collector_factory: Callable[[str | None], CollectorProtocol] | None = None,
        platform_adapter: PlatformAdapter | None = None,
        baseline_db_path: str | Path | None = None,
        incident_db_path: str | Path | None = None,
        incident_archive_dir: str | Path | None = None,
        incident_retention_days: float | None = None,
        max_incidents: int | None = None,
        models_root: str | Path | None = None,
        model_profile: str | None = None,
        interface: str | None = None,
        deployment_mode: DeploymentMode | None = None,
        capture_topology: str | None = None,
        promiscuous: bool | None = None,
        auto_start_capture: bool = True,
        activity_limit: int = 250,
        incident_limit: int = 250,
    ) -> None:
        self._mode = mode
        self._pipeline = pipeline
        self._pipeline_factory = pipeline_factory
        self._collector_factory = collector_factory
        self._platform_adapter = platform_adapter or PlatformAdapter()
        env_base_db = os.environ.get("NETSENTINEL_BASELINE_DB")
        env_inc_db = os.environ.get("NETSENTINEL_INCIDENT_DB")
        env_archive_dir = os.environ.get("NETSENTINEL_INCIDENT_ARCHIVE_DIR")
        env_ret_days = os.environ.get("NETSENTINEL_RETENTION_DAYS")
        env_max_inc = os.environ.get("NETSENTINEL_MAX_INCIDENTS")
        env_models_root = os.environ.get("NETSENTINEL_MODELS_ROOT")
        env_profile = os.environ.get("NETSENTINEL_MODEL_PROFILE")
        env_iface = os.environ.get("NETSENTINEL_INTERFACE")
        env_dep_mode = os.environ.get("NETSENTINEL_DEPLOYMENT_MODE")
        env_topo = os.environ.get("NETSENTINEL_CAPTURE_TOPOLOGY")
        env_promisc = os.environ.get("NETSENTINEL_PROMISCUOUS")

        self._baseline_db_path = (
            Path(baseline_db_path)
            if baseline_db_path is not None
            else (Path(env_base_db) if env_base_db else (Path("data") / "netsentinel_live_baseline.db"))
        )
        self._incident_db_path = (
            Path(incident_db_path)
            if incident_db_path is not None
            else (Path(env_inc_db) if env_inc_db else (Path("data") / "netsentinel_live_incidents.db"))
        )
        raw_arch = str(incident_archive_dir) if incident_archive_dir is not None else (env_archive_dir or "")
        self._incident_archive_dir: Path | None = Path(raw_arch.strip()) if raw_arch.strip() else None
        if incident_retention_days is not None:
            self._incident_retention_days: float | None = float(incident_retention_days)
        elif env_ret_days and env_ret_days.strip():
            self._incident_retention_days = float(env_ret_days.strip())
        else:
            self._incident_retention_days = None
        if max_incidents is not None:
            self._max_incidents = max(1, int(max_incidents))
        elif env_max_inc and env_max_inc.strip():
            self._max_incidents = max(1, int(env_max_inc.strip()))
        else:
            self._max_incidents = 1000
        raw_root = str(models_root) if models_root is not None else (env_models_root or "")
        self._models_root: str | None = raw_root.strip() or None
        raw_prof = model_profile if model_profile is not None else env_profile
        self._selected_model_profile: str | None = raw_prof.strip() if raw_prof and raw_prof.strip() else None
        raw_iface = interface if interface is not None else env_iface
        self._selected_interface = raw_iface.strip() if raw_iface and raw_iface.strip() else None
        raw_dep = str(deployment_mode or env_dep_mode or "endpoint").strip().lower()
        self._deployment_mode: DeploymentMode = "network_sensor" if raw_dep == "network_sensor" else "endpoint"
        raw_topo = str(capture_topology or env_topo or ("span_mirror" if self._deployment_mode == "network_sensor" else "local_nic")).strip()
        self._capture_topology: str = raw_topo if raw_topo in ("local_nic", "span_mirror", "network_tap") else "local_nic"
        if promiscuous is not None:
            self._promiscuous: bool = bool(promiscuous)
        elif env_promisc is not None and env_promisc.strip():
            self._promiscuous = env_promisc.strip().lower() in ("1", "true", "yes")
        else:
            self._promiscuous = self._deployment_mode == "network_sensor"
        self._auto_start_capture = bool(auto_start_capture)
        self._activity_limit = max(1, min(int(activity_limit), 1000))
        self._incident_limit = max(1, min(int(incident_limit), 1000))
        self._live_error: str | None = None
        self._capture_error: str | None = None
        self._owned_baseline: LocalBaselineTracker | None = None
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
    def capture_error(self) -> str | None:
        if self._pipeline is not None and self._pipeline.capture_error:
            return self._pipeline.capture_error
        return self._capture_error

    @property
    def selected_interface(self) -> str | None:
        return self._selected_interface

    @property
    def selected_model_profile(self) -> str | None:
        return self._selected_model_profile

    @property
    def selected_models_root(self) -> str | None:
        return self._models_root

    @property
    def deployment_mode(self) -> DeploymentMode:
        return self._deployment_mode

    @property
    def capture_topology(self) -> str:
        return self._capture_topology

    @property
    def promiscuous(self) -> bool:
        return self._promiscuous

    def set_deployment_mode(
        self,
        deployment_mode: DeploymentMode,
        *,
        capture_topology: str | None = None,
        promiscuous: bool | None = None,
        reload_pipeline: bool = True,
    ) -> DashboardState:
        """Switch deployment profile between Endpoint NIDS and Network Sensor NIDS."""
        new_mode: DeploymentMode = "network_sensor" if deployment_mode == "network_sensor" else "endpoint"
        new_topo = capture_topology or ("span_mirror" if new_mode == "network_sensor" else "local_nic")
        new_promisc = bool(promiscuous) if promiscuous is not None else (new_mode == "network_sensor")
        changed = (
            new_mode != self._deployment_mode
            or new_topo != self._capture_topology
            or new_promisc != self._promiscuous
        )
        self._deployment_mode = new_mode
        self._capture_topology = new_topo
        self._promiscuous = new_promisc
        if reload_pipeline and changed and self._mode is DashboardMode.LIVE:
            return self.retry_live_initialization()
        return self.get_state()

    def get_capture_environment_check(self) -> dict[str, Any]:
        """Inspect OS, privileges, interfaces, and SPAN/endpoint visibility notes."""
        return self._platform_adapter.check_capture_environment(
            interface=self._selected_interface,
            deployment_mode=self._deployment_mode,
            promiscuous=self._promiscuous,
        )

    def get_model_selection_decision(self) -> dict[str, Any] | None:
        if self._mode is DashboardMode.LIVE and self._pipeline is not None:
            snap_dec = self._pipeline.get_dashboard_snapshot(activity_limit=1, incident_limit=1).pipeline_health.get("model_selection")
            if isinstance(snap_dec, dict):
                return snap_dec
        return None

    def _search_roots(self) -> tuple[str, ...]:
        if self._models_root:
            return (self._models_root, "models/v2", "models")
        return ("models/v2", "models")

    def list_available_model_profiles(self) -> list[ModelProfileOption]:
        """List explicit operator-selectable model profiles without auto-switching by scenario."""
        options: list[ModelProfileOption] = [
            ModelProfileOption(
                profile_id="auto",
                label="Adaptive Policy (Deterministic ModelSelectionPolicy)",
                mode_kind="auto",
                bundle_version="auto",
                schema_compatible=True,
            ),
            ModelProfileOption(
                profile_id="baseline-only",
                label="Baseline-only (Passive drift monitoring, ML disabled)",
                mode_kind="baseline_only",
                bundle_version="unavailable-baseline-only",
                schema_compatible=True,
            ),
        ]
        seen_dirs: set[Path] = set()
        for root in self._search_roots():
            rpath = Path(root)
            if not rpath.exists():
                continue
            candidates: list[Path] = []
            if (rpath / "manifest.json").is_file():
                candidates.append(rpath)
            if rpath.is_dir():
                candidates.extend(sorted([p for p in rpath.iterdir() if p.is_dir() and (p / "manifest.json").is_file()], key=lambda p: p.name))
            for cand in candidates:
                res = cand.resolve()
                if res in seen_dirs:
                    continue
                seen_dirs.add(res)
                info = ModelManager.inspect_bundle_manifest(cand)
                status_tag = "OK" if info.get("compatible") else "INCOMPATIBLE"
                options.append(
                    ModelProfileOption(
                        profile_id=str(info["profile_id"]),
                        label=f"{info['profile_id']} ({info['bundle_version']} — {status_tag})",
                        mode_kind="bundle",
                        bundle_dir=str(cand),
                        bundle_version=str(info.get("bundle_version", "unknown")),
                        schema_compatible=bool(info.get("compatible", False)),
                        policy_version=info.get("policy_version"),
                        error=info.get("error"),
                    )
                )
        return options

    def set_models_root(self, models_root: str | None) -> None:
        cleaned = models_root.strip() if models_root and models_root.strip() else None
        self._models_root = cleaned

    def set_model_profile(self, profile: str | None, *, reload_pipeline: bool = True) -> DashboardState:
        """Select explicit model profile ('auto', 'baseline-only', folder name, or bundle path)."""
        cleaned = profile.strip() if profile and profile.strip() else None
        new_prof = None if cleaned in (None, "auto", "Auto-discover (Default priority: candidate_003)", "Adaptive Policy (Deterministic ModelSelectionPolicy)") else cleaned
        changed = new_prof != self._selected_model_profile
        self._selected_model_profile = new_prof
        if reload_pipeline and changed and self._mode is DashboardMode.LIVE:
            return self.retry_live_initialization()
        return self.get_state()

    @property
    def pipeline(self) -> NetSentinelPipeline | None:
        return self._pipeline

    @property
    def consumer(self) -> BoundedDashboardConsumer:
        return self._consumer

    def list_available_interfaces(self) -> list[InterfaceInfo]:
        """Discover passive capture interfaces on the host OS without raising on adapter errors."""
        try:
            return self._platform_adapter.list_interfaces()
        except Exception as exc:
            logger.warning("Interface discovery failed: %s", exc)
            return []

    def set_interface(self, interface: str | None) -> None:
        """Select the target interface for live network capture."""
        cleaned = interface.strip() if interface and interface.strip() else None
        self._selected_interface = None if cleaned in (None, "auto", "Auto-select") else cleaned

    def set_mode(self, mode: DashboardMode) -> DashboardState:
        """Switch explicitly between DEMO and LIVE mode without silent fallback."""
        previous_mode = self._mode
        self._mode = mode
        if mode is DashboardMode.DEMO:
            if previous_mode is DashboardMode.LIVE:
                self.stop_live_capture()
            return self.get_state()

        if self._pipeline is None:
            self._initialize_live_pipeline()
        elif (
            self._auto_start_capture
            and self._pipeline.collector is not None
            and self._pipeline.capture_state is CaptureState.STOPPED
        ):
            self._start_pipeline_capture(self._pipeline, interface=self._selected_interface)
        return self.get_state()

    def attach_pipeline(self, pipeline: NetSentinelPipeline) -> None:
        """Attach a pre-initialized NetSentinelPipeline for LIVE mode."""
        self._pipeline = pipeline
        self._live_error = None
        self._capture_error = pipeline.capture_error
        if self._consumer not in pipeline.dashboard_consumers:
            pipeline.dashboard_consumers.append(self._consumer)

    def _create_collector(self, interface: str | None) -> CollectorProtocol:
        if self._collector_factory is not None:
            return self._collector_factory(interface)
        return NetworkCollector(
            config=CollectorConfig(
                interface=interface,
                promiscuous=self._promiscuous,
                deployment_mode=self._deployment_mode,
                capture_topology=self._capture_topology,  # type: ignore[arg-type]
                idle_timeout_sec=15.0,
                fin_timeout_sec=2.0,
                expiration_poll_interval_sec=0.25,
            ),
            platform_adapter=self._platform_adapter,
        )

    def _start_pipeline_capture(
        self,
        pipeline: NetSentinelPipeline,
        *,
        interface: str | None,
    ) -> None:
        try:
            pipeline.start_capture(
                interface=interface,
                collector_factory=self._create_collector,
            )
            self._capture_error = None
        except Exception as exc:
            self._capture_error = str(exc)
            logger.warning("Live network capture failed to start: %s", exc)

    def _initialize_live_pipeline(self) -> None:
        """Attempt live pipeline + passive collector initialization; record explicit error on failure."""
        try:
            if self._pipeline_factory is not None:
                pipe = self._pipeline_factory()
            else:
                if self._owned_baseline is not None:
                    self._owned_baseline.close()
                    self._owned_baseline = None
                baseline = LocalBaselineTracker(db_path=self._baseline_db_path)
                self._owned_baseline = baseline
                collector = self._create_collector(self._selected_interface)
                search_roots = self._search_roots()
                bundle_dir: str | Path | None = None
                auto_disc = True
                if self._selected_model_profile in ("baseline-only", "none"):
                    auto_disc = False
                elif self._selected_model_profile is not None:
                    auto_disc = False
                    prof_path = Path(self._selected_model_profile)
                    if prof_path.exists():
                        bundle_dir = prof_path
                    else:
                        matched = next(
                            (opt.bundle_dir for opt in self.list_available_model_profiles() if opt.profile_id == self._selected_model_profile and opt.bundle_dir),
                            None,
                        )
                        bundle_dir = matched if matched is not None else prof_path
                sel_policy = (
                    ModelSelectionPolicy(
                        selection_mode="baseline_only",
                        manual_profile_or_dir="baseline-only",
                        deployment_mode=self._deployment_mode,
                    )
                    if not auto_disc and bundle_dir is None
                    else ModelSelectionPolicy(
                        selection_mode="adaptive" if auto_disc else "manual_override",
                        manual_profile_or_dir=str(bundle_dir) if bundle_dir is not None else None,
                        deployment_mode=self._deployment_mode,
                    )
                )
                pipe = NetSentinelPipeline(
                    collector=collector,
                    baseline_tracker=baseline,
                    model_bundle_dir=bundle_dir,
                    model_search_roots=search_roots,
                    auto_discover_models=auto_disc,
                    selection_policy=sel_policy,
                    deployment_mode=self._deployment_mode,
                    capture_topology=self._capture_topology,
                    max_incidents=self._max_incidents,
                    incident_db_path=self._incident_db_path,
                    incident_archive_dir=self._incident_archive_dir,
                    incident_retention_days=self._incident_retention_days,
                    dashboard_consumers=[self._consumer],
                )
            self._pipeline = pipe
            self._live_error = None
            if self._consumer not in pipe.dashboard_consumers:
                pipe.dashboard_consumers.append(self._consumer)
            if self._auto_start_capture and pipe.collector is not None:
                self._start_pipeline_capture(pipe, interface=self._selected_interface)
        except Exception as exc:
            self._pipeline = None
            self._live_error = f"Live pipeline initialization failed: {exc}"
            self._capture_error = str(exc)
            logger.warning("%s", self._live_error)

    def start_live_capture(self, interface: str | None = None) -> DashboardState:
        """Explicitly start (or restart on a selected interface) passive live capture in LIVE mode."""
        if self._mode is not DashboardMode.LIVE:
            self._capture_error = "Live capture can only be started in LIVE mode."
            return self.get_state()

        if interface is not None:
            self.set_interface(interface)

        if self._pipeline is None:
            prev_auto = self._auto_start_capture
            self._auto_start_capture = False
            try:
                self._initialize_live_pipeline()
            finally:
                self._auto_start_capture = prev_auto
            if self._pipeline is None:
                return self.get_state()

        pipe = self._pipeline
        if pipe.capture_state in (CaptureState.STARTING, CaptureState.RUNNING):
            current_iface = pipe.capture_interface
            requested = self._selected_interface
            if requested is None or requested == current_iface:
                return self.get_state()
            pipe.stop_capture()

        if pipe.collector is None or (
            getattr(getattr(pipe.collector, "config", None), "interface", None) != self._selected_interface
        ):
            pipe.collector = self._create_collector(self._selected_interface)

        self._start_pipeline_capture(pipe, interface=self._selected_interface)
        return self.get_state()

    def stop_live_capture(self) -> DashboardState:
        """Explicitly stop passive live capture and flush buffered flows."""
        if self._pipeline is not None:
            try:
                self._pipeline.stop_capture()
            except Exception as exc:
                self._capture_error = f"Failed to stop capture cleanly: {exc}"
                logger.warning("%s", self._capture_error)
        return self.get_state()

    def retry_live_initialization(self) -> DashboardState:
        """Explicitly retry live pipeline and collector initialization."""
        self.shutdown()
        self._pipeline = None
        self._initialize_live_pipeline()
        return self.get_state()

    def acknowledge_degraded_monitoring(self) -> DashboardState:
        """Acknowledge recovered overflow/error degraded status so dashboard warning clears cleanly."""
        if self._pipeline is not None and hasattr(self._pipeline, "acknowledge_degraded_state"):
            self._pipeline.acknowledge_degraded_state()
        return self.get_state()

    def shutdown(self) -> None:
        """Release live capture, background workers, and owned baseline storage cleanly."""
        if self._pipeline is not None:
            try:
                self._pipeline.stop_capture()
            except Exception as exc:
                logger.warning("Error stopping capture during shutdown: %s", exc)
            try:
                self._pipeline.stop()
            except Exception as exc:
                logger.warning("Error stopping pipeline worker during shutdown: %s", exc)
            if hasattr(self._pipeline, "deduplicator") and hasattr(self._pipeline.deduplicator, "close"):
                try:
                    self._pipeline.deduplicator.close()
                except Exception as exc:
                    logger.warning("Error closing incident store during shutdown: %s", exc)
        if self._owned_baseline is not None:
            try:
                self._owned_baseline.close()
            finally:
                self._owned_baseline = None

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
                capture_state="stopped",
                capture_error=None,
                active_interface=None,
                available_interfaces=[],
                collector_metrics={},
            )

        iface_names = [i.name for i in self.list_available_interfaces()]

        if self._pipeline is None:
            return DashboardState(
                mode=DashboardMode.LIVE,
                snapshot=None,
                is_live_ready=False,
                live_error=self._live_error or "Live pipeline is not initialized.",
                last_refreshed_utc=utc_now(),
                capture_state="error",
                capture_error=self._capture_error or self._live_error,
                active_interface=self._selected_interface,
                available_interfaces=iface_names,
                collector_metrics={},
                selected_model_profile=self._selected_model_profile or "auto",
                selected_models_root=self._models_root,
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
            parity_info = snapshot.pipeline_health.get("feature_parity", {})
            if isinstance(parity_info, dict) and parity_info.get("warning"):
                warnings.append(str(parity_info["warning"]))
            cap_state = self._pipeline.capture_state.value
            cap_err = self._pipeline.capture_error or self._capture_error
            if cap_state == "error" and cap_err:
                warnings.append(f"Live capture error: {cap_err}")
            for deg_reason in snapshot.pipeline_health.get("degraded_reasons", []) or []:
                msg = f"DEGRADED MONITORING: {deg_reason}"
                if msg not in warnings and str(deg_reason) not in warnings:
                    warnings.append(msg)
            coll_metrics = snapshot.pipeline_health.get("collector_metrics", {})
            if isinstance(coll_metrics, dict):
                pkt_drops = int(coll_metrics.get("packets_dropped_queue_full", 0) or 0)
                if pkt_drops > 0:
                    warnings.append(
                        f"COLLECTOR OVERFLOW: Passive packet queue dropped {pkt_drops} packet(s) before flow aggregation."
                    )
            return DashboardState(
                mode=DashboardMode.LIVE,
                snapshot=snapshot,
                is_live_ready=True,
                live_error=None,
                last_refreshed_utc=utc_now(),
                warnings=warnings,
                capture_state=cap_state,  # type: ignore[arg-type]
                capture_error=cap_err,
                active_interface=self._pipeline.capture_interface or self._selected_interface,
                available_interfaces=iface_names,
                collector_metrics=dict(coll_metrics) if isinstance(coll_metrics, dict) else {},
                selected_model_profile=self._selected_model_profile or "auto",
                selected_models_root=self._models_root,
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
                capture_state="error",
                capture_error=err_msg,
                active_interface=self._selected_interface,
                available_interfaces=iface_names,
                collector_metrics={},
                selected_model_profile=self._selected_model_profile or "auto",
                selected_models_root=self._models_root,
            )

    def get_model_metadata(self) -> ModelBundleMetadata | None:
        """Expose model bundle metadata when a live ModelManager is loaded."""
        if self._mode is DashboardMode.LIVE and self._pipeline is not None:
            if self._pipeline.model_manager is not None:
                return self._pipeline.model_manager.get_bundle_metadata()
        return None
