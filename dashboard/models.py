"""Typed view models and AIRR compatibility structures for the NetSentinel dashboard."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from detection.contracts import DashboardSnapshot, utc_now


class DashboardMode(str, Enum):
    """Explicit operating mode for the dashboard."""

    DEMO = "DEMO"
    LIVE = "LIVE"


@dataclass(frozen=True)
class DeviceIdentityClassification:
    """Explicit verification classification for a device or host scope."""

    tier: Literal["VERIFIED", "MAC_DERIVED", "UNVERIFIED", "INTERFACE_FALLBACK"]
    label: str
    is_verified_device: bool
    reason: str


@dataclass(frozen=True)
class AIRRCompatibilityRecord:
    """Read-only AIRR attachment structure for future response-policy integration.

    No response execution is implemented in M2; all fields reflect passive advisory state.
    """

    incident_id: str
    recommended_response: str
    approval_status: Literal["NOT_APPLICABLE_PASSIVE_ONLY", "PENDING_APPROVAL", "APPROVED", "REJECTED"] = (
        "NOT_APPLICABLE_PASSIVE_ONLY"
    )
    action_execution_status: Literal["PASSIVE_ONLY_DISABLED", "NOT_EXECUTED", "EXECUTED", "FAILED"] = (
        "PASSIVE_ONLY_DISABLED"
    )
    action_history: list[dict[str, str]] = field(default_factory=list)
    recovery_verification: Literal["NOT_APPLICABLE", "PENDING", "VERIFIED"] = "NOT_APPLICABLE"
    notes: str = (
        "AIRR (Adaptive Incident Response & Recovery) is scheduled for a future milestone. "
        "NetSentinel AI 2.0 operates in strictly passive advisory mode."
    )


@dataclass(frozen=True)
class OverviewMetrics:
    """Aggregated summary metrics derived from a DashboardSnapshot."""

    active_devices: int
    verified_devices: int
    unverified_scopes: int
    total_flows_processed: int
    confirmed_malicious_count: int
    analyst_review_count: int
    suspicious_anomaly_count: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_or_info_alerts: int
    total_incidents: int
    open_incidents: int
    ml_available: bool
    bundle_version: str
    is_demo_data: bool
    mac_derived_devices: int = 0
    unverified_identities: int = 0
    interface_fallback_scopes: int = 0
    degraded_monitoring: bool = False
    dropped_batches: int = 0
    dropped_flows: int = 0
    pending_batches: int = 0
    queue_high_water_mark: int = 0
    processing_errors: int = 0
    active_overload: bool = False
    recovered_since_overflow: bool = False
    warming_up_devices: int = 0
    ready_devices: int = 0


@dataclass(frozen=True)
class ModelProfileOption:
    """Selectable ML bundle profile descriptor for auditable operator configuration."""

    profile_id: str
    label: str
    mode_kind: Literal["auto", "bundle", "baseline_only"]
    bundle_dir: str | None = None
    bundle_version: str = "unknown"
    schema_compatible: bool = True
    policy_version: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class DashboardState:
    """Immutable state snapshot handed to Streamlit pages."""

    mode: DashboardMode
    snapshot: DashboardSnapshot | None
    is_live_ready: bool
    live_error: str | None = None
    last_refreshed_utc: datetime = field(default_factory=utc_now)
    warnings: list[str] = field(default_factory=list)
    capture_state: Literal["stopped", "starting", "running", "stopping", "error"] = "stopped"
    capture_error: str | None = None
    active_interface: str | None = None
    available_interfaces: list[str] = field(default_factory=list)
    collector_metrics: dict[str, Any] = field(default_factory=dict)
    selected_model_profile: str | None = None
    selected_models_root: str | None = None
