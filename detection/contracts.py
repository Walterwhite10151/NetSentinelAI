"""Standardized cross-team input, policy, output, and protocol contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Protocol, Sequence, runtime_checkable

from pydantic import BaseModel, Field, model_validator

from detection.schema import (
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    RecommendedAction,
    Severity,
    Verdict,
)


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Layer 1 -> Layer 2 Contract (Vivek: Network Collector -> Divy: Preprocessor)
# ---------------------------------------------------------------------------


class RawNetworkFlow(BaseModel):
    """Raw cross-platform flow record emitted by Vivek's network collector.

    Uses O(1) online summary accumulators instead of unbounded packet length/IAT lists.
    """

    flow_id: str = Field(..., min_length=1)
    timestamp_utc: datetime = Field(default_factory=utc_now)
    src_ip: str = Field(..., min_length=1)
    dst_ip: str = Field(..., min_length=1)
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    protocol: Literal["TCP", "UDP", "ICMP", "OTHER"]
    interface_name: str = "default"

    flow_duration_ms: float = Field(..., ge=0.0)
    total_fwd_packets: int = Field(..., ge=0)
    total_bwd_packets: int = Field(..., ge=0)
    total_fwd_bytes: int = Field(..., ge=0)
    total_bwd_bytes: int = Field(..., ge=0)

    # O(1) packet length summary accumulators (IP layer bytes)
    fwd_pkt_len_mean: float = Field(0.0, ge=0.0)
    fwd_pkt_len_std: float = Field(0.0, ge=0.0)
    bwd_pkt_len_mean: float = Field(0.0, ge=0.0)
    bwd_pkt_len_std: float = Field(0.0, ge=0.0)
    pkt_len_min: float = Field(0.0, ge=0.0)
    pkt_len_max: float = Field(0.0, ge=0.0)

    # O(1) inter-arrival time summary accumulators (milliseconds)
    flow_iat_mean_ms: float = Field(0.0, ge=0.0)
    flow_iat_std_ms: float = Field(0.0, ge=0.0)
    fwd_iat_mean_ms: float = Field(0.0, ge=0.0)
    bwd_iat_mean_ms: float = Field(0.0, ge=0.0)

    syn_count: int = Field(0, ge=0)
    ack_count: int = Field(0, ge=0)
    fin_count: int = Field(0, ge=0)
    rst_count: int = Field(0, ge=0)
    psh_count: int = Field(0, ge=0)
    device_id: str | None = Field(
        None,
        description="Optional stable local device identifier (decoupled from ephemeral DHCP IP).",
    )
    src_mac: str | None = Field(
        None,
        description="Raw observed source L2 MAC address from first-seen direction (NOT guaranteed initiator).",
    )
    dst_mac: str | None = Field(
        None,
        description="Raw observed destination L2 MAC address kept separate from src_mac.",
    )
    verified_mac: str | None = Field(
        None,
        description="Verified endpoint device MAC only when protocol/config/direction evidence proves initiator.",
    )
    identity_status: str = Field(
        "unspecified",
        description="Explicit endpoint identity provenance (e.g. 'configured', 'verified_syn', 'unverified_midstream').",
    )
    src_unique_dst_ports_window: int = Field(1, ge=1, le=65535)


# ---------------------------------------------------------------------------
# Layer 2 -> Layer 3 Contract (Divy: Preprocessor -> Martin: Detection Engine)
# ---------------------------------------------------------------------------


class FlowMetadata(BaseModel):
    """Non-model flow context carried alongside canonical feature vectors."""

    flow_id: str = Field(..., min_length=1)
    timestamp_utc: datetime = Field(default_factory=utc_now)
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = Field(0, ge=0, le=65535)
    dst_port: int = Field(0, ge=0, le=65535)
    protocol: str = "OTHER"
    host_scope: str = Field(
        "global",
        description="Local baseline partition key (e.g., stable device scope, MAC scope, or fallback).",
    )
    interface_name: str = Field(
        "global",
        description="Capture interface name kept strictly separate from physical device identity.",
    )
    device_id: str | None = Field(
        None,
        description="Optional stable device identifier kept separate from canonical 28-feature vectors.",
    )
    src_mac: str | None = Field(
        None,
        description="Raw observed source L2 MAC address.",
    )
    dst_mac: str | None = Field(
        None,
        description="Raw observed destination L2 MAC address.",
    )
    verified_mac: str | None = Field(
        None,
        description="Endpoint device MAC backed by verified direction/configuration evidence.",
    )
    identity_status: str = Field(
        "unspecified",
        description="Endpoint identity confidence/source from upstream collector or caller.",
    )


class ProcessedFlowBatch(BaseModel):
    """Canonical feature batch emitted by Divy's feature engineering module."""

    schema_version: str = SCHEMA_VERSION
    schema_hash: str = CANONICAL_SCHEMA_HASH
    feature_names: tuple[str, ...] = CANONICAL_FEATURE_NAMES
    records: list[FlowMetadata]
    features: list[list[float]]

    @model_validator(mode="after")
    def _validate_alignment(self) -> "ProcessedFlowBatch":
        if len(self.records) != len(self.features):
            raise ValueError(
                f"Batch length mismatch: {len(self.records)} metadata records vs {len(self.features)} feature rows."
            )
        expected_len = len(CANONICAL_FEATURE_NAMES)
        for i, row in enumerate(self.features):
            if len(row) != expected_len:
                raise ValueError(
                    f"Row {i} has {len(row)} features; expected {expected_len}."
                )
        return self


# ---------------------------------------------------------------------------
# Layer 4 -> Layer 3 Contract (Ayush: Evaluation & Threshold Optimization)
# ---------------------------------------------------------------------------


class ModelValidationMetrics(BaseModel):
    """Validated held-out metrics recorded for a trained model slot."""

    model_name: str
    pr_auc: float = Field(..., ge=0.0, le=1.0)
    roc_auc: float = Field(..., ge=0.0, le=1.0)
    f1_macro: float = Field(..., ge=0.0, le=1.0)
    brier_score: float = Field(..., ge=0.0, le=1.0)
    expected_calibration_error: float = Field(0.0, ge=0.0, le=1.0)
    notes: str = ""


class DecisionPolicy(BaseModel):
    """Transparent, calibration-aware fusion weights & thresholds (tuned by Ayush)."""

    policy_version: str = "2.0.0"

    # Non-blind, performance-weighted model fusion weights (must sum > 0)
    rf_binary_weight: float = Field(0.45, ge=0.0)
    xgb_binary_weight: float = Field(0.55, ge=0.0)
    rf_multiclass_weight: float = Field(0.45, ge=0.0)
    xgb_multiclass_weight: float = Field(0.55, ge=0.0)

    # Calibrated decision thresholds
    attack_threshold: float = Field(0.65, gt=0.0, lt=1.0)
    multiclass_attack_threshold: float = Field(0.55, gt=0.0, lt=1.0)
    review_threshold: float = Field(0.40, gt=0.0, lt=1.0)
    category_min_confidence: float = Field(0.45, gt=0.0, lt=1.0)

    # Inter-model agreement & uncertainty gates
    max_binary_disagreement: float = Field(0.35, gt=0.0, le=1.0)
    max_multiclass_jsd: float = Field(0.30, gt=0.0, le=1.0)
    max_multiclass_entropy: float = Field(0.75, gt=0.0, le=1.0)
    min_multiclass_margin: float = Field(0.10, ge=0.0, le=1.0)

    # Unsupervised anomaly, OOD & local behavioural drift thresholds
    anomaly_score_threshold: float = Field(0.78, gt=0.0, le=1.0)
    ood_distance_threshold: float = Field(4.5, gt=0.0)
    ood_out_of_range_ratio_threshold: float = Field(0.20, gt=0.0, le=1.0)
    local_drift_z_threshold: float = Field(3.5, gt=0.5)

    # Guard against falsely trusting supervised consensus on extreme OOD inputs
    extreme_ood_override_threshold: float = Field(8.0, gt=0.0)
    ood_override_min_binary_prob: float = Field(0.70, ge=0.0, le=1.0)
    uncalibrated_estimator_guard: bool = True

    @model_validator(mode="after")
    def _validate_policy(self) -> "DecisionPolicy":
        if self.rf_binary_weight + self.xgb_binary_weight <= 0.0:
            raise ValueError("Sum of binary model weights must be positive.")
        if self.rf_multiclass_weight + self.xgb_multiclass_weight <= 0.0:
            raise ValueError("Sum of multiclass model weights must be positive.")
        if self.review_threshold >= self.attack_threshold:
            raise ValueError("review_threshold must be strictly less than attack_threshold.")
        return self

    @property
    def normalized_binary_weights(self) -> tuple[float, float]:
        total = self.rf_binary_weight + self.xgb_binary_weight
        return (self.rf_binary_weight / total, self.xgb_binary_weight / total)

    @property
    def normalized_multiclass_weights(self) -> tuple[float, float]:
        total = self.rf_multiclass_weight + self.xgb_multiclass_weight
        return (self.rf_multiclass_weight / total, self.xgb_multiclass_weight / total)


# ---------------------------------------------------------------------------
# Layer 3 -> Layer 5 Contract (Martin: Detection Engine -> Krish: Dashboard)
# ---------------------------------------------------------------------------


class ModelOutputsSummary(BaseModel):
    """Individual calibrated model scores & agreement/OOD diagnostics."""

    rf_binary_attack_prob: float = Field(..., ge=0.0, le=1.0)
    xgb_binary_attack_prob: float = Field(..., ge=0.0, le=1.0)
    weighted_binary_attack_prob: float = Field(..., ge=0.0, le=1.0)
    rf_multiclass_probs: dict[str, float]
    xgb_multiclass_probs: dict[str, float]
    weighted_multiclass_probs: dict[str, float]
    multiclass_attack_prob: float = Field(..., ge=0.0, le=1.0)
    isolation_forest_anomaly_score: float = Field(..., ge=0.0, le=1.0)
    ood_distance_score: float = Field(..., ge=0.0)
    ood_out_of_range_ratio: float = Field(..., ge=0.0, le=1.0)
    binary_model_disagreement: float = Field(..., ge=0.0, le=1.0)
    multiclass_jsd: float = Field(..., ge=0.0, le=1.0)
    normalized_entropy: float = Field(..., ge=0.0, le=1.0)
    multiclass_margin: float = Field(..., ge=0.0, le=1.0)


class BaselineAssessment(BaseModel):
    """Result from the SQLite local behavioural baseline tracker."""

    host_scope: str
    baseline_status: Literal["WARMING_UP", "READY"]
    observed_flows: int = Field(..., ge=0)
    warmup_required_flows: int = Field(..., ge=1)
    is_anomalous_drift: bool = False
    max_drift_z_score: float = Field(0.0, ge=0.0)
    drifted_features: list[str] = Field(default_factory=list)
    updated_baseline: bool = False
    baseline_age_seconds: float = Field(0.0, ge=0.0)
    first_seen_utc: datetime | None = None
    last_seen_utc: datetime | None = None
    anomaly_pattern: Literal["none", "warming_up", "one_off", "repeated", "sudden_shift"] = "none"
    recent_anomaly_count: int = Field(0, ge=0)
    identity_source: str = "explicit_scope"
    categorical_anomalies: list[str] = Field(
        default_factory=list,
        description="Discrete behavioural anomalies (unseen protocol, dst_port, or dst_ip novelty).",
    )
    note: str = ""


class DecisionBreakdown(BaseModel):
    """Audit trail explaining every rule and gate evaluated by DecisionEngine."""

    binary_fusion_weights: dict[str, float]
    multiclass_fusion_weights: dict[str, float]
    triggered_gates: list[str]
    reasons: list[str]
    passive_only: bool = True
    detection_origin: Literal[
        "direct_ml",
        "session_context_inherited",
        "uncertain_missing_context",
        "baseline_only",
    ] = "direct_ml"
    session_context_status: str | None = None
    parent_session_flow_id: str | None = None
    correlated_incident_key: str | None = None
    selected_model_id: str | None = None
    selected_model_version: str | None = None
    selection_mode: str | None = None
    investigation_guidance: list[str] = Field(default_factory=list)


class FeatureContribution(BaseModel):
    """Single SHAP feature attribution for analyst transparency."""

    feature_name: str
    feature_label: str
    unit: str
    observed_value: float
    shap_value: float
    direction: Literal["INCREASES_RISK", "DECREASES_RISK"]


class ShapExplanation(BaseModel):
    """SHAP explanation payload with explicit epistemic disclaimer."""

    model_used: str
    target_label: str
    base_value: float
    top_risk_drivers: list[FeatureContribution]
    top_mitigating_drivers: list[FeatureContribution]
    disclaimer: str = (
        "SHAP values show which flow features statistically influenced the model's "
        "prediction relative to its training reference; they explain model behaviour "
        "and do NOT constitute proof that a cyberattack occurred."
    )


class DetectionResult(BaseModel):
    """Complete prediction, uncertainty, baseline & explanation record per flow."""

    flow_id: str
    timestamp_utc: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    host_scope: str

    verdict: Verdict
    attack_category: str | None = None
    severity: Severity
    recommended_action: RecommendedAction

    calibrated_confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_score: float = Field(..., ge=0.0, le=1.0)

    model_outputs: ModelOutputsSummary
    baseline_context: BaselineAssessment
    decision_breakdown: DecisionBreakdown
    explanation: ShapExplanation | None = None


class BatchDetectionReport(BaseModel):
    """Aggregate report returned by DetectionEngine.analyze_batch()."""

    schema_version: str = SCHEMA_VERSION
    bundle_version: str
    generated_at_utc: datetime = Field(default_factory=utc_now)
    total_flows: int = Field(..., ge=0)
    verdict_counts: dict[str, int]
    results: list[DetectionResult]


class ModelBundleMetadata(BaseModel):
    """Discovered/loaded model bundle provenance, calibration, and limitation summary."""

    bundle_dir: str | None = None
    bundle_version: str
    created_at_utc: str | None = None
    schema_version: str = SCHEMA_VERSION
    schema_hash: str = CANONICAL_SCHEMA_HASH
    classes: tuple[str, ...] = ()
    calibration_status: dict[str, Any] = Field(default_factory=dict)
    training_provenance: dict[str, Any] = Field(default_factory=dict)
    has_preprocessing_bundle: bool = False
    preprocessing_config: dict[str, Any] | None = None
    byte_semantics: str = "unknown"
    feature_definition: dict[str, Any] = Field(default_factory=dict)
    known_limitations: dict[str, Any] = Field(default_factory=dict)
    validation_metrics: dict[str, ModelValidationMetrics] = Field(default_factory=dict)
    decision_policy: dict[str, Any] = Field(default_factory=dict)
    selection_decision: dict[str, Any] | None = None


class NetworkActivityEvent(BaseModel):
    """Normalized network activity feed event for Divy's dashboard."""

    event_id: str = Field(..., min_length=1)
    flow_id: str = Field(..., min_length=1)
    timestamp_utc: datetime
    device_id: str | None = None
    host_scope: str
    identity_source: str = "unspecified"
    identity_status: str = "unspecified"
    src_mac: str | None = None
    verified_mac: str | None = None
    src_ip: str
    dst_ip: str
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    protocol: str
    total_packets: int = Field(0, ge=0)
    total_bytes: int = Field(0, ge=0)
    flow_duration_ms: float = Field(0.0, ge=0.0)
    verdict: Verdict
    severity: Severity
    ml_available: bool = True


class DeviceProfileSummary(BaseModel):
    """Per-device inventory and local behavioural baseline summary for dashboard panels."""

    host_scope: str
    device_id: str | None = None
    verified_mac: str | None = None
    identity_source: str = "explicit_scope"
    baseline_status: Literal["WARMING_UP", "READY"]
    observed_flows: int = Field(..., ge=0)
    warmup_required_flows: int = Field(..., ge=1)
    baseline_age_seconds: float = Field(0.0, ge=0.0)
    first_seen_utc: datetime | None = None
    last_seen_utc: datetime | None = None
    is_pinned: bool = False
    recent_anomaly_count: int = Field(0, ge=0)
    last_verdict: Verdict | None = None


class StructuredThreatAlert(BaseModel):
    """End-to-end structured threat alert carrying supervised, baseline, OOD, and SHAP evidence."""

    alert_id: str = Field(..., min_length=1)
    incident_key: str = Field(..., min_length=1)
    timestamp_utc: datetime
    first_seen_utc: datetime
    last_seen_utc: datetime
    occurrence_count: int = Field(1, ge=1)

    flow_id: str
    device_id: str | None = None
    host_scope: str
    identity_source: str
    identity_status: str
    src_mac: str | None = None
    verified_mac: str | None = None

    src_ip: str
    dst_ip: str
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    protocol: str
    interface_name: str = "default"

    verdict: Verdict
    predicted_class: str | None = None
    severity: Severity
    recommended_action: RecommendedAction
    calibrated_confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_score: float = Field(..., ge=0.0, le=1.0)
    passive_only: bool = True

    supervised_evidence: dict[str, Any] = Field(default_factory=dict)
    baseline_evidence: BaselineAssessment
    ood_evidence: dict[str, Any] = Field(default_factory=dict)
    decision_breakdown: DecisionBreakdown
    explanation: ShapExplanation | None = None
    feature_metadata: dict[str, Any] = Field(default_factory=dict)


class ModelPredictionEvidence(BaseModel):
    """Dashboard summary pairing per-flow model outputs with bundle provenance and limitations."""

    bundle_version: str
    schema_version: str = SCHEMA_VERSION
    schema_hash: str = CANONICAL_SCHEMA_HASH
    calibration_status: dict[str, Any] = Field(default_factory=dict)
    training_provenance: dict[str, Any] = Field(default_factory=dict)
    known_limitations: dict[str, Any] = Field(default_factory=dict)
    validation_metrics: dict[str, ModelValidationMetrics] = Field(default_factory=dict)
    decision_policy: dict[str, Any] = Field(default_factory=dict)
    selection_decision: dict[str, Any] | None = None
    model_outputs: ModelOutputsSummary | None = None


class IncidentHistoryRecord(BaseModel):
    """Deduplicated incident history entry updated across repeated matching flows."""

    incident_id: str = Field(..., min_length=1)
    incident_key: str = Field(..., min_length=1)
    status: Literal["OPEN", "UPDATED", "RESOLVED"] = "OPEN"
    first_seen_utc: datetime
    last_seen_utc: datetime
    occurrence_count: int = Field(1, ge=1)
    latest_alert: StructuredThreatAlert


class DashboardSnapshot(BaseModel):
    """Unified typed payload designed for Divy's Streamlit dashboard consumption."""

    schema_version: str = SCHEMA_VERSION
    generated_at_utc: datetime = Field(default_factory=utc_now)
    ml_available: bool = True
    passive_only: bool = True
    pipeline_health: dict[str, Any] = Field(default_factory=dict)
    recent_activity: list[NetworkActivityEvent] = Field(default_factory=list)
    device_inventory: list[DeviceProfileSummary] = Field(default_factory=list)
    active_alerts: list[StructuredThreatAlert] = Field(default_factory=list)
    incident_history: list[IncidentHistoryRecord] = Field(default_factory=list)
    model_evidence_summary: ModelPredictionEvidence | None = None


# ---------------------------------------------------------------------------
# Cross-Team Module Protocols (Interface Contracts Without Implementation)
# ---------------------------------------------------------------------------


@runtime_checkable
class CollectorProtocol(Protocol):
    """Interface contract for Vivek's cross-platform network collector."""

    def collect_batch(self, max_flows: int = 100, timeout_sec: float = 5.0) -> list[RawNetworkFlow]:
        """Capture and assemble up to max_flows raw bidirectional flows."""
        ...


@runtime_checkable
class PreprocessorProtocol(Protocol):
    """Interface contract for Divy's feature engineering & preprocessing module."""

    def transform(self, flows: Sequence[RawNetworkFlow]) -> ProcessedFlowBatch:
        """Transform raw flows into a validated canonical ProcessedFlowBatch."""
        ...


@runtime_checkable
class EvaluatorProtocol(Protocol):
    """Interface contract for Ayush's evaluation & threshold optimization module."""

    def optimize_policy(self, bundle_dir: str, validation_dataset_path: str) -> DecisionPolicy:
        """Evaluate a trained model bundle and return a calibrated DecisionPolicy."""
        ...


@runtime_checkable
class DashboardConsumerProtocol(Protocol):
    """Interface contract for Krish's Streamlit dashboard & alert consumer."""

    def publish_report(self, report: BatchDetectionReport) -> None:
        """Consume or persist a BatchDetectionReport for visualization."""
        ...
