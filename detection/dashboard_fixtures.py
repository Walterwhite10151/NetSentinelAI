"""Realistic validated mock fixtures adhering to M1 dashboard integration contracts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from detection.contracts import (
    BaselineAssessment,
    DashboardSnapshot,
    DecisionBreakdown,
    DeviceProfileSummary,
    IncidentHistoryRecord,
    ModelOutputsSummary,
    ModelPredictionEvidence,
    NetworkActivityEvent,
    StructuredThreatAlert,
)
from detection.model_manager import KNOWN_DATASET_LIMITATIONS
from detection.schema import CANONICAL_SCHEMA_HASH, RecommendedAction, SCHEMA_VERSION, Severity, Verdict


def _ref_time(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_seconds)


def build_sample_device_profiles() -> list[DeviceProfileSummary]:
    """Return representative device inventory and local baseline profiles for dashboard UI dev."""
    return [
        DeviceProfileSummary(
            host_scope="device:workstation-01",
            device_id="workstation-01",
            verified_mac="ac:bb:cc:dd:ee:01",
            identity_source="configured_device_id",
            baseline_status="READY",
            observed_flows=420,
            warmup_required_flows=200,
            baseline_age_seconds=86_400.0,
            first_seen_utc=_ref_time(-86_400),
            last_seen_utc=_ref_time(0),
            is_pinned=True,
            recent_anomaly_count=0,
            last_verdict=Verdict.NORMAL,
        ),
        DeviceProfileSummary(
            host_scope="mac:ac:bb:cc:dd:ee:02",
            device_id=None,
            verified_mac="ac:bb:cc:dd:ee:02",
            identity_source="mac_derived",
            baseline_status="READY",
            observed_flows=265,
            warmup_required_flows=200,
            baseline_age_seconds=43_200.0,
            first_seen_utc=_ref_time(-43_200),
            last_seen_utc=_ref_time(-10),
            is_pinned=False,
            recent_anomaly_count=3,
            last_verdict=Verdict.UNUSUAL_BEHAVIOUR,
        ),
    ]


def build_sample_activity_events() -> list[NetworkActivityEvent]:
    """Return representative NetworkActivityEvent samples covering normal and flagged traffic."""
    return [
        NetworkActivityEvent(
            event_id="evt-sample-001",
            flow_id="flow-sample-001",
            timestamp_utc=_ref_time(-15),
            device_id="workstation-01",
            host_scope="device:workstation-01",
            identity_source="configured_device_id",
            identity_status="configured",
            src_mac="ac:bb:cc:dd:ee:01",
            verified_mac="ac:bb:cc:dd:ee:01",
            src_ip="192.168.1.10",
            dst_ip="93.184.216.34",
            src_port=51420,
            dst_port=443,
            protocol="TCP",
            total_packets=14,
            total_bytes=4820,
            flow_duration_ms=215.0,
            verdict=Verdict.NORMAL,
            severity=Severity.INFO,
            ml_available=True,
        ),
        NetworkActivityEvent(
            event_id="evt-sample-002",
            flow_id="flow-sample-002",
            timestamp_utc=_ref_time(-5),
            device_id=None,
            host_scope="mac:ac:bb:cc:dd:ee:02",
            identity_source="mac_derived",
            identity_status="verified_syn",
            src_mac="ac:bb:cc:dd:ee:02",
            verified_mac="ac:bb:cc:dd:ee:02",
            src_ip="192.168.1.25",
            dst_ip="203.0.113.45",
            src_port=55011,
            dst_port=22,
            protocol="TCP",
            total_packets=42,
            total_bytes=12400,
            flow_duration_ms=1450.0,
            verdict=Verdict.UNUSUAL_BEHAVIOUR,
            severity=Severity.MEDIUM,
            ml_available=True,
        ),
    ]


def build_sample_alerts() -> list[StructuredThreatAlert]:
    """Return realistic StructuredThreatAlert fixtures separating ML, baseline, and OOD signals."""
    ba = BaselineAssessment(
        host_scope="mac:ac:bb:cc:dd:ee:02",
        baseline_status="READY",
        observed_flows=265,
        warmup_required_flows=200,
        is_anomalous_drift=True,
        max_drift_z_score=5.4,
        drifted_features=["total_fwd_bytes", "flow_duration_ms"],
        updated_baseline=False,
        baseline_age_seconds=43_200.0,
        first_seen_utc=_ref_time(-43_200),
        last_seen_utc=_ref_time(-5),
        anomaly_pattern="repeated",
        recent_anomaly_count=3,
        identity_source="mac_derived",
        categorical_anomalies=["unseen_dst_port:22"],
        note="Repeated deviation from normal HTTPS profile on mac:ac:bb:cc:dd:ee:02.",
    )
    breakdown = DecisionBreakdown(
        binary_fusion_weights={"rf": 0.45, "xgb": 0.55},
        multiclass_fusion_weights={"rf": 0.45, "xgb": 0.55},
        triggered_gates=["LOCAL_BASELINE_DRIFT"],
        reasons=[
            "Supervised classifier probability remained below attack threshold.",
            "Device baseline deviated repeatedly (unseen_dst_port:22).",
        ],
        passive_only=True,
    )
    return [
        StructuredThreatAlert(
            alert_id="alert-sample-unusual-001",
            incident_key="mac:ac:bb:cc:dd:ee:02|UNUSUAL_BEHAVIOUR|NONE|203.0.113.45:22|TCP",
            timestamp_utc=_ref_time(-5),
            first_seen_utc=_ref_time(-120),
            last_seen_utc=_ref_time(-5),
            occurrence_count=3,
            flow_id="flow-sample-002",
            device_id=None,
            host_scope="mac:ac:bb:cc:dd:ee:02",
            identity_source="mac_derived",
            identity_status="verified_syn",
            src_mac="ac:bb:cc:dd:ee:02",
            verified_mac="ac:bb:cc:dd:ee:02",
            src_ip="192.168.1.25",
            dst_ip="203.0.113.45",
            src_port=55011,
            dst_port=22,
            protocol="TCP",
            interface_name="eth0",
            verdict=Verdict.UNUSUAL_BEHAVIOUR,
            predicted_class=None,
            severity=Severity.MEDIUM,
            recommended_action=RecommendedAction.ANALYST_REVIEW,
            calibrated_confidence=0.68,
            uncertainty_score=0.32,
            passive_only=True,
            supervised_evidence={
                "available": True,
                "bundle_version": "2.0.0-fixture",
                "weighted_binary_attack_prob": 0.14,
                "multiclass_attack_prob": 0.11,
                "known_limitations": dict(KNOWN_DATASET_LIMITATIONS),
            },
            baseline_evidence=ba,
            ood_evidence={
                "available": True,
                "isolation_forest_anomaly_score": 0.62,
                "ood_distance_score": 1.85,
                "ood_out_of_range_ratio": 0.04,
            },
            decision_breakdown=breakdown,
            explanation=None,
            feature_metadata={
                "schema_version": SCHEMA_VERSION,
                "schema_hash": CANONICAL_SCHEMA_HASH,
                "byte_semantics": "l3_ip_total",
            },
        )
    ]


def build_sample_model_evidence() -> ModelPredictionEvidence:
    """Return representative model prediction/provenance metadata with explicit limitations."""
    return ModelPredictionEvidence(
        bundle_version="2.0.0-fixture",
        schema_version=SCHEMA_VERSION,
        schema_hash=CANONICAL_SCHEMA_HASH,
        calibration_status={
            "rf_binary": {"calibrated": True, "method": "sigmoid"},
            "xgb_binary": {"calibrated": True, "method": "sigmoid"},
        },
        training_provenance={
            "dataset_source": "fixture-placeholder",
            "byte_semantics": "l4_payload_only (training ref)",
        },
        known_limitations=dict(KNOWN_DATASET_LIMITATIONS),
        validation_metrics={},
        model_outputs=ModelOutputsSummary(
            rf_binary_attack_prob=0.12,
            xgb_binary_attack_prob=0.16,
            weighted_binary_attack_prob=0.142,
            rf_multiclass_probs={"NORMAL": 0.88, "PORT_SCAN": 0.12},
            xgb_multiclass_probs={"NORMAL": 0.90, "PORT_SCAN": 0.10},
            weighted_multiclass_probs={"NORMAL": 0.891, "PORT_SCAN": 0.109},
            multiclass_attack_prob=0.109,
            isolation_forest_anomaly_score=0.62,
            ood_distance_score=1.85,
            ood_out_of_range_ratio=0.04,
            binary_model_disagreement=0.04,
            multiclass_jsd=0.02,
            normalized_entropy=0.25,
            multiclass_margin=0.78,
        ),
    )


def build_sample_dashboard_snapshot() -> DashboardSnapshot:
    """Return complete validated DashboardSnapshot fixture for parallel dashboard development."""
    alerts = build_sample_alerts()
    incidents = [
        IncidentHistoryRecord(
            incident_id="inc-sample-001",
            incident_key=alerts[0].incident_key,
            status="UPDATED",
            first_seen_utc=alerts[0].first_seen_utc,
            last_seen_utc=alerts[0].last_seen_utc,
            occurrence_count=alerts[0].occurrence_count,
            latest_alert=alerts[0],
        )
    ]
    return DashboardSnapshot(
        schema_version=SCHEMA_VERSION,
        generated_at_utc=_ref_time(0),
        ml_available=True,
        passive_only=True,
        pipeline_health={"mode": "fixture", "batches_processed": 1, "flows_processed": 2},
        recent_activity=build_sample_activity_events(),
        device_inventory=build_sample_device_profiles(),
        active_alerts=alerts,
        incident_history=incidents,
        model_evidence_summary=build_sample_model_evidence(),
    )
