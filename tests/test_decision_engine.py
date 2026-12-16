"""Tests for DecisionEngine: non-blind fusion, anomaly!=attack, OOD & 5-state verdicts."""

from __future__ import annotations

import numpy as np
import pytest

from detection.contracts import BaselineAssessment, DecisionPolicy
from detection.decision_engine import DecisionEngine
from detection.schema import RecommendedAction, UNKNOWN_ATTACK_LABEL, Verdict


def _ready_baseline(is_drift: bool = False, max_z: float = 0.8) -> BaselineAssessment:
    return BaselineAssessment(
        host_scope="laptop-wlan0",
        baseline_status="READY",
        observed_flows=500,
        warmup_required_flows=200,
        is_anomalous_drift=is_drift,
        max_drift_z_score=max_z,
        drifted_features=["flow_bytes_per_sec"] if is_drift else [],
    )


def test_normal_traffic_verdict():
    engine = DecisionEngine(DecisionPolicy())
    rf_m = np.array([0.94, 0.02, 0.01, 0.01, 0.01, 0.01])
    xgb_m = np.array([0.96, 0.01, 0.01, 0.01, 0.005, 0.005])
    out = engine.evaluate_flow(
        rf_binary_prob=0.04,
        xgb_binary_prob=0.03,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.20,
        ood_distance=1.1,
        ood_out_of_range_ratio=0.0,
        baseline_assessment=_ready_baseline(is_drift=False),
    )
    assert out.verdict is Verdict.NORMAL
    assert out.attack_category is None
    assert out.recommended_action is RecommendedAction.LOG_ONLY
    assert out.decision_breakdown.passive_only is True


def test_malicious_with_category_and_ambiguous_category():
    engine = DecisionEngine(DecisionPolicy(category_min_confidence=0.55))
    # Clear DOS_DDOS consensus
    rf_m = np.array([0.02, 0.88, 0.03, 0.03, 0.02, 0.02])
    xgb_m = np.array([0.01, 0.91, 0.03, 0.02, 0.02, 0.01])
    out = engine.evaluate_flow(
        rf_binary_prob=0.92,
        xgb_binary_prob=0.95,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.85,
        ood_distance=2.5,
        ood_out_of_range_ratio=0.07,
        baseline_assessment=_ready_baseline(),
    )
    assert out.verdict is Verdict.MALICIOUS
    assert out.attack_category == "DOS_DDOS"
    assert out.recommended_action is RecommendedAction.HIGH_PRIORITY_ALERT

    # Confirmed attack, but spread across attack categories -> UNKNOWN_ATTACK
    spread = np.array([0.05, 0.25, 0.24, 0.22, 0.14, 0.10])
    out_ambig = engine.evaluate_flow(
        rf_binary_prob=0.88,
        xgb_binary_prob=0.90,
        rf_multiclass_probs=spread,
        xgb_multiclass_probs=spread,
        isolation_forest_score=0.60,
        ood_distance=2.0,
        ood_out_of_range_ratio=0.0,
        baseline_assessment=_ready_baseline(),
    )
    assert out_ambig.verdict is Verdict.MALICIOUS
    assert out_ambig.attack_category == UNKNOWN_ATTACK_LABEL


def test_isolation_forest_anomaly_is_never_assumed_to_be_attack():
    engine = DecisionEngine(DecisionPolicy(anomaly_score_threshold=0.78))
    rf_m = np.array([0.90, 0.03, 0.02, 0.02, 0.02, 0.01])
    xgb_m = np.array([0.92, 0.02, 0.02, 0.02, 0.01, 0.01])
    out = engine.evaluate_flow(
        rf_binary_prob=0.08,
        xgb_binary_prob=0.06,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.96,  # Strong Isolation Forest anomaly!
        ood_distance=1.8,
        ood_out_of_range_ratio=0.03,
        baseline_assessment=_ready_baseline(is_drift=False),
    )
    assert out.verdict is Verdict.UNUSUAL_BEHAVIOUR
    assert out.attack_category is None
    assert out.recommended_action is RecommendedAction.MONITOR


def test_non_blind_weighted_fusion_and_disagreement_gate():
    # Heavily weight XGBoost (0.85) over RF (0.15)
    policy = DecisionPolicy(
        rf_binary_weight=0.15,
        xgb_binary_weight=0.85,
        max_binary_disagreement=0.35,
    )
    engine = DecisionEngine(policy)
    rf_m = np.array([0.80, 0.10, 0.04, 0.02, 0.02, 0.02])
    xgb_m = np.array([0.10, 0.80, 0.04, 0.02, 0.02, 0.02])

    # Strong disagreement between RF (0.12) and XGB (0.88) -> must NOT blindly average to attack!
    out = engine.evaluate_flow(
        rf_binary_prob=0.12,
        xgb_binary_prob=0.88,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.40,
        ood_distance=1.5,
        ood_out_of_range_ratio=0.0,
        baseline_assessment=_ready_baseline(),
    )
    assert pytest.approx(out.model_outputs.weighted_binary_attack_prob, abs=1e-4) == (
        0.15 * 0.12 + 0.85 * 0.88
    )
    assert out.verdict is Verdict.UNCERTAIN_REVIEW
    assert out.recommended_action is RecommendedAction.ANALYST_REVIEW


def test_extreme_ood_overrides_extrapolated_supervised_scores():
    engine = DecisionEngine(DecisionPolicy(extreme_ood_override_threshold=8.0))
    rf_m = np.array([0.01, 0.90, 0.03, 0.02, 0.02, 0.02])
    xgb_m = np.array([0.01, 0.92, 0.02, 0.02, 0.02, 0.01])
    out = engine.evaluate_flow(
        rf_binary_prob=0.95,
        xgb_binary_prob=0.96,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.99,
        ood_distance=12.5,
        ood_out_of_range_ratio=0.50,
        baseline_assessment=_ready_baseline(),
    )
    assert out.verdict is Verdict.UNKNOWN_OOD
    assert out.attack_category is None
    assert "EXTREME_OOD_OVERRIDE" in out.decision_breakdown.triggered_gates


def test_uncertain_review_coin_flip_yields_low_confidence():
    """A 50/50 coin-flip where RF and XGB both output 0.50 must yield low confidence (not 0.70)."""
    engine = DecisionEngine(DecisionPolicy())
    rf_m = np.array([0.50, 0.50, 0.0, 0.0, 0.0, 0.0])
    xgb_m = np.array([0.50, 0.50, 0.0, 0.0, 0.0, 0.0])
    out = engine.evaluate_flow(
        rf_binary_prob=0.50,
        xgb_binary_prob=0.50,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.30,
        ood_distance=1.2,
        ood_out_of_range_ratio=0.0,
        baseline_assessment=_ready_baseline(),
    )
    assert out.verdict is Verdict.UNCERTAIN_REVIEW
    assert out.recommended_action is RecommendedAction.ANALYST_REVIEW
    assert out.calibrated_confidence <= 0.10
    assert out.uncertainty_score >= 0.25


def test_moderate_ood_with_supervised_divergence_logs_clear_audit_trail():
    engine = DecisionEngine(DecisionPolicy(ood_distance_threshold=4.5, max_multiclass_jsd=0.30))
    rf_m = np.array([0.05, 0.85, 0.05, 0.02, 0.02, 0.01])
    xgb_m = np.array([0.05, 0.05, 0.85, 0.02, 0.02, 0.01])
    out = engine.evaluate_flow(
        rf_binary_prob=0.90,
        xgb_binary_prob=0.92,
        rf_multiclass_probs=rf_m,
        xgb_multiclass_probs=xgb_m,
        isolation_forest_score=0.50,
        ood_distance=5.0,
        ood_out_of_range_ratio=0.10,
        baseline_assessment=_ready_baseline(),
    )
    assert out.verdict is Verdict.UNKNOWN_OOD
    assert "OOD_TRAFFIC_GATE" in out.decision_breakdown.triggered_gates
    assert "OOD_SUPERVISED_DISAGREEMENT" in out.decision_breakdown.triggered_gates
    assert out.recommended_action is RecommendedAction.ANALYST_REVIEW
