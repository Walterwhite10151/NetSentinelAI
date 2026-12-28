"""Calibration-aware, uncertainty-gated decision engine for NetSentinel AI 2.0.

Key guarantees:
- Does NOT blindly average model probabilities; uses validated DecisionPolicy weights.
- Does NOT assume every Isolation Forest anomaly is an attack.
- Explicitly distinguishes NORMAL, MALICIOUS, UNUSUAL_BEHAVIOUR, UNKNOWN_OOD, and UNCERTAIN_REVIEW.
- Strictly passive: never recommends or performs automatic network blocking.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping

import numpy as np

from detection.contracts import (
    BaselineAssessment,
    DecisionBreakdown,
    DecisionPolicy,
    ModelOutputsSummary,
)
from detection.schema import (
    ATTACK_ONLY_CLASSES,
    CANONICAL_CLASSES,
    UNKNOWN_ATTACK_LABEL,
    AttackCategory,
    RecommendedAction,
    Severity,
    Verdict,
    format_class_probabilities,
)


def _jensen_shannon_divergence(p: np.ndarray, q: np.ndarray) -> float:
    """Compute normalized Jensen-Shannon divergence in [0, 1] using base-2 log."""
    eps = 1e-12
    p_safe = np.clip(p, eps, 1.0)
    q_safe = np.clip(q, eps, 1.0)
    p_safe = p_safe / np.sum(p_safe)
    q_safe = q_safe / np.sum(q_safe)
    m = 0.5 * (p_safe + q_safe)
    kl_pm = float(np.sum(p_safe * np.log2(p_safe / m)))
    kl_qm = float(np.sum(q_safe * np.log2(q_safe / m)))
    jsd = 0.5 * (kl_pm + kl_qm)
    return float(np.clip(jsd, 0.0, 1.0))


def _normalized_entropy(probs: np.ndarray) -> float:
    """Compute Shannon entropy normalized to [0, 1]."""
    eps = 1e-12
    p_safe = np.clip(probs, eps, 1.0)
    p_safe = p_safe / np.sum(p_safe)
    entropy = -float(np.sum(p_safe * np.log(p_safe)))
    max_entropy = math.log(len(p_safe))
    if max_entropy <= 0.0:
        return 0.0
    return float(np.clip(entropy / max_entropy, 0.0, 1.0))


@dataclass(frozen=True)
class FlowDecisionOutput:
    """DecisionEngine result for a single flow prior to DetectionResult assembly."""

    verdict: Verdict
    attack_category: str | None
    severity: Severity
    recommended_action: RecommendedAction
    calibrated_confidence: float
    uncertainty_score: float
    model_outputs: ModelOutputsSummary
    decision_breakdown: DecisionBreakdown


class DecisionEngine:
    """Transparent decision engine combining calibrated supervised models, OOD checks, and local drift."""

    def __init__(self, policy: DecisionPolicy | None = None) -> None:
        self.policy = policy or DecisionPolicy()

    @staticmethod
    def _append_local_drift_evidence(
        triggered_gates: list[str],
        reasons: list[str],
        baseline_assessment: BaselineAssessment,
    ) -> None:
        if "LOCAL_BASELINE_DRIFT" not in triggered_gates:
            triggered_gates.append("LOCAL_BASELINE_DRIFT")
        cat_info = (
            f", categorical={baseline_assessment.categorical_anomalies}"
            if baseline_assessment.categorical_anomalies
            else ""
        )
        reasons.append(
            f"Local baseline drift detected on scope '{baseline_assessment.host_scope}' "
            f"(identity={baseline_assessment.identity_source}, "
            f"pattern={baseline_assessment.anomaly_pattern}, "
            f"recent_count={baseline_assessment.recent_anomaly_count}, "
            f"max_z={baseline_assessment.max_drift_z_score:.2f}, "
            f"features={baseline_assessment.drifted_features}{cat_info})."
        )

    def evaluate_flow(
        self,
        rf_binary_prob: float,
        xgb_binary_prob: float,
        rf_multiclass_probs: np.ndarray,
        xgb_multiclass_probs: np.ndarray,
        isolation_forest_score: float,
        ood_distance: float,
        ood_out_of_range_ratio: float,
        baseline_assessment: BaselineAssessment,
        *,
        calibration_status: Mapping[str, Any] | None = None,
        packet_len_max: float | None = None,
        rsc_coalesced: bool = False,
        selection_metadata: Mapping[str, Any] | None = None,
    ) -> FlowDecisionOutput:
        """Evaluate all signals for one flow and return a transparent verdict and audit breakdown."""
        p = self.policy
        w_rf_bin, w_xgb_bin = p.normalized_binary_weights
        w_rf_multi, w_xgb_multi = p.normalized_multiclass_weights

        rf_b = float(np.clip(rf_binary_prob, 0.0, 1.0))
        xgb_b = float(np.clip(xgb_binary_prob, 0.0, 1.0))
        weighted_bin = float(np.clip(w_rf_bin * rf_b + w_xgb_bin * xgb_b, 0.0, 1.0))

        rf_m = np.asarray(rf_multiclass_probs, dtype=np.float64)
        xgb_m = np.asarray(xgb_multiclass_probs, dtype=np.float64)
        rf_m = rf_m / max(float(np.sum(rf_m)), 1e-12)
        xgb_m = xgb_m / max(float(np.sum(xgb_m)), 1e-12)

        weighted_multi = w_rf_multi * rf_m + w_xgb_multi * xgb_m
        weighted_multi = weighted_multi / max(float(np.sum(weighted_multi)), 1e-12)

        normal_idx = CANONICAL_CLASSES.index(AttackCategory.NORMAL.value)
        multiclass_attack_prob = float(np.clip(1.0 - weighted_multi[normal_idx], 0.0, 1.0))

        binary_disagreement = float(abs(rf_b - xgb_b))
        multiclass_jsd = _jensen_shannon_divergence(rf_m, xgb_m)
        norm_entropy = _normalized_entropy(weighted_multi)

        sorted_probs = np.sort(weighted_multi)
        multiclass_margin = float(sorted_probs[-1] - sorted_probs[-2]) if len(sorted_probs) >= 2 else 1.0

        iso_score = float(np.clip(isolation_forest_score, 0.0, 1.0))
        ood_dist = float(max(0.0, ood_distance))
        ood_oor = float(np.clip(ood_out_of_range_ratio, 0.0, 1.0))

        # Identify best attack-only category among indices 1..K-1.
        attack_probs = {
            cls_name: float(weighted_multi[CANONICAL_CLASSES.index(cls_name)])
            for cls_name in ATTACK_ONLY_CLASSES
        }
        top_attack_cls = max(attack_probs, key=lambda k: attack_probs[k])
        top_attack_prob = attack_probs[top_attack_cls]

        model_outputs = ModelOutputsSummary(
            rf_binary_attack_prob=rf_b,
            xgb_binary_attack_prob=xgb_b,
            weighted_binary_attack_prob=weighted_bin,
            rf_multiclass_probs=format_class_probabilities(rf_m),
            xgb_multiclass_probs=format_class_probabilities(xgb_m),
            weighted_multiclass_probs=format_class_probabilities(weighted_multi),
            multiclass_attack_prob=multiclass_attack_prob,
            isolation_forest_anomaly_score=iso_score,
            ood_distance_score=ood_dist,
            ood_out_of_range_ratio=ood_oor,
            binary_model_disagreement=binary_disagreement,
            multiclass_jsd=multiclass_jsd,
            normalized_entropy=norm_entropy,
            multiclass_margin=multiclass_margin,
        )

        # Epistemic + OOD composite uncertainty score in [0, 1].
        ood_factor = min(1.0, ood_dist / max(p.extreme_ood_override_threshold, 1e-6))
        # Binary margin uncertainty (highest when weighted_bin is near 0.50)
        binary_margin_uncertainty = 1.0 - 2.0 * abs(weighted_bin - 0.5)

        uncertainty_score = float(
            np.clip(
                0.25 * norm_entropy
                + 0.25 * binary_margin_uncertainty
                + 0.25 * max(binary_disagreement, multiclass_jsd)
                + 0.25 * max(ood_factor, ood_oor),
                0.0,
                1.0,
            )
        )

        triggered_gates: list[str] = []
        reasons: list[str] = []

        is_extreme_ood = ood_dist >= p.extreme_ood_override_threshold
        is_moderate_ood = (
            ood_dist >= p.ood_distance_threshold
            or ood_oor >= p.ood_out_of_range_ratio_threshold
        )
        is_iso_anomaly = iso_score >= p.anomaly_score_threshold
        is_local_drift = (
            baseline_assessment.baseline_status == "READY"
            and baseline_assessment.is_anomalous_drift
        )

        models_agree_binary = binary_disagreement <= p.max_binary_disagreement
        models_agree_multi = multiclass_jsd <= p.max_multiclass_jsd
        supervised_attack_strong = (
            weighted_bin >= p.attack_threshold
            and multiclass_attack_prob >= p.multiclass_attack_threshold
        )
        high_agreement_malicious = (
            supervised_attack_strong and models_agree_binary and models_agree_multi
        )
        high_confidence_ood_malicious = (
            high_agreement_malicious
            and weighted_bin >= max(p.attack_threshold, p.ood_override_min_binary_prob)
        )
        supervised_borderline = (
            weighted_bin >= p.review_threshold
            or multiclass_attack_prob >= p.review_threshold
        )
        rf_bin_cal = True
        xgb_bin_cal = True
        if isinstance(calibration_status, Mapping):
            rf_slot = calibration_status.get("rf_binary")
            xgb_slot = calibration_status.get("xgb_binary")
            if isinstance(rf_slot, Mapping):
                rf_bin_cal = bool(rf_slot.get("calibrated", True))
            if isinstance(xgb_slot, Mapping):
                xgb_bin_cal = bool(xgb_slot.get("calibrated", True))
        uncalibrated_rf_only_lift = (
            p.uncalibrated_estimator_guard
            and high_agreement_malicious
            and (not rf_bin_cal)
            and xgb_bin_cal
            and xgb_b < p.attack_threshold
        )

        # Gate 1: Extreme OOD or Uncorroborated/Weak-Agreement OOD -> UNKNOWN_OOD
        if is_extreme_ood:
            triggered_gates.append("EXTREME_OOD_OVERRIDE")
            reasons.append(
                f"Feature-space OOD distance ({ood_dist:.2f}) exceeds extreme OOD threshold "
                f"({p.extreme_ood_override_threshold:.2f}); refusing to extrapolate supervised attack labels."
            )
            if rsc_coalesced or (packet_len_max is not None and packet_len_max > 1514.0):
                triggered_gates.append("NIC_SEGMENT_COALESCING_DETECTED")
                reasons.append(
                    f"Packet size ({packet_len_max or 0.0:.0f}B > 1514B MTU) indicates NIC RSC/LRO coalescing or jumbo framing."
                )
            verdict = Verdict.UNKNOWN_OOD
            attack_category = None
            severity = Severity.MEDIUM
            action = RecommendedAction.ANALYST_REVIEW
            confidence = float(np.clip(1.0 - uncertainty_score, 0.05, 0.60))
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)

        elif is_moderate_ood and not high_confidence_ood_malicious:
            triggered_gates.append("OOD_TRAFFIC_GATE")
            if high_agreement_malicious and not high_confidence_ood_malicious:
                reasons.append(
                    f"Moderate OOD feature shift (ood_distance={ood_dist:.2f}, oof={ood_oor:.2f}) "
                    f"with weighted_bin={weighted_bin:.3f} below OOD override floor "
                    f"({max(p.attack_threshold, p.ood_override_min_binary_prob):.2f}); holding in UNKNOWN_OOD."
                )
            else:
                reasons.append(
                    f"Flow lies outside training reference bounds (ood_distance={ood_dist:.2f}, "
                    f"out_of_range_ratio={ood_oor:.2f}) without high-confidence malicious consensus."
                )
            if rsc_coalesced or (packet_len_max is not None and packet_len_max > 1514.0):
                triggered_gates.append("NIC_SEGMENT_COALESCING_DETECTED")
                reasons.append(
                    f"Packet size ({packet_len_max or 0.0:.0f}B > 1514B MTU) indicates host NIC RSC/LRO segment coalescing."
                )
            if supervised_attack_strong and (not models_agree_binary or not models_agree_multi):
                triggered_gates.append("OOD_SUPERVISED_DISAGREEMENT")
                reasons.append(
                    f"Supervised models flagged high attack probability (bin={weighted_bin:.3f}) "
                    f"but diverged (bin_gap={binary_disagreement:.3f}, jsd={multiclass_jsd:.3f}) on OOD traffic."
                )
            if is_iso_anomaly:
                triggered_gates.append("ISOLATION_FOREST_NOVELTY")
                reasons.append(f"Isolation Forest novelty score elevated ({iso_score:.3f}).")
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)
            verdict = Verdict.UNKNOWN_OOD
            attack_category = None
            severity = Severity.MEDIUM if (is_iso_anomaly or supervised_attack_strong or is_local_drift) else Severity.LOW
            action = RecommendedAction.ANALYST_REVIEW
            confidence = float(np.clip(1.0 - uncertainty_score, 0.10, 0.65))

        # Gate 1B: Uncalibrated RF-only lift guard -> UNCERTAIN_REVIEW
        elif uncalibrated_rf_only_lift:
            triggered_gates.append("UNCALIBRATED_ESTIMATOR_ABSTENTION")
            triggered_gates.append("UNCERTAIN_OR_DISAGREEMENT_GATE")
            reasons.append(
                f"Calibrated XGBoost probability ({xgb_b:.3f} < {p.attack_threshold:.2f}) disagrees with "
                f"uncalibrated RF probability ({rf_b:.3f}); refusing confirmed MALICIOUS promotion and queuing for passive review."
            )
            if rsc_coalesced or (packet_len_max is not None and packet_len_max > 1514.0):
                triggered_gates.append("NIC_SEGMENT_COALESCING_DETECTED")
                reasons.append(
                    f"Packet size ({packet_len_max or 0.0:.0f}B > 1514B MTU) indicates NIC RSC/LRO coalescing."
                )
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)
            verdict = Verdict.UNCERTAIN_REVIEW
            attack_category = top_attack_cls if top_attack_prob >= p.category_min_confidence else None
            severity = Severity.LOW
            action = RecommendedAction.ANALYST_REVIEW
            binary_certainty = 2.0 * abs(weighted_bin - 0.5)
            agreement_factor = 1.0 - max(binary_disagreement, multiclass_jsd)
            raw_review_conf = binary_certainty * agreement_factor * (1.0 - norm_entropy)
            confidence = float(np.clip(raw_review_conf, 0.05, 0.40))

        # Gate 2: High-Agreement Calibrated Supervised Attack -> MALICIOUS
        elif high_agreement_malicious:
            triggered_gates.append("SUPERVISED_MALICIOUS_CONSENSUS")
            reasons.append(
                f"Calibrated weighted binary attack prob ({weighted_bin:.3f} >= {p.attack_threshold:.2f}) "
                f"and multiclass attack prob ({multiclass_attack_prob:.3f} >= {p.multiclass_attack_threshold:.2f}) "
                f"passed with inter-model agreement (bin_gap={binary_disagreement:.3f}, jsd={multiclass_jsd:.3f})."
            )
            verdict = Verdict.MALICIOUS

            # Assign specific category only when multiclass confidence and margin are reliable.
            if (
                top_attack_prob >= p.category_min_confidence
                and norm_entropy <= p.max_multiclass_entropy
                and multiclass_margin >= p.min_multiclass_margin
            ):
                attack_category = top_attack_cls
                triggered_gates.append("ATTACK_CATEGORY_ASSIGNED")
                reasons.append(
                    f"Assigned attack category '{top_attack_cls}' (prob={top_attack_prob:.3f}, "
                    f"margin={multiclass_margin:.3f})."
                )
            else:
                attack_category = UNKNOWN_ATTACK_LABEL
                triggered_gates.append("ATTACK_CATEGORY_AMBIGUOUS")
                reasons.append(
                    f"Malicious traffic confirmed, but specific attack category is uncertain "
                    f"(top={top_attack_cls}:{top_attack_prob:.3f}, entropy={norm_entropy:.3f}, margin={multiclass_margin:.3f})."
                )

            if is_iso_anomaly:
                triggered_gates.append("ISOLATION_FOREST_CORROBORATION")
                reasons.append(f"Isolation Forest anomaly score ({iso_score:.3f}) also elevated.")
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)

            confidence = float(np.clip(min(weighted_bin, 1.0 - 0.5 * uncertainty_score), 0.0, 1.0))
            if weighted_bin >= 0.85 and uncertainty_score <= 0.30:
                severity = Severity.CRITICAL
                action = RecommendedAction.HIGH_PRIORITY_ALERT
            elif weighted_bin >= 0.75:
                severity = Severity.HIGH
                action = RecommendedAction.HIGH_PRIORITY_ALERT
            else:
                severity = Severity.MEDIUM
                action = RecommendedAction.ANALYST_REVIEW

        # Gate 3: Borderline Probability or Inter-Model Disagreement -> UNCERTAIN_REVIEW
        elif supervised_borderline or not models_agree_binary:
            triggered_gates.append("UNCERTAIN_OR_DISAGREEMENT_GATE")
            if not models_agree_binary:
                reasons.append(
                    f"RF ({rf_b:.3f}) and XGB ({xgb_b:.3f}) binary predictions disagree by "
                    f"{binary_disagreement:.3f} (> {p.max_binary_disagreement:.2f})."
                )
            if not models_agree_multi:
                reasons.append(
                    f"RF and XGB multiclass distributions diverge (JSD={multiclass_jsd:.3f} > {p.max_multiclass_jsd:.2f})."
                )
            if supervised_borderline:
                reasons.append(
                    f"Borderline attack evidence (weighted_bin={weighted_bin:.3f}, "
                    f"multiclass_attack={multiclass_attack_prob:.3f}) requires analyst review."
                )
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)
            verdict = Verdict.UNCERTAIN_REVIEW
            attack_category = top_attack_cls if top_attack_prob >= p.category_min_confidence else None
            severity = Severity.MEDIUM if max(weighted_bin, multiclass_attack_prob) >= p.attack_threshold else Severity.LOW
            action = RecommendedAction.ANALYST_REVIEW

            # Predictive certainty on UNCERTAIN_REVIEW must reflect distance from 0.5 and inter-model consensus
            # A 50/50 prediction or high disagreement must yield near-zero confidence.
            binary_certainty = 2.0 * abs(weighted_bin - 0.5)
            agreement_factor = 1.0 - max(binary_disagreement, multiclass_jsd)
            raw_review_conf = binary_certainty * agreement_factor * (1.0 - norm_entropy)
            confidence = float(np.clip(raw_review_conf, 0.05, 0.40))

        # Gate 4: Unsupervised Anomaly or Local Baseline Drift (NOT an attack!) -> UNUSUAL_BEHAVIOUR
        elif is_iso_anomaly or is_local_drift:
            verdict = Verdict.UNUSUAL_BEHAVIOUR
            attack_category = None
            if is_iso_anomaly:
                triggered_gates.append("ISOLATION_FOREST_UNUSUAL_ONLY")
                reasons.append(
                    f"Isolation Forest anomaly ({iso_score:.3f} >= {p.anomaly_score_threshold:.2f}) "
                    "without supervised attack evidence; flagged as unusual behaviour, NOT a confirmed attack."
                )
            if is_local_drift:
                self._append_local_drift_evidence(triggered_gates, reasons, baseline_assessment)

            elevated_drift = is_local_drift and (
                baseline_assessment.anomaly_pattern in ("repeated", "sudden_shift")
                or is_iso_anomaly
            )
            if elevated_drift:
                severity = Severity.MEDIUM
                action = RecommendedAction.ANALYST_REVIEW
            else:
                severity = Severity.LOW
                action = RecommendedAction.MONITOR

            drift_strength = (
                min(1.0, baseline_assessment.max_drift_z_score / (2.0 * p.local_drift_z_threshold))
                if baseline_assessment.max_drift_z_score > 0.0
                else (min(0.80, 0.45 + 0.15 * len(baseline_assessment.categorical_anomalies)) if baseline_assessment.categorical_anomalies else 0.0)
            )
            confidence = float(np.clip(max(iso_score, drift_strength) * (1.0 - 0.3 * uncertainty_score), 0.20, 0.85))

        # Gate 5: Normal Traffic -> NORMAL
        else:
            triggered_gates.append("NORMAL_TRAFFIC_GATE")
            reasons.append(
                f"Low attack probability (bin={weighted_bin:.3f}, multi_atk={multiclass_attack_prob:.3f}), "
                "models agree, in-distribution, and no anomalous local drift."
            )
            if baseline_assessment.baseline_status == "WARMING_UP":
                triggered_gates.append("LOCAL_BASELINE_WARMING_UP")
                reasons.append(
                    f"Local baseline warming up ({baseline_assessment.observed_flows}/"
                    f"{baseline_assessment.warmup_required_flows} flows); drift alerts suppressed."
                )
            verdict = Verdict.NORMAL
            attack_category = None
            severity = Severity.INFO
            action = RecommendedAction.LOG_ONLY
            normal_prob = float(weighted_multi[normal_idx])
            confidence = float(
                np.clip(min(1.0 - weighted_bin, normal_prob) * (1.0 - 0.35 * uncertainty_score), 0.0, 1.0)
            )

        guidance: list[str] = []
        if verdict is Verdict.UNCERTAIN_REVIEW:
            guidance.append("Collect additional passive flows for this peer/destination before escalating verdict.")
            if rsc_coalesced or (packet_len_max is not None and packet_len_max > 1514.0):
                guidance.append("Inspect whether NIC Receive Segment Coalescing (RSC) inflated packet size variance on benign HTTPS/TLS.")
            if "UNCALIBRATED_ESTIMATOR_ABSTENTION" in triggered_gates:
                guidance.append("Uncalibrated binary RF disagreed with calibrated XGBoost; compare against a CV-calibrated bundle.")
        elif verdict is Verdict.UNKNOWN_OOD:
            guidance.append("Verify passively whether traffic matches expected OS/CDN/RSC updates before treating OOD novelty as hostile.")

        sel_meta = selection_metadata or {}
        breakdown = DecisionBreakdown(
            binary_fusion_weights={"rf_binary": round(w_rf_bin, 4), "xgb_binary": round(w_xgb_bin, 4)},
            multiclass_fusion_weights={"rf_multiclass": round(w_rf_multi, 4), "xgb_multiclass": round(w_xgb_multi, 4)},
            triggered_gates=triggered_gates,
            reasons=reasons,
            passive_only=True,
            selected_model_id=sel_meta.get("selected_model_id") or sel_meta.get("selected_profile_id"),
            selected_model_version=sel_meta.get("selected_model_version") or sel_meta.get("selected_bundle_version"),
            selection_mode=sel_meta.get("selection_mode"),
            investigation_guidance=guidance,
        )

        return FlowDecisionOutput(
            verdict=verdict,
            attack_category=attack_category,
            severity=severity,
            recommended_action=action,
            calibrated_confidence=confidence,
            uncertainty_score=uncertainty_score,
            model_outputs=model_outputs,
            decision_breakdown=breakdown,
        )
