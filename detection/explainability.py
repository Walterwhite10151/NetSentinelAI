"""SHAP TreeExplainer integration for NetSentinel AI 2.0.

Provides human-readable feature attributions explaining which flow features influenced
a model's statistical output while explicitly disclaiming causal proof of an attack.
"""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import shap

from detection.contracts import FeatureContribution, ShapExplanation
from detection.model_manager import ModelManager, extract_tree_estimators
from detection.schema import (
    ATTACK_ONLY_CLASSES,
    CANONICAL_CLASSES,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_FEATURE_SPECS,
    Verdict,
)

SHAP_NON_PROOF_DISCLAIMER = (
    "SHAP values show which flow features statistically influenced the model's "
    "prediction relative to its training reference; they explain model behaviour "
    "and do NOT constitute proof that a cyberattack occurred."
)


def _extract_class_shap_vector(
    shap_values: Any,
    expected_value: Any,
    sample_idx: int,
    class_idx: int,
) -> tuple[np.ndarray, float]:
    """Normalize SHAP output across sklearn RF, XGBoost binary, and multiclass layouts."""
    if isinstance(shap_values, list):
        arr = np.asarray(shap_values[class_idx], dtype=np.float64)
        vec = arr[sample_idx]
        exp_arr = np.atleast_1d(np.asarray(expected_value, dtype=np.float64))
        base = float(exp_arr[class_idx] if len(exp_arr) > class_idx else exp_arr[0])
        return vec, base

    arr = np.asarray(shap_values, dtype=np.float64)
    if arr.ndim == 2:
        # Binary XGBoost returns (n_samples, n_features) for positive class log-odds.
        vec = arr[sample_idx]
        exp_arr = np.atleast_1d(np.asarray(expected_value, dtype=np.float64))
        base = float(exp_arr[0])
        return vec, base

    if arr.ndim == 3:
        # SHAP >=0.45 returns (n_samples, n_features, n_classes).
        vec = arr[sample_idx, :, class_idx]
        exp_arr = np.atleast_1d(np.asarray(expected_value, dtype=np.float64))
        base = float(exp_arr[class_idx] if len(exp_arr) > class_idx else exp_arr[0])
        return vec, base

    raise ValueError(f"Unsupported SHAP output shape: {arr.shape}")


class ShapExplainer:
    """Computes additive SHAP feature attributions for calibrated RF/XGBoost ensembles."""

    def __init__(self, model_manager: ModelManager) -> None:
        self.model_manager = model_manager
        self._explainers_cache: dict[str, list[shap.TreeExplainer]] = {}

    def _get_fold_explainers(self, slot_name: str, model: Any) -> list[shap.TreeExplainer]:
        if slot_name not in self._explainers_cache:
            estimators = extract_tree_estimators(model)
            self._explainers_cache[slot_name] = [
                shap.TreeExplainer(est) for est in estimators
            ]
        return self._explainers_cache[slot_name]

    def _select_model_for_target(
        self, attack_category: str | None, verdict: Verdict
    ) -> tuple[str, Any, int, str]:
        """Select the highest-weighted tree model aligned with the verdict/category."""
        policy = self.model_manager.decision_policy

        if verdict is Verdict.MALICIOUS and attack_category in ATTACK_ONLY_CLASSES:
            if policy.xgb_multiclass_weight >= policy.rf_multiclass_weight:
                slot_name = "xgb_multiclass"
                model = self.model_manager.xgb_multiclass
                slot_classes = self.model_manager.xgb_multiclass_classes or CANONICAL_CLASSES
            else:
                slot_name = "rf_multiclass"
                model = self.model_manager.rf_multiclass
                slot_classes = self.model_manager.rf_multiclass_classes or CANONICAL_CLASSES

            if attack_category in slot_classes:
                class_idx = list(slot_classes).index(attack_category)
                return (slot_name, model, class_idx, attack_category)

        # Otherwise explain binary ATTACK risk (class index 1) so signs remain consistent.
        if policy.xgb_binary_weight >= policy.rf_binary_weight:
            return ("xgb_binary", self.model_manager.xgb_binary, 1, "ATTACK")
        return ("rf_binary", self.model_manager.rf_binary, 1, "ATTACK")

    def _build_diagnostic_explanation(
        self,
        x_row: np.ndarray,
        verdict: Verdict,
        top_k: int = 5,
        ood_distance: float | None = None,
        drifted_features: Sequence[str] | None = None,
    ) -> ShapExplanation:
        """Build truthful anomaly/OOD/drift diagnostics without misleading attack SHAP values."""
        risk_drivers: list[FeatureContribution] = []
        ood_top = self.model_manager.ood_stats.top_deviating_features(x_row, top_k=top_k)
        ood_z_map = {name: z_val for name, z_val in ood_top}

        if verdict is Verdict.UNUSUAL_BEHAVIOUR and drifted_features:
            model_used = "local_baseline_drift_diagnostics"
            target_label = "UNUSUAL_BEHAVIOUR_SIGNALS"
            for feat_name in drifted_features[:top_k]:
                if feat_name in CANONICAL_FEATURE_NAMES:
                    idx = CANONICAL_FEATURE_NAMES.index(feat_name)
                    spec = CANONICAL_FEATURE_SPECS[idx]
                    risk_drivers.append(
                        FeatureContribution(
                            feature_name=spec.name,
                            feature_label=spec.label,
                            unit=spec.unit,
                            observed_value=float(x_row[idx]),
                            shap_value=round(float(ood_z_map.get(spec.name, 0.0)), 6),
                            direction="INCREASES_RISK",
                        )
                    )
        else:
            model_used = (
                "ood_reference_diagnostics"
                if verdict is Verdict.UNKNOWN_OOD
                else "isolation_forest_ood_diagnostics"
            )
            target_label = (
                "OUT_OF_DISTRIBUTION_SIGNALS"
                if verdict is Verdict.UNKNOWN_OOD
                else "UNUSUAL_BEHAVIOUR_SIGNALS"
            )
            for feat_name, z_dev in ood_top[:top_k]:
                idx = CANONICAL_FEATURE_NAMES.index(feat_name)
                spec = CANONICAL_FEATURE_SPECS[idx]
                risk_drivers.append(
                    FeatureContribution(
                        feature_name=spec.name,
                        feature_label=spec.label,
                        unit=spec.unit,
                        observed_value=float(x_row[idx]),
                        shap_value=round(float(z_dev), 6),
                        direction="INCREASES_RISK",
                    )
                )

        ood_note = f" (ood_distance={ood_distance:.2f})" if ood_distance is not None else ""
        return ShapExplanation(
            model_used=model_used,
            target_label=target_label,
            base_value=0.0,
            top_risk_drivers=risk_drivers,
            top_mitigating_drivers=[],
            disclaimer=(
                f"Flow flagged as {verdict.value}{ood_note}. Tree-based supervised attack attributions "
                f"were bypassed to prevent misleading explanations; values shown reflect local drift "
                f"or training-reference feature deviations. {SHAP_NON_PROOF_DISCLAIMER}"
            ),
        )

    @staticmethod
    def _build_tree_explanation(
        x_row: np.ndarray,
        mean_shap: np.ndarray,
        mean_base: float,
        slot_name: str,
        target_label: str,
        top_k: int,
    ) -> ShapExplanation:
        contributions: list[FeatureContribution] = []
        for idx, spec in enumerate(CANONICAL_FEATURE_SPECS):
            sv = float(mean_shap[idx])
            contributions.append(
                FeatureContribution(
                    feature_name=spec.name,
                    feature_label=spec.label,
                    unit=spec.unit,
                    observed_value=float(x_row[idx]),
                    shap_value=round(sv, 6),
                    direction="INCREASES_RISK" if sv >= 0.0 else "DECREASES_RISK",
                )
            )

        risk_drivers = sorted(
            [c for c in contributions if c.shap_value > 0.0],
            key=lambda c: c.shap_value,
            reverse=True,
        )[:top_k]
        mitigating_drivers = sorted(
            [c for c in contributions if c.shap_value < 0.0],
            key=lambda c: c.shap_value,
        )[:top_k]

        return ShapExplanation(
            model_used=slot_name,
            target_label=target_label,
            base_value=round(mean_base, 6),
            top_risk_drivers=risk_drivers,
            top_mitigating_drivers=mitigating_drivers,
            disclaimer=SHAP_NON_PROOF_DISCLAIMER,
        )

    def explain_flow(
        self,
        feature_vector: np.ndarray,
        verdict: Verdict,
        attack_category: str | None = None,
        top_k: int = 5,
        ood_distance: float | None = None,
        drifted_features: Sequence[str] | None = None,
    ) -> ShapExplanation:
        """Compute SHAP or verified signal attributions for a single canonical flow vector."""
        X_one = np.asarray(feature_vector, dtype=np.float64).reshape(1, -1)
        if X_one.shape[1] != len(CANONICAL_FEATURE_NAMES):
            raise ValueError(
                f"Expected {len(CANONICAL_FEATURE_NAMES)} features, got {X_one.shape[1]}."
            )

        if verdict in (Verdict.UNUSUAL_BEHAVIOUR, Verdict.UNKNOWN_OOD):
            return self._build_diagnostic_explanation(
                x_row=X_one[0],
                verdict=verdict,
                top_k=top_k,
                ood_distance=ood_distance,
                drifted_features=drifted_features,
            )

        slot_name, model, class_idx, target_label = self._select_model_for_target(
            attack_category=attack_category,
            verdict=verdict,
        )
        explainers = self._get_fold_explainers(slot_name, model)

        fold_shap_vecs: list[np.ndarray] = []
        fold_bases: list[float] = []
        for exp in explainers:
            raw_sv = exp.shap_values(X_one)
            vec, base = _extract_class_shap_vector(
                raw_sv, exp.expected_value, sample_idx=0, class_idx=class_idx
            )
            fold_shap_vecs.append(vec)
            fold_bases.append(base)

        mean_shap = np.mean(np.stack(fold_shap_vecs, axis=0), axis=0)
        mean_base = float(np.mean(fold_bases))
        return self._build_tree_explanation(
            x_row=X_one[0],
            mean_shap=mean_shap,
            mean_base=mean_base,
            slot_name=slot_name,
            target_label=target_label,
            top_k=top_k,
        )

    def explain_batch(
        self,
        X: np.ndarray,
        verdicts: Sequence[Verdict],
        attack_categories: Sequence[str | None],
        top_k: int = 5,
        ood_distances: Sequence[float | None] | None = None,
        drifted_features_list: Sequence[Sequence[str] | None] | None = None,
    ) -> list[ShapExplanation]:
        """Compute SHAP or diagnostic explanations for a batch using grouped vectorized TreeExplainer calls."""
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.ndim != 2 or X_arr.shape[1] != len(CANONICAL_FEATURE_NAMES):
            raise ValueError(
                f"Expected 2D matrix with {len(CANONICAL_FEATURE_NAMES)} features, got shape {X_arr.shape}."
            )
        n = X_arr.shape[0]
        if n == 0:
            return []

        explanations: list[ShapExplanation | None] = [None] * n
        # Group tree-explained flows by (slot_name, class_idx, target_label) for vectorized SHAP
        grouped_indices: dict[tuple[str, int, str], tuple[Any, list[int]]] = {}

        for i in range(n):
            verdict = verdicts[i]
            if verdict in (Verdict.UNUSUAL_BEHAVIOUR, Verdict.UNKNOWN_OOD):
                ood_d = ood_distances[i] if ood_distances is not None else None
                drifted = drifted_features_list[i] if drifted_features_list is not None else None
                explanations[i] = self._build_diagnostic_explanation(
                    x_row=X_arr[i],
                    verdict=verdict,
                    top_k=top_k,
                    ood_distance=ood_d,
                    drifted_features=drifted,
                )
            else:
                slot_name, model, class_idx, target_label = self._select_model_for_target(
                    attack_category=attack_categories[i],
                    verdict=verdict,
                )
                key = (slot_name, class_idx, target_label)
                if key not in grouped_indices:
                    grouped_indices[key] = (model, [])
                grouped_indices[key][1].append(i)

        for (slot_name, class_idx, target_label), (model, indices) in grouped_indices.items():
            explainers = self._get_fold_explainers(slot_name, model)
            X_group = X_arr[indices]
            fold_sv_mats: list[np.ndarray] = []
            fold_bases: list[float] = []

            for exp in explainers:
                raw_sv = exp.shap_values(X_group)
                group_vecs = np.empty((len(indices), X_arr.shape[1]), dtype=np.float64)
                base_val = 0.0
                for local_idx in range(len(indices)):
                    vec, base_val = _extract_class_shap_vector(
                        raw_sv, exp.expected_value, sample_idx=local_idx, class_idx=class_idx
                    )
                    group_vecs[local_idx] = vec
                fold_sv_mats.append(group_vecs)
                fold_bases.append(base_val)

            mean_sv_mat = np.mean(np.stack(fold_sv_mats, axis=0), axis=0)
            mean_base = float(np.mean(fold_bases))

            for local_idx, orig_idx in enumerate(indices):
                explanations[orig_idx] = self._build_tree_explanation(
                    x_row=X_arr[orig_idx],
                    mean_shap=mean_sv_mat[local_idx],
                    mean_base=mean_base,
                    slot_name=slot_name,
                    target_label=target_label,
                    top_k=top_k,
                )

        return [exp for exp in explanations if exp is not None]
