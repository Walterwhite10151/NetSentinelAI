"""Unified detection orchestrator connecting models, local baseline, decision rules, and SHAP."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Literal, Sequence

import numpy as np
import pandas as pd

from detection.contracts import (
    BaselineAssessment,
    BatchDetectionReport,
    DecisionBreakdown,
    DetectionResult,
    FlowMetadata,
    ModelOutputsSummary,
    ProcessedFlowBatch,
    utc_now,
)
from detection.decision_engine import DecisionEngine
from detection.explainability import ShapExplainer
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.session_context import SessionContextTracker, is_teardown_fragment
from detection.schema import (
    CANONICAL_FEATURE_NAMES,
    SCHEMA_VERSION,
    UNKNOWN_ATTACK_LABEL,
    RecommendedAction,
    SchemaValidationError,
    Severity,
    Verdict,
    validate_row_bounds,
    verify_schema_compatibility,
)

_IDX_PKT_LEN_MAX = CANONICAL_FEATURE_NAMES.index("packet_len_max")


class DetectionEngine:
    """Unified central detection engine for NetSentinel AI 2.0."""

    def __init__(
        self,
        model_manager: ModelManager,
        baseline_tracker: LocalBaselineTracker | None = None,
        decision_engine: DecisionEngine | None = None,
        explainer: ShapExplainer | None = None,
        explain_mode: Literal["flagged_only", "all", "none"] = "flagged_only",
        top_k_features: int = 5,
        session_context_tracker: SessionContextTracker | None = None,
        enable_session_context: bool = True,
        selection_metadata: dict[str, Any] | None = None,
    ) -> None:
        self.model_manager = model_manager
        self.baseline_tracker = baseline_tracker
        self.decision_engine = decision_engine or DecisionEngine(model_manager.decision_policy)
        self.explainer = explainer or ShapExplainer(model_manager)
        self.explain_mode = explain_mode
        self.top_k_features = top_k_features
        self.selection_metadata = dict(selection_metadata) if selection_metadata else {
            "selected_profile_id": Path(model_manager.bundle_dir).name if model_manager.bundle_dir else model_manager.bundle_version,
            "selected_bundle_version": model_manager.bundle_version,
            "selection_mode": "explicit_or_discovered",
        }
        self.session_context_tracker: SessionContextTracker | None = (
            session_context_tracker
            if session_context_tracker is not None
            else (SessionContextTracker() if enable_session_context else None)
        )

    def _prepare_batch(
        self,
        batch: ProcessedFlowBatch | pd.DataFrame,
        metadata: Sequence[FlowMetadata] | None = None,
    ) -> tuple[np.ndarray, list[FlowMetadata], list[tuple[bool, list[str]]]]:
        """Extract and inspect batch features.

        Returns:
            (raw_array, records, validation_flags_per_row)
        """
        if isinstance(batch, ProcessedFlowBatch):
            verify_schema_compatibility(batch.schema_version, batch.schema_hash)
            if tuple(batch.feature_names) != CANONICAL_FEATURE_NAMES:
                raise SchemaValidationError("ProcessedFlowBatch feature_names order does not match canonical schema.")
            records = list(batch.records)
            if not records:
                raise SchemaValidationError("Feature batch must contain at least one flow.")
            raw_matrix = np.array(batch.features, dtype=np.float64)
            if raw_matrix.ndim != 2 or raw_matrix.shape[1] != len(CANONICAL_FEATURE_NAMES):
                raise SchemaValidationError(f"Features matrix shape must be (N, {len(CANONICAL_FEATURE_NAMES)}).")
            row_validity = [validate_row_bounds(raw_matrix[i]) for i in range(raw_matrix.shape[0])]
            return raw_matrix, records, row_validity

        if isinstance(batch, pd.DataFrame):
            missing = [name for name in CANONICAL_FEATURE_NAMES if name not in batch.columns]
            if missing:
                raise SchemaValidationError(f"DataFrame missing canonical columns: {missing}")
            if len(batch) == 0:
                raise SchemaValidationError("Feature batch must contain at least one flow.")
            try:
                raw_matrix = batch.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
            except (TypeError, ValueError) as exc:
                raise SchemaValidationError(f"Failed to convert canonical features to float64: {exc}") from exc
            if metadata is not None:
                if len(metadata) != raw_matrix.shape[0]:
                    raise ValueError("Metadata length must match DataFrame row count.")
                records = list(metadata)
            else:
                records = [
                    FlowMetadata(
                        flow_id=str(batch.iloc[i]["flow_id"]) if "flow_id" in batch.columns else f"flow-{i}",
                        src_ip=str(batch.iloc[i]["src_ip"]) if "src_ip" in batch.columns else "0.0.0.0",
                        dst_ip=str(batch.iloc[i]["dst_ip"]) if "dst_ip" in batch.columns else "0.0.0.0",
                        src_port=int(batch.iloc[i]["src_port"]) if "src_port" in batch.columns else 0,
                        dst_port=int(batch.iloc[i]["dst_port"]) if "dst_port" in batch.columns else 0,
                        protocol=str(batch.iloc[i]["protocol"]) if "protocol" in batch.columns else "OTHER",
                        host_scope=str(batch.iloc[i]["host_scope"]) if "host_scope" in batch.columns else "global",
                        timestamp_utc=utc_now(),
                    )
                    for i in range(raw_matrix.shape[0])
                ]
            row_validity = [validate_row_bounds(raw_matrix[i]) for i in range(raw_matrix.shape[0])]
            return raw_matrix, records, row_validity

        raise TypeError(f"Unsupported batch input type: {type(batch).__name__}")

    def _should_explain(self, verdict: Verdict) -> bool:
        if self.explain_mode == "all":
            return True
        if self.explain_mode == "none":
            return False
        return verdict is not Verdict.NORMAL

    def analyze_batch(
        self,
        batch: ProcessedFlowBatch | pd.DataFrame,
        metadata: Sequence[FlowMetadata] | None = None,
        update_baseline: bool = True,
    ) -> BatchDetectionReport:
        """Analyze a validated batch of flows and return structured predictions & explanations."""
        # Keep DecisionEngine policy synchronized if ModelManager policy was updated by Ayush's module.
        self.decision_engine.policy = self.model_manager.decision_policy

        X, records, row_validity = self._prepare_batch(batch, metadata=metadata)
        
        # Safe row-level filtering: valid rows proceed to ML inference, invalid rows get marked UNKNOWN_OOD safely
        valid_indices = [i for i, (ok, _) in enumerate(row_validity) if ok]
        invalid_indices = [i for i, (ok, _) in enumerate(row_validity) if not ok]

        raw_preds = None
        if valid_indices:
            raw_preds = self.model_manager.predict_raw(X[valid_indices], check_bounds=False)

        results: list[DetectionResult | None] = [None] * len(records)
        verdict_counter: Counter[str] = Counter({v.value: 0 for v in Verdict})
        warmup_req = self.baseline_tracker.min_warmup_flows if self.baseline_tracker is not None else 200

        # Process invalid rows safely without crashing the batch
        for idx in invalid_indices:
            meta = records[idx]
            reasons = row_validity[idx][1]

            dummy_outputs = ModelOutputsSummary(
                rf_binary_attack_prob=0.0,
                xgb_binary_attack_prob=0.0,
                weighted_binary_attack_prob=0.0,
                rf_multiclass_probs={},
                xgb_multiclass_probs={},
                weighted_multiclass_probs={},
                multiclass_attack_prob=0.0,
                isolation_forest_anomaly_score=1.0,
                ood_distance_score=999.0,
                ood_out_of_range_ratio=1.0,
                binary_model_disagreement=0.0,
                multiclass_jsd=0.0,
                normalized_entropy=1.0,
                multiclass_margin=0.0,
            )
            baseline_ctx = BaselineAssessment(
                host_scope=meta.host_scope,
                baseline_status="WARMING_UP",
                observed_flows=0,
                warmup_required_flows=warmup_req,
                note=f"Rejected row: {reasons[0]}",
            )
            breakdown = DecisionBreakdown(
                binary_fusion_weights={},
                multiclass_fusion_weights={},
                triggered_gates=["INVALID_ROW_SCHEMA_REJECTION"],
                reasons=[f"Physical schema bounds violation: {r}" for r in reasons],
                passive_only=True,
            )
            explanation = None
            if self.explain_mode != "none":
                explanation = self.explainer.explain_flow(
                    feature_vector=np.nan_to_num(X[idx], nan=0.0, posinf=65535.0, neginf=0.0),
                    verdict=Verdict.UNKNOWN_OOD,
                    top_k=self.top_k_features,
                    ood_distance=999.0,
                )

            verdict_counter[Verdict.UNKNOWN_OOD.value] += 1
            results[idx] = DetectionResult(
                flow_id=meta.flow_id,
                timestamp_utc=meta.timestamp_utc,
                src_ip=meta.src_ip,
                dst_ip=meta.dst_ip,
                src_port=meta.src_port,
                dst_port=meta.dst_port,
                protocol=meta.protocol,
                host_scope=meta.host_scope,
                verdict=Verdict.UNKNOWN_OOD,
                attack_category=None,
                severity=Severity.LOW,
                recommended_action=RecommendedAction.ANALYST_REVIEW,
                calibrated_confidence=0.0,
                uncertainty_score=1.0,
                model_outputs=dummy_outputs,
                baseline_context=baseline_ctx,
                decision_breakdown=breakdown,
                explanation=explanation,
            )

        # Process valid rows in chronological flow order so closed sessions correlate cleanly
        baseline_updates_to_commit: list[tuple[Any, ...]] = []
        baseline_update_indices: list[int] = []
        explain_targets: list[tuple[int, int, Verdict, str | None, float, list[str]]] = []

        ordered_valid = sorted(
            enumerate(valid_indices),
            key=lambda pair: (records[pair[1]].timestamp_utc.timestamp(), pair[0]),
        )

        for valid_slot, idx in ordered_valid:
            meta = records[idx]
            row_vec = X[idx]
            if self.baseline_tracker is not None:
                resolved_scope, identity_src = self.baseline_tracker.resolve_scope_for_metadata(meta)
                baseline_ctx = self.baseline_tracker.assess_flow(
                    row_vec,
                    host_scope=resolved_scope,
                    now_utc=meta.timestamp_utc,
                    identity_source=identity_src,
                    metadata=meta,
                )
            else:
                resolved_scope = meta.host_scope
                baseline_ctx = BaselineAssessment(
                    host_scope=resolved_scope,
                    baseline_status="WARMING_UP",
                    observed_flows=0,
                    warmup_required_flows=warmup_req,
                    anomaly_pattern="warming_up",
                    note="Local baseline tracker disabled.",
                )

            assert raw_preds is not None
            pkt_len_max = float(row_vec[_IDX_PKT_LEN_MAX])
            decision = self.decision_engine.evaluate_flow(
                rf_binary_prob=float(raw_preds.rf_binary_prob[valid_slot]),
                xgb_binary_prob=float(raw_preds.xgb_binary_prob[valid_slot]),
                rf_multiclass_probs=raw_preds.rf_multiclass_probs[valid_slot],
                xgb_multiclass_probs=raw_preds.xgb_multiclass_probs[valid_slot],
                isolation_forest_score=float(raw_preds.isolation_forest_score[valid_slot]),
                ood_distance=float(raw_preds.ood_distance[valid_slot]),
                ood_out_of_range_ratio=float(raw_preds.ood_out_of_range_ratio[valid_slot]),
                baseline_assessment=baseline_ctx,
                calibration_status=self.model_manager.calibration_status,
                packet_len_max=pkt_len_max,
                rsc_coalesced=(pkt_len_max > 1514.0),
                selection_metadata=self.selection_metadata,
            )

            verdict = decision.verdict
            attack_category = decision.attack_category
            severity = decision.severity
            action = decision.recommended_action
            confidence = decision.calibrated_confidence
            uncertainty = decision.uncertainty_score
            breakdown = decision.decision_breakdown
            allow_baseline_update = update_baseline

            if self.session_context_tracker is not None:
                is_frag = is_teardown_fragment(row_vec, meta)
                if is_frag:
                    # Pure 1-2 packet teardown stubs never contaminate baseline Welford accumulators
                    allow_baseline_update = False
                    ctx, ctx_status, delta_sec = self.session_context_tracker.lookup_teardown_context(
                        metadata=meta
                    )
                    if ctx is not None:
                        parent_ambiguous = (
                            ctx.calibrated_confidence < 0.65
                            or ctx.uncertainty_score >= 0.75
                            or (
                                ctx.attack_category in (None, UNKNOWN_ATTACK_LABEL)
                                and ctx.calibrated_confidence < 0.75
                            )
                        )
                        if ctx.verdict is Verdict.MALICIOUS and parent_ambiguous:
                            verdict = Verdict.UNCERTAIN_REVIEW
                            attack_category = None
                            severity = Severity.LOW
                            action = RecommendedAction.ANALYST_REVIEW
                            confidence = min(0.38, max(0.08, confidence))
                            uncertainty = max(0.65, uncertainty)
                            gates = list(breakdown.triggered_gates)
                            for g in ("TEARDOWN_ESCALATION_GUARD", "SESSION_CONTEXT_CORRELATED"):
                                if g not in gates:
                                    gates.append(g)
                            reasons = list(breakdown.reasons)
                            reasons.append(
                                f"TCP teardown fragment ({ctx_status}, delta={(delta_sec or 0.0)*1000.0:.3f}ms) "
                                f"matched parent session '{ctx.session_flow_id}', but parent confidence/category was ambiguous "
                                f"(conf={ctx.calibrated_confidence:.3f}, uncert={ctx.uncertainty_score:.3f}, cat={ctx.attack_category}); "
                                f"held in UNCERTAIN_REVIEW to prevent teardown false-positive amplification."
                            )
                            guidance = list(breakdown.investigation_guidance)
                            guidance.append("Inspect correlated parent session passively before promoting teardown packets.")
                            breakdown = breakdown.model_copy(
                                update={
                                    "triggered_gates": gates,
                                    "reasons": reasons,
                                    "detection_origin": "session_context_inherited",
                                    "session_context_status": "guarded_teardown_review",
                                    "parent_session_flow_id": ctx.session_flow_id,
                                    "correlated_incident_key": ctx.incident_key,
                                    "investigation_guidance": guidance,
                                }
                            )
                        else:
                            verdict = ctx.verdict
                            attack_category = ctx.attack_category
                            severity = ctx.severity
                            action = ctx.recommended_action
                            confidence = ctx.calibrated_confidence
                            uncertainty = max(uncertainty, ctx.uncertainty_score)
                            gates = list(breakdown.triggered_gates)
                            for g in ("SESSION_TEARDOWN_CONTINUATION", "SESSION_CONTEXT_INHERITED"):
                                if g not in gates:
                                    gates.append(g)
                            reasons = list(breakdown.reasons)
                            reasons.append(
                                f"TCP teardown fragment ({ctx_status}, delta={(delta_sec or 0.0)*1000.0:.3f}ms) "
                                f"correlated on exact 5-tuple to parent closed session '{ctx.session_flow_id}' "
                                f"(parent verdict={ctx.verdict.value}, category={ctx.attack_category}); "
                                f"original flow directionality and raw model score "
                                f"({decision.model_outputs.weighted_binary_attack_prob:.3f}) preserved."
                            )
                            breakdown = breakdown.model_copy(
                                update={
                                    "triggered_gates": gates,
                                    "reasons": reasons,
                                    "detection_origin": "session_context_inherited",
                                    "session_context_status": "inherited_session",
                                    "parent_session_flow_id": ctx.session_flow_id,
                                    "correlated_incident_key": ctx.incident_key,
                                }
                            )
                    elif meta.identity_status == "unverified_midstream":
                        verdict = Verdict.UNCERTAIN_REVIEW
                        attack_category = None
                        severity = Severity.LOW
                        action = RecommendedAction.MONITOR
                        confidence = min(0.35, max(0.05, confidence))
                        uncertainty = max(0.75, uncertainty)
                        gates = list(breakdown.triggered_gates)
                        if "MISSING_SESSION_CONTEXT_UNCERTAIN" not in gates:
                            gates.append("MISSING_SESSION_CONTEXT_UNCERTAIN")
                        if ctx_status == "expired" and "EXPIRED_SESSION_CONTEXT" not in gates:
                            gates.append("EXPIRED_SESSION_CONTEXT")
                        reasons = list(breakdown.reasons)
                        reasons.append(
                            f"Unpaired 1-2 packet midstream TCP fragment ({ctx_status}) lacks prior closed "
                            "session context; marked UNCERTAIN_REVIEW rather than fabricating attack or benign proof."
                        )
                        breakdown = breakdown.model_copy(
                            update={
                                "triggered_gates": gates,
                                "reasons": reasons,
                                "detection_origin": "uncertain_missing_context",
                                "session_context_status": (
                                    "expired_context_uncertain"
                                    if ctx_status == "expired"
                                    else "missing_context_uncertain"
                                ),
                            }
                        )
                else:
                    self.session_context_tracker.record_session(
                        metadata=meta,
                        feature_vector=row_vec,
                        resolved_scope=resolved_scope,
                        verdict=verdict,
                        attack_category=attack_category,
                        severity=severity,
                        recommended_action=action,
                        calibrated_confidence=confidence,
                        uncertainty_score=uncertainty,
                    )

            if allow_baseline_update and self.baseline_tracker is not None:
                baseline_updates_to_commit.append(
                    (
                        row_vec,
                        resolved_scope,
                        verdict,
                        float(raw_preds.isolation_forest_score[valid_slot]),
                        float(raw_preds.ood_distance[valid_slot]),
                        meta.timestamp_utc,
                        meta,
                    )
                )
                baseline_update_indices.append(idx)

            if self._should_explain(verdict):
                explain_targets.append(
                    (
                        idx,
                        valid_slot,
                        verdict,
                        attack_category,
                        float(raw_preds.ood_distance[valid_slot]),
                        list(baseline_ctx.drifted_features),
                    )
                )

            verdict_counter[verdict.value] += 1
            results[idx] = DetectionResult(
                flow_id=meta.flow_id,
                timestamp_utc=meta.timestamp_utc,
                src_ip=meta.src_ip,
                dst_ip=meta.dst_ip,
                src_port=meta.src_port,
                dst_port=meta.dst_port,
                protocol=meta.protocol,
                host_scope=resolved_scope,
                verdict=verdict,
                attack_category=attack_category,
                severity=severity,
                recommended_action=action,
                calibrated_confidence=round(confidence, 4),
                uncertainty_score=round(uncertainty, 4),
                model_outputs=decision.model_outputs,
                baseline_context=baseline_ctx,
                decision_breakdown=breakdown,
                explanation=None,
            )

        # Compute explanations in one grouped vectorized batch call
        if explain_targets:
            exp_orig_indices = [t[0] for t in explain_targets]
            exp_matrix = X[exp_orig_indices]
            batch_exps = self.explainer.explain_batch(
                X=exp_matrix,
                verdicts=[t[2] for t in explain_targets],
                attack_categories=[t[3] for t in explain_targets],
                top_k=self.top_k_features,
                ood_distances=[t[4] for t in explain_targets],
                drifted_features_list=[t[5] for t in explain_targets],
            )
            for orig_idx, explanation in zip(exp_orig_indices, batch_exps):
                orig_res = results[orig_idx]
                assert orig_res is not None
                results[orig_idx] = orig_res.model_copy(update={"explanation": explanation})

        # Execute batched safe baseline updates in a single SQLite transaction
        if update_baseline and self.baseline_tracker is not None and baseline_updates_to_commit:
            updated_flags = self.baseline_tracker.update_batch_if_safe(baseline_updates_to_commit)
            for orig_idx, was_upd in zip(baseline_update_indices, updated_flags):
                if was_upd:
                    orig_res = results[orig_idx]
                    assert orig_res is not None
                    results[orig_idx] = orig_res.model_copy(
                        update={
                            "baseline_context": orig_res.baseline_context.model_copy(
                                update={"updated_baseline": True}
                            )
                        }
                    )

        final_results = [r for r in results if r is not None]
        return BatchDetectionReport(
            schema_version=SCHEMA_VERSION,
            bundle_version=self.model_manager.bundle_version,
            total_flows=len(final_results),
            verdict_counts=dict(verdict_counter),
            results=final_results,
        )

    def analyze_single(
        self,
        feature_vector: Sequence[float],
        metadata: FlowMetadata | None = None,
        update_baseline: bool = True,
    ) -> DetectionResult:
        """Convenience wrapper to analyze a single canonical flow vector."""
        meta = metadata or FlowMetadata(flow_id="single-flow")
        batch = ProcessedFlowBatch(
            records=[meta],
            features=[[float(x) for x in feature_vector]],
        )
        return self.analyze_batch(batch, update_baseline=update_baseline).results[0]
