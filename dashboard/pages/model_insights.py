"""Model Insights page: bundle provenance, calibration, schema, limitations, and live evidence."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.components import (
    render_empty_state,
    render_live_unavailable_error,
    render_metric_card,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.theme import SOC_COLORS
from detection.contracts import ModelBundleMetadata
from detection.schema import CANONICAL_CLASSES


def render_model_insights_page(
    state: DashboardState,
    bundle_metadata: ModelBundleMetadata | None = None,
) -> None:
    """Render Model Insights without ever fabricating metrics or inference results."""
    st.subheader("Model Insights & Provenance")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Telemetry", "No snapshot available.")
        return

    ev = snapshot.model_evidence_summary
    if ev is None:
        render_empty_state(
            "ML Unavailable",
            "No model bundle metadata is available. System is operating without ML inference.",
        )
        return

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            "ML Availability",
            "AVAILABLE" if snapshot.ml_available else "UNAVAILABLE",
            "Passive local-baseline-only" if not snapshot.ml_available else "5-model detection suite",
            accent=SOC_COLORS["green"] if snapshot.ml_available else SOC_COLORS["amber"],
        )
    with c2:
        render_metric_card("Bundle Version", ev.bundle_version, "Loaded artifact version", accent=SOC_COLORS["blue"])
    with c3:
        render_metric_card("Schema Version", ev.schema_version, "Canonical 28-feature schema", accent=SOC_COLORS["blue"])
    with c4:
        render_metric_card("Schema Hash", ev.schema_hash[:12] + "…", ev.schema_hash, accent=SOC_COLORS["slate"])

    if not snapshot.ml_available:
        err_note = ev.training_provenance.get("error") if isinstance(ev.training_provenance, dict) else None
        st.warning(
            "ML models are currently unavailable. Detection is running in **local-baseline-only mode**. "
            "No fabricated model accuracy, F1, precision, recall, or inference scores are displayed."
            + (f"\n\nReason: `{err_note}`" if err_note else "")
        )

    pol = ev.decision_policy or (bundle_metadata.decision_policy if bundle_metadata else {})
    st.markdown("#### Selected Threshold & Bundle Profile")
    if pol:
        t1, t2, t3, t4 = st.columns(4)
        with t1:
            render_metric_card("Policy Version", str(pol.get("policy_version", "unknown")), "Validation-governed policy")
        with t2:
            render_metric_card("Attack Threshold", f"{float(pol.get('attack_threshold', 0.0)):.2f}", f"Multiclass: {float(pol.get('multiclass_attack_threshold', 0.0)):.2f}")
        with t3:
            render_metric_card("Review Threshold", f"{float(pol.get('review_threshold', 0.0)):.2f}", f"Cat conf >= {float(pol.get('category_min_confidence', 0.0)):.2f}")
        with t4:
            render_metric_card("OOD / IF Thresholds", f"{float(pol.get('ood_distance_threshold', 0.0)):.2f}", f"IF >= {float(pol.get('anomaly_score_threshold', 0.0)):.3f}")
        if bundle_metadata and bundle_metadata.bundle_dir:
            st.caption(f"Bundle Path: `{bundle_metadata.bundle_dir}` · Byte Semantics: `{bundle_metadata.byte_semantics}`")
    else:
        st.caption("No decision policy threshold metadata loaded (local-baseline-only mode).")

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown("#### Calibration Status")
        if ev.calibration_status:
            st.json(ev.calibration_status)
        else:
            st.caption("No calibration metadata recorded (ML unavailable).")

        st.markdown("#### Training Provenance")
        if ev.training_provenance:
            st.json(ev.training_provenance)
        else:
            st.caption("No training provenance recorded.")

    with col_right:
        st.markdown("#### Supported Classes")
        classes = bundle_metadata.classes if (bundle_metadata and bundle_metadata.classes) else CANONICAL_CLASSES
        st.write(", ".join(f"`{c}`" for c in classes))

        st.markdown("#### Known Dataset Limitations")
        if ev.known_limitations:
            st.json(ev.known_limitations)
        else:
            st.caption("No dataset limitation metadata available.")

    st.divider()
    st.markdown("#### Recorded Validation Metrics (Bundle Provenance)")
    if ev.validation_metrics:
        rows = [m.model_dump() for m in ev.validation_metrics.values()]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.info("No held-out validation metrics present in this bundle/fixture (not fabricated).")

    st.markdown("#### Latest Model Prediction Evidence")
    if ev.model_outputs is not None:
        mo = ev.model_outputs
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            render_metric_card("Weighted Binary Prob", f"{mo.weighted_binary_attack_prob:.3f}", f"RF {mo.rf_binary_attack_prob:.3f} / XGB {mo.xgb_binary_attack_prob:.3f}")
        with m2:
            render_metric_card("Multiclass Attack Prob", f"{mo.multiclass_attack_prob:.3f}", f"Margin: {mo.multiclass_margin:.3f}")
        with m3:
            render_metric_card("Isolation Forest", f"{mo.isolation_forest_anomaly_score:.3f}", "Normalized anomaly score")
        with m4:
            render_metric_card("OOD Distance", f"{mo.ood_distance_score:.3f}", f"Out-of-range: {mo.ood_out_of_range_ratio:.2%}")
        with st.expander("Full ModelOutputsSummary Payload", expanded=False):
            st.json(mo.model_dump())
    else:
        st.caption("No live model inference outputs recorded yet.")
