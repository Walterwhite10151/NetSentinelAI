"""Threat Detection page: supervised ML, local baseline, OOD, and SHAP explainability."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.components import (
    format_utc,
    render_empty_state,
    render_live_unavailable_error,
    render_metric_card,
    severity_badge_html,
    verdict_badge_html,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.service import filter_alerts
from dashboard.theme import SOC_COLORS
from detection.schema import Verdict


def render_threat_detection_page(state: DashboardState) -> None:
    """Render Threat Detection page with strict separation of confirmed attacks vs anomalies."""
    st.subheader("Threat Detection & Evidence Breakdown")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Telemetry", "No snapshot available.")
        return

    alerts = snapshot.active_alerts
    confirmed = sum(1 for a in alerts if a.verdict is Verdict.MALICIOUS)
    review = sum(1 for a in alerts if a.verdict is Verdict.UNCERTAIN_REVIEW)
    anomalies = sum(1 for a in alerts if a.verdict in (Verdict.UNUSUAL_BEHAVIOUR, Verdict.UNKNOWN_OOD))
    normal_flows = sum(1 for e in snapshot.recent_activity if e.verdict is Verdict.NORMAL)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card("Confirmed Malicious", confirmed, "MALICIOUS verdict", accent=SOC_COLORS["red"])
    with c2:
        render_metric_card("Analyst Review", review, "UNCERTAIN_REVIEW", accent=SOC_COLORS["amber"])
    with c3:
        render_metric_card("Suspicious / Anomaly", anomalies, "Not confirmed attack", accent=SOC_COLORS["amber"])
    with c4:
        render_metric_card("Normal Traffic", normal_flows, "Recent normal flows", accent=SOC_COLORS["green"])

    if not alerts:
        render_empty_state(
            "No Threat Alerts",
            "No MALICIOUS, UNCERTAIN_REVIEW, UNUSUAL_BEHAVIOUR, or UNKNOWN_OOD alerts in the current window.",
        )
        return

    # Filters
    devices = ["ALL"] + sorted({(a.device_id or a.host_scope) for a in alerts})
    f1, f2, f3, f4 = st.columns([1.2, 1, 1.3, 1.5])
    with f1:
        sel_verdict = st.selectbox(
            "Verdict Category",
            ["ALL", "MALICIOUS", "UNCERTAIN_REVIEW", "UNUSUAL_BEHAVIOUR", "UNKNOWN_OOD"],
            key="td_verdict",
        )
    with f2:
        sel_sev = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], key="td_sev")
    with f3:
        sel_dev = st.selectbox("Affected Device", devices, key="td_dev")
    with f4:
        search_q = st.text_input("Search IP / Class / Alert ID", key="td_search")

    filtered = filter_alerts(
        alerts,
        verdict=sel_verdict,
        severity=sel_sev,
        device=sel_dev,
        search=search_q,
    )

    if not filtered:
        render_empty_state("No Matching Alerts", "Adjust filters to inspect threat alerts.")
        return

    for alert in filtered:
        dev = alert.device_id or alert.host_scope
        classification = alert.predicted_class or "Unclassified (Anomaly / OOD)"
        st.markdown(
            f"""
            <div class="soc-card">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <strong style="font-size:1.02rem;">{classification}</strong>
                        &nbsp; {verdict_badge_html(alert.verdict)}
                        &nbsp; {severity_badge_html(alert.severity)}
                    </div>
                    <div class="soc-card-sub soc-mono">
                        {alert.alert_id} · {format_utc(alert.timestamp_utc)}
                    </div>
                </div>
                <div class="soc-card-sub" style="margin-top:0.4rem;">
                    Flow: <span class="soc-mono">{alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port} ({alert.protocol})</span>
                    &nbsp;|&nbsp; Device: <span class="soc-mono">{dev}</span> ({alert.identity_source})
                    &nbsp;|&nbsp; Action: <strong>{alert.recommended_action.value}</strong>
                    &nbsp;|&nbsp; Confidence: <strong>{alert.calibrated_confidence:.2f}</strong>
                    &nbsp;|&nbsp; Uncertainty: <strong>{alert.uncertainty_score:.2f}</strong>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.expander(f"Inspect Evidence & Explainability — {alert.alert_id}", expanded=False):
            e1, e2, e3 = st.columns(3)
            with e1:
                st.markdown("**Supervised ML Evidence**")
                st.json(alert.supervised_evidence)
            with e2:
                st.markdown("**Local Behavioural Baseline Evidence**")
                st.json(alert.baseline_evidence.model_dump(mode="json"))
            with e3:
                st.markdown("**Isolation Forest & OOD Evidence**")
                st.json(alert.ood_evidence)

            st.markdown("**Decision Breakdown**")
            st.write(f"Triggered gates: `{', '.join(alert.decision_breakdown.triggered_gates) or 'None'}`")
            for reason in alert.decision_breakdown.reasons:
                st.markdown(f"- {reason}")

            if alert.explanation is not None:
                st.markdown(f"**SHAP Explainability** (`{alert.explanation.model_used}` → `{alert.explanation.target_label}`)")
                rc1, rc2 = st.columns(2)
                with rc1:
                    st.caption("Top Risk Drivers")
                    if alert.explanation.top_risk_drivers:
                        st.dataframe(
                            pd.DataFrame([c.model_dump() for c in alert.explanation.top_risk_drivers]),
                            use_container_width=True,
                            hide_index=True,
                        )
                    else:
                        st.caption("None")
                with rc2:
                    st.caption("Top Mitigating Drivers")
                    if alert.explanation.top_mitigating_drivers:
                        st.dataframe(
                            pd.DataFrame([c.model_dump() for c in alert.explanation.top_mitigating_drivers]),
                            use_container_width=True,
                            hide_index=True,
                        )
                    else:
                        st.caption("None")
                st.info(alert.explanation.disclaimer)
            else:
                st.caption("SHAP explanation not generated for this alert.")
