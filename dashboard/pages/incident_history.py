"""Incident History page: deduplicated incidents, investigation clarity, and retention status."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.components import (
    badge_html,
    format_utc,
    render_airr_panel,
    render_empty_state,
    render_live_unavailable_error,
    severity_badge_html,
    verdict_badge_html,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.service import build_airr_placeholder, filter_incidents


def _origin_badge_html(origin: str) -> str:
    tone_map = {
        "direct_ml": "blue",
        "session_context_inherited": "amber",
        "local_baseline_only": "amber",
        "uncertain_missing_context": "slate",
    }
    label_map = {
        "direct_ml": "ORIGIN: DIRECT ML",
        "session_context_inherited": "ORIGIN: SESSION CONTEXT",
        "local_baseline_only": "ORIGIN: BASELINE/OOD",
        "uncertain_missing_context": "ORIGIN: UNCERTAIN CONTEXT",
    }
    return badge_html(label_map.get(origin, f"ORIGIN: {origin}"), tone_map.get(origin, "slate"))


def render_incident_history_page(state: DashboardState) -> None:
    """Render Incident History & Incident Investigation view."""
    st.subheader("Incident History & Case Details")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Telemetry", "No snapshot available.")
        return

    incidents = snapshot.incident_history
    if not incidents:
        render_empty_state("No Incidents Recorded", "No deduplicated incidents exist in the current history.")
        return

    devices = ["ALL"] + sorted({(i.latest_alert.device_id or i.latest_alert.host_scope) for i in incidents})
    origins = ["ALL"] + sorted({i.latest_alert.decision_breakdown.detection_origin for i in incidents})
    verdicts = ["ALL", "MALICIOUS", "UNCERTAIN_REVIEW", "UNUSUAL_BEHAVIOUR", "UNKNOWN_OOD"]

    f1, f2, f3, f4, f5, f6 = st.columns([0.9, 0.9, 1.1, 1.1, 1.2, 1.6])
    with f1:
        sel_status = st.selectbox("Status", ["ALL", "OPEN", "UPDATED", "RESOLVED"], key="ih_status")
    with f2:
        sel_sev = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], key="ih_sev")
    with f3:
        sel_verdict = st.selectbox("Verdict", verdicts, key="ih_verdict")
    with f4:
        sel_origin = st.selectbox("Origin", origins, key="ih_origin")
    with f5:
        sel_dev = st.selectbox("Affected Device", devices, key="ih_dev")
    with f6:
        search_q = st.text_input("Search ID / IP / Model / Class", key="ih_search")

    filtered = filter_incidents(
        incidents,
        status=sel_status,
        severity=sel_sev,
        verdict=sel_verdict,
        detection_origin=sel_origin,
        device=sel_dev,
        search=search_q,
    )

    if not filtered:
        render_empty_state("No Matching Incidents", "Adjust filters to view incidents.")
        return

    table_rows = [
        {
            "Incident ID": inc.incident_id,
            "Status": inc.status,
            "Verdict": inc.latest_alert.verdict.value,
            "Classification": inc.latest_alert.predicted_class or "Unclassified",
            "Severity": inc.latest_alert.severity.value,
            "Origin": inc.latest_alert.decision_breakdown.detection_origin,
            "Model": (inc.latest_alert.supervised_evidence or {}).get("bundle_version") or "baseline-only",
            "Affected Device": inc.latest_alert.device_id or inc.latest_alert.host_scope,
            "Occurrences": inc.occurrence_count,
            "First Seen (UTC)": format_utc(inc.first_seen_utc),
            "Last Seen (UTC)": format_utc(inc.last_seen_utc),
            "Latest Alert": inc.latest_alert.alert_id,
        }
        for inc in filtered
    ]
    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

    st.divider()
    st.markdown("#### Incident Investigation Summary")
    selected_id = st.selectbox(
        "Select Incident to Inspect",
        [inc.incident_id for inc in filtered],
        key="ih_selected_id",
    )
    selected_inc = next(inc for inc in filtered if inc.incident_id == selected_id)
    alert = selected_inc.latest_alert
    dev = alert.device_id or alert.host_scope
    origin = alert.decision_breakdown.detection_origin
    bundle_ver = str((alert.supervised_evidence or {}).get("bundle_version") or "unavailable-baseline-only")
    gates = ", ".join(alert.decision_breakdown.triggered_gates) or "None"

    st.markdown(
        f"""
        <div class="soc-card">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.4rem;">
                <div>
                    <span class="soc-mono" style="font-size:1.05rem;"><strong>{selected_inc.incident_id}</strong></span>
                    &nbsp; {verdict_badge_html(alert.verdict)}
                    &nbsp; {severity_badge_html(alert.severity)}
                    &nbsp; {_origin_badge_html(origin)}
                    &nbsp; <span class="soc-badge soc-badge-slate">{selected_inc.status}</span>
                </div>
                <div class="soc-card-sub soc-mono">Occurrences: {selected_inc.occurrence_count}</div>
            </div>
            <div class="soc-card-sub" style="margin-top:0.5rem;">
                <strong>What happened:</strong> {alert.predicted_class or "Unclassified (Anomaly / OOD / Review)"}
                &nbsp;|&nbsp; Flow: <span class="soc-mono">{alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port} ({alert.protocol})</span><br/>
                <strong>Device &amp; Trust:</strong> <span class="soc-mono">{dev}</span> ({alert.identity_source})
                &nbsp;|&nbsp; <strong>Model:</strong> <span class="soc-mono">{bundle_ver}</span>
                &nbsp;|&nbsp; <strong>Confidence:</strong> {alert.calibrated_confidence:.2f}
                &nbsp;|&nbsp; <strong>Uncertainty:</strong> {alert.uncertainty_score:.2f}<br/>
                <strong>Triggered Gates:</strong> <span class="soc-mono">{gates}</span><br/>
                <strong>Timeline:</strong> First seen {format_utc(selected_inc.first_seen_utc)} &nbsp;|&nbsp;
                Last seen {format_utc(selected_inc.last_seen_utc)} &nbsp;|&nbsp;
                Latest Alert <span class="soc-mono">{alert.alert_id}</span> &nbsp;|&nbsp;
                Key <span class="soc-mono">{selected_inc.incident_key}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if alert.decision_breakdown.reasons:
        st.markdown("**Why Flagged (Decision Evidence)**")
        for reason in alert.decision_breakdown.reasons:
            st.markdown(f"- {reason}")

    if alert.explanation is not None and alert.explanation.top_risk_drivers:
        top_drivers = ", ".join(
            f"`{c.feature_name}` ({c.shap_value:+.3f})" for c in alert.explanation.top_risk_drivers[:4]
        )
        st.markdown(
            f"**Top Contributing Features** (`{alert.explanation.model_used}` → `{alert.explanation.target_label}`): {top_drivers}"
        )

    t1, t2, t3, t4 = st.tabs(["Decision & Baseline", "Supervised & OOD", "Feature Metadata", "AIRR Compatibility"])
    with t1:
        st.json(alert.decision_breakdown.model_dump(mode="json"))
        st.json(alert.baseline_evidence.model_dump(mode="json"))
    with t2:
        st.json({"supervised_evidence": alert.supervised_evidence, "ood_evidence": alert.ood_evidence})
        if alert.explanation is not None:
            st.json(alert.explanation.model_dump(mode="json"))
    with t3:
        st.json(alert.feature_metadata)
    with t4:
        airr_record = build_airr_placeholder(selected_inc)
        render_airr_panel(airr_record)

    pers = snapshot.pipeline_health.get("incident_persistence") if snapshot.pipeline_health else None
    if isinstance(pers, dict):
        with st.expander("Incident Persistence & Retention Health", expanded=False):
            st.json(pers)
