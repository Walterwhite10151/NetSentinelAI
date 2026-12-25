"""Incident History page: deduplicated incidents, detail inspection, and AIRR compatibility."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.components import (
    format_utc,
    render_airr_panel,
    render_empty_state,
    render_live_unavailable_error,
    severity_badge_html,
    verdict_badge_html,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.service import build_airr_placeholder, filter_incidents


def render_incident_history_page(state: DashboardState) -> None:
    """Render Incident History & Incident Details view."""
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
    f1, f2, f3, f4 = st.columns([1, 1, 1.3, 1.5])
    with f1:
        sel_status = st.selectbox("Status", ["ALL", "OPEN", "UPDATED", "RESOLVED"], key="ih_status")
    with f2:
        sel_sev = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], key="ih_sev")
    with f3:
        sel_dev = st.selectbox("Affected Device", devices, key="ih_dev")
    with f4:
        search_q = st.text_input("Search Incident ID / IP / Class", key="ih_search")

    filtered = filter_incidents(
        incidents,
        status=sel_status,
        severity=sel_sev,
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
            "Classification": inc.latest_alert.predicted_class or inc.latest_alert.verdict.value,
            "Severity": inc.latest_alert.severity.value,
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
    st.markdown("#### Incident Details")
    selected_id = st.selectbox(
        "Select Incident to Inspect",
        [inc.incident_id for inc in filtered],
        key="ih_selected_id",
    )
    selected_inc = next(inc for inc in filtered if inc.incident_id == selected_id)
    alert = selected_inc.latest_alert

    st.markdown(
        f"""
        <div class="soc-card">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;">
                <div>
                    <span class="soc-mono" style="font-size:1.05rem;"><strong>{selected_inc.incident_id}</strong></span>
                    &nbsp; {verdict_badge_html(alert.verdict)}
                    &nbsp; {severity_badge_html(alert.severity)}
                    &nbsp; <span class="soc-badge soc-badge-slate">{selected_inc.status}</span>
                </div>
                <div class="soc-card-sub soc-mono">Occurrences: {selected_inc.occurrence_count}</div>
            </div>
            <div class="soc-card-sub" style="margin-top:0.4rem;">
                Incident Key: <span class="soc-mono">{selected_inc.incident_key}</span><br/>
                First Seen: {format_utc(selected_inc.first_seen_utc)} &nbsp;|&nbsp;
                Last Seen: {format_utc(selected_inc.last_seen_utc)} &nbsp;|&nbsp;
                Latest Alert: <span class="soc-mono">{alert.alert_id}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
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
