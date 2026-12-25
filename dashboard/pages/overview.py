"""Overview page: monitoring status, KPIs, trends, recent incidents, and ML status."""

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
from dashboard.service import compute_overview_metrics
from dashboard.theme import SOC_COLORS


def render_overview_page(state: DashboardState) -> None:
    """Render the SOC Overview page."""
    st.subheader("Security Operations Overview")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Snapshot Available", "No telemetry snapshot has been produced yet.")
        return

    metrics = compute_overview_metrics(snapshot, is_demo_data=(state.mode is DashboardMode.DEMO))

    # Top KPI row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        if metrics.is_demo_data:
            status_text = "DEMO FIXTURES"
            accent = SOC_COLORS["amber"]
        elif state.capture_state == "error":
            status_text = "CAPTURE ERROR"
            accent = SOC_COLORS["red"]
        elif metrics.active_overload:
            status_text = "OVERLOAD / DEGRADED"
            accent = SOC_COLORS["red"]
        elif metrics.degraded_monitoring and metrics.recovered_since_overflow:
            status_text = "DEGRADED (RECOVERED)"
            accent = SOC_COLORS["amber"]
        elif metrics.degraded_monitoring:
            status_text = "DEGRADED MONITORING"
            accent = SOC_COLORS["red"]
        elif state.capture_state == "running":
            status_text = "CAPTURE RUNNING"
            accent = SOC_COLORS["green"]
        else:
            status_text = f"LIVE ({state.capture_state.upper()})"
            accent = SOC_COLORS["blue"]
        render_metric_card(
            "Monitoring Status",
            status_text,
            f"Passive-only: {'Yes' if snapshot.passive_only else 'No'}"
            + (f" · NIC: {state.active_interface}" if state.active_interface else ""),
            accent=accent,
        )
    with c2:
        render_metric_card(
            "Active Devices",
            metrics.active_devices,
            (
                f"{metrics.verified_devices} verified · {metrics.mac_derived_devices} MAC · "
                f"{metrics.unverified_identities} unverified · Baselines: {metrics.ready_devices} ready / "
                f"{metrics.warming_up_devices} warming"
            ),
            accent=SOC_COLORS["blue"],
        )
    with c3:
        render_metric_card(
            "Total Flows Processed",
            metrics.total_flows_processed,
            (
                f"Dropped: {metrics.dropped_flows} ({metrics.dropped_batches} batches) · "
                f"Queue HWM: {metrics.queue_high_water_mark}"
                if metrics.degraded_monitoring or metrics.dropped_batches > 0
                else f"Recent buffer: {len(snapshot.recent_activity)} events · Queue HWM: {metrics.queue_high_water_mark}"
            ),
            accent=SOC_COLORS["red"] if metrics.dropped_batches > 0 else SOC_COLORS["blue"],
        )
    with c4:
        render_metric_card(
            "Confirmed Malicious",
            metrics.confirmed_malicious_count,
            f"Review: {metrics.analyst_review_count} · Anomalies: {metrics.suspicious_anomaly_count}",
            accent=SOC_COLORS["red"] if metrics.confirmed_malicious_count > 0 else SOC_COLORS["green"],
        )

    # Alert severity & ML status row
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        render_metric_card("Critical Alerts", metrics.critical_alerts, "Severity: CRITICAL", accent=SOC_COLORS["red"])
    with s2:
        render_metric_card("High Alerts", metrics.high_alerts, "Severity: HIGH", accent=SOC_COLORS["red"])
    with s3:
        render_metric_card("Medium Alerts", metrics.medium_alerts, "Severity: MEDIUM", accent=SOC_COLORS["amber"])
    with s4:
        ml_label = "AVAILABLE" if metrics.ml_available else "BASELINE-ONLY"
        ml_accent = SOC_COLORS["green"] if metrics.ml_available else SOC_COLORS["amber"]
        render_metric_card("ML Model Bundle", ml_label, f"Bundle: {metrics.bundle_version}", accent=ml_accent)

    st.divider()

    # Network activity trend & Recent classifications
    left_col, right_col = st.columns([3, 2])
    with left_col:
        st.markdown("#### Network Activity Trend (Bounded Recent Window)")
        if snapshot.recent_activity:
            rows = [
                {
                    "timestamp": evt.timestamp_utc,
                    "packets": evt.total_packets,
                    "bytes": evt.total_bytes,
                }
                for evt in sorted(snapshot.recent_activity, key=lambda e: e.timestamp_utc)
            ]
            df_trend = pd.DataFrame(rows).set_index("timestamp")
            st.area_chart(df_trend[["packets", "bytes"]], height=240)
        else:
            render_empty_state("No Activity Events", "No network activity events recorded in the current window.")

    with right_col:
        st.markdown("#### Recent Threat Classifications")
        if snapshot.active_alerts:
            class_counts: dict[str, int] = {}
            for alert in snapshot.active_alerts:
                label = alert.predicted_class or f"{alert.verdict.value} (Unclassified)"
                class_counts[label] = class_counts.get(label, 0) + 1
            df_cls = pd.DataFrame(
                [{"Classification": k, "Alerts": v} for k, v in class_counts.items()]
            ).set_index("Classification")
            st.bar_chart(df_cls, height=240)
        else:
            render_empty_state("No Threat Classifications", "No non-normal alerts in the current window.")

    st.divider()

    # Recent incidents summary
    st.markdown("#### Recent Incidents")
    if not snapshot.incident_history:
        render_empty_state("No Incidents Recorded", "No deduplicated incidents in the current window.")
    else:
        for inc in snapshot.incident_history[:5]:
            alert = inc.latest_alert
            dev = alert.device_id or alert.host_scope
            st.markdown(
                f"""
                <div class="soc-card">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                        <div>
                            <span class="soc-mono"><strong>{inc.incident_id}</strong></span>
                            &nbsp;·&nbsp; {verdict_badge_html(alert.verdict)}
                            &nbsp; {severity_badge_html(alert.severity)}
                            &nbsp; <span class="soc-badge soc-badge-slate">{inc.status}</span>
                        </div>
                        <div class="soc-card-sub soc-mono">
                            Occurrences: {inc.occurrence_count} · Last seen: {format_utc(inc.last_seen_utc)}
                        </div>
                    </div>
                    <div class="soc-card-sub" style="margin-top:0.4rem;">
                        Device: <span class="soc-mono">{dev}</span> ({alert.identity_source})
                        &nbsp;|&nbsp; Flow: <span class="soc-mono">{alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port} ({alert.protocol})</span>
                        &nbsp;|&nbsp; Class: <strong>{alert.predicted_class or "Unclassified"}</strong>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Pipeline health footer
    with st.expander("Pipeline Health & Telemetry Metadata", expanded=False):
        st.json(
            {
                "data_origin": "DEMO_FIXTURE" if metrics.is_demo_data else "LIVE_PIPELINE",
                "schema_version": snapshot.schema_version,
                "generated_at_utc": format_utc(snapshot.generated_at_utc),
                "pipeline_health": snapshot.pipeline_health,
            }
        )
