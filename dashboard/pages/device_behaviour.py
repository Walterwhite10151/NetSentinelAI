"""Device Behaviour page: inventory, identity provenance, baselines, and device alerts."""

from __future__ import annotations

import streamlit as st

from dashboard.components import (
    format_utc,
    identity_badge_html,
    render_empty_state,
    render_live_unavailable_error,
    render_metric_card,
    severity_badge_html,
    verdict_badge_html,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.service import classify_device_identity
from dashboard.theme import SOC_COLORS


def render_device_behaviour_page(state: DashboardState) -> None:
    """Render Device Behaviour & Local Baseline page."""
    st.subheader("Device Behaviour & Identity Provenance")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Telemetry", "No snapshot available.")
        return

    devices = snapshot.device_inventory
    if not devices:
        render_empty_state("No Devices Tracked", "No device scopes have been observed in the baseline tracker yet.")
        return

    classifications = [classify_device_identity(d) for d in devices]
    verified_count = sum(1 for c in classifications if c.is_verified_device)
    unverified_count = len(classifications) - verified_count
    ready_count = sum(1 for d in devices if d.baseline_status == "READY")

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_metric_card("Tracked Scopes", len(devices), "Total inventory entries", accent=SOC_COLORS["blue"])
    with k2:
        render_metric_card("Verified Devices", verified_count, "Configured ID or verified MAC", accent=SOC_COLORS["green"])
    with k3:
        render_metric_card(
            "Unverified Scopes",
            unverified_count,
            "Interface / ephemeral scopes",
            accent=SOC_COLORS["amber"] if unverified_count else SOC_COLORS["green"],
        )
    with k4:
        render_metric_card("Baselines Ready", ready_count, f"{len(devices) - ready_count} warming up", accent=SOC_COLORS["blue"])

    # Filter by verification tier
    tier_filter = st.selectbox(
        "Identity Provenance Filter",
        ["ALL", "VERIFIED_ONLY", "UNVERIFIED_ONLY"],
        key="db_tier_filter",
    )

    for dev, cls in zip(devices, classifications):
        if tier_filter == "VERIFIED_ONLY" and not cls.is_verified_device:
            continue
        if tier_filter == "UNVERIFIED_ONLY" and cls.is_verified_device:
            continue

        display_name = dev.device_id or dev.host_scope
        baseline_tone = "green" if dev.baseline_status == "READY" else "amber"
        dev_alerts = [a for a in snapshot.active_alerts if a.host_scope == dev.host_scope]

        st.markdown(
            f"""
            <div class="soc-card">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                    <div>
                        <strong style="font-size:1.05rem;">{display_name}</strong>
                        &nbsp; {identity_badge_html(cls)}
                        &nbsp; <span class="soc-badge soc-badge-{baseline_tone}">BASELINE: {dev.baseline_status}</span>
                        &nbsp; {verdict_badge_html(dev.last_verdict)}
                    </div>
                    <div class="soc-card-sub soc-mono">
                        Scope: {dev.host_scope}
                    </div>
                </div>
                <div class="soc-card-sub" style="margin-top:0.45rem;">
                    MAC: <span class="soc-mono">{dev.verified_mac or "Not available"}</span>
                    &nbsp;|&nbsp; Provenance: <span class="soc-mono">{dev.identity_source}</span>
                    &nbsp;|&nbsp; Flows: <strong>{dev.observed_flows}</strong> / {dev.warmup_required_flows} warmup
                    &nbsp;|&nbsp; Anomalies: <strong>{dev.recent_anomaly_count}</strong>
                </div>
                <div class="soc-card-sub" style="margin-top:0.25rem;">
                    First seen: {format_utc(dev.first_seen_utc)}
                    &nbsp;|&nbsp; Last seen: {format_utc(dev.last_seen_utc)}
                    &nbsp;|&nbsp; Baseline age: {int(dev.baseline_age_seconds)}s
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if not cls.is_verified_device:
            st.caption(f"Identity notice: {cls.reason} Do not treat this scope as a verified physical device.")

        if dev_alerts:
            with st.expander(f"Recent Device Alerts ({len(dev_alerts)}) & Anomaly Evidence", expanded=False):
                for alert in dev_alerts:
                    ba = alert.baseline_evidence
                    st.markdown(
                        f"- `{alert.alert_id}` | {verdict_badge_html(alert.verdict)} {severity_badge_html(alert.severity)} | "
                        f"Pattern: `{ba.anomaly_pattern}` | Max Z-score: `{ba.max_drift_z_score:.2f}` | "
                        f"Drifted features: `{', '.join(ba.drifted_features) or 'None'}`",
                        unsafe_allow_html=True,
                    )
                    if ba.categorical_anomalies:
                        st.caption(f"Categorical anomalies: {', '.join(ba.categorical_anomalies)}")
                    if ba.note:
                        st.caption(ba.note)
