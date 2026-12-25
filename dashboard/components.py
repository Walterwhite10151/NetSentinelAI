"""Reusable UI components for the NetSentinel AI 2.0 SOC dashboard."""

from __future__ import annotations

import html
from datetime import datetime

import streamlit as st

from dashboard.models import AIRRCompatibilityRecord, DashboardMode, DashboardState, DeviceIdentityClassification
from detection.schema import Severity, Verdict


def format_utc(dt: datetime | None) -> str:
    """Format a UTC datetime concisely for SOC tables and cards."""
    if dt is None:
        return "—"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def badge_html(text: str, tone: str = "slate") -> str:
    """Return an escaped HTML status badge."""
    safe = html.escape(text)
    tone_cls = tone if tone in ("red", "amber", "green", "blue", "slate") else "slate"
    return f'<span class="soc-badge soc-badge-{tone_cls}">{safe}</span>'


def verdict_badge_html(verdict: Verdict | None) -> str:
    """Render a verdict badge clearly separating confirmed malicious vs review/anomaly."""
    if verdict is None:
        return badge_html("NO VERDICT", "slate")
    if verdict is Verdict.MALICIOUS:
        return badge_html("CONFIRMED MALICIOUS", "red")
    if verdict is Verdict.UNCERTAIN_REVIEW:
        return badge_html("ANALYST REVIEW", "amber")
    if verdict is Verdict.UNUSUAL_BEHAVIOUR:
        return badge_html("ANOMALY (UNCONFIRMED)", "amber")
    if verdict is Verdict.UNKNOWN_OOD:
        return badge_html("UNKNOWN / OOD", "blue")
    return badge_html("NORMAL", "green")


def severity_badge_html(severity: Severity) -> str:
    """Render a restrained severity badge."""
    mapping = {
        Severity.CRITICAL: ("CRITICAL", "red"),
        Severity.HIGH: ("HIGH", "red"),
        Severity.MEDIUM: ("MEDIUM", "amber"),
        Severity.LOW: ("LOW", "blue"),
        Severity.INFO: ("INFO", "slate"),
    }
    label, tone = mapping.get(severity, (severity.value, "slate"))
    return badge_html(label, tone)


def identity_badge_html(classification: DeviceIdentityClassification) -> str:
    """Render device identity provenance badge without conflating unverified scopes."""
    tone_map = {
        "VERIFIED": "green",
        "MAC_DERIVED": "blue",
        "UNVERIFIED": "amber",
        "INTERFACE_FALLBACK": "slate",
    }
    return badge_html(classification.label, tone_map.get(classification.tier, "slate"))


def render_metric_card(label: str, value: str | int, subtitle: str = "", accent: str | None = None) -> None:
    """Render a structured dark SOC KPI card."""
    border_style = f"border-top: 2px solid {accent};" if accent else ""
    sub_html = f'<div class="soc-card-sub">{html.escape(subtitle)}</div>' if subtitle else ""
    st.markdown(
        f"""
        <div class="soc-card" style="{border_style}">
            <div class="soc-card-label">{html.escape(str(label))}</div>
            <div class="soc-card-value">{html.escape(str(value))}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_mode_banner(state: DashboardState) -> None:
    """Render prominent top banner showing DEMO vs LIVE mode, ML status, and passive-only flag."""
    if state.mode is DashboardMode.DEMO:
        banner_cls = "soc-banner-demo"
        mode_badge = badge_html("DEMO MODE — DETERMINISTIC FIXTURES", "amber")
        detail = "Displaying M1 synthetic fixtures. Switch to LIVE MODE in the sidebar to inspect pipeline outputs."
        capture_badge = ""
    elif state.is_live_ready:
        banner_cls = "soc-banner-live"
        mode_badge = badge_html("LIVE MODE — PIPELINE ACTIVE", "green")
        detail = "Displaying bounded real-time outputs from NetSentinelPipeline."
        cap_tone = {
            "running": "green",
            "starting": "blue",
            "stopping": "amber",
            "stopped": "slate",
            "error": "red",
        }.get(state.capture_state, "slate")
        iface_suffix = f" ({state.active_interface})" if state.active_interface else ""
        capture_badge = " " + badge_html(f"CAPTURE: {state.capture_state.upper()}{iface_suffix}", cap_tone)
    else:
        banner_cls = "soc-banner-error"
        mode_badge = badge_html("LIVE MODE — UNAVAILABLE", "red")
        detail = state.live_error or "Live pipeline is not initialized."
        capture_badge = " " + badge_html(f"CAPTURE: {state.capture_state.upper()}", "red")

    ml_badge = (
        badge_html("ML: AVAILABLE", "green")
        if (state.snapshot and state.snapshot.ml_available)
        else badge_html("ML: UNAVAILABLE / BASELINE-ONLY", "amber")
    )
    passive_badge = badge_html("PASSIVE ADVISORY ONLY", "blue")
    refreshed = html.escape(format_utc(state.last_refreshed_utc))

    st.markdown(
        f"""
        <div class="soc-banner {banner_cls}">
            <div>
                {mode_badge}{capture_badge} {ml_badge} {passive_badge}
                <div class="soc-card-sub" style="margin-top:0.35rem;">{html.escape(detail)}</div>
            </div>
            <div class="soc-card-sub soc-mono">Last refreshed: {refreshed}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_live_unavailable_error(error_msg: str) -> None:
    """Render explicit error state when LIVE mode fails (no silent demo substitution)."""
    st.error(
        f"**Live Pipeline Unavailable** — {error_msg}\n\n"
        "NetSentinel AI will not substitute demo data in LIVE MODE. "
        "Verify model bundle / collector configuration or switch explicitly to DEMO MODE."
    )


def render_empty_state(title: str, message: str) -> None:
    """Render graceful empty state box."""
    st.markdown(
        f"""
        <div class="soc-empty">
            <div class="soc-empty-title">{html.escape(title)}</div>
            <div>{html.escape(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_airr_panel(record: AIRRCompatibilityRecord) -> None:
    """Render read-only AIRR compatibility attachment block for incident details."""
    st.markdown("#### AIRR Compatibility (Future Milestone — Passive Only)")
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.caption("Recommended Response")
        st.code(record.recommended_response, language=None)
    with c2:
        st.caption("Approval Status")
        st.code(record.approval_status, language=None)
    with c3:
        st.caption("Execution Status")
        st.code(record.action_execution_status, language=None)
    with c4:
        st.caption("Recovery Verification")
        st.code(record.recovery_verification, language=None)

    if record.action_history:
        st.json(record.action_history)
    else:
        st.caption("Action History: No automated actions executed (passive advisory mode).")
    st.info(record.notes)
