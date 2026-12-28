"""Live Network Monitor page: bounded recent flows with protocol/device/severity/verdict filters."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.components import (
    format_utc,
    render_empty_state,
    render_live_unavailable_error,
    render_metric_card,
)
from dashboard.models import DashboardMode, DashboardState
from dashboard.service import filter_activity_events
from dashboard.theme import SOC_COLORS


def render_live_monitor_page(state: DashboardState) -> None:
    """Render bounded live/recent network flow monitor with filters."""
    st.subheader("Live Network Monitor")

    if state.mode is DashboardMode.LIVE and not state.is_live_ready:
        render_live_unavailable_error(state.live_error or "Pipeline unavailable.")
        return

    if state.mode is DashboardMode.LIVE:
        if state.capture_state == "error" and state.capture_error:
            st.error(f"**Live Capture Error** — {state.capture_error}")
        cm = state.collector_metrics
        dep_mode = str(cm.get("deployment_mode") or "endpoint")
        topo = str(cm.get("capture_topology") or "local_nic")
        promisc = bool(cm.get("promiscuous", False))
        if dep_mode == "network_sensor":
            st.info(
                f"**Network Sensor NIDS Mode** (`topology={topo}`, `promiscuous={promisc}`): "
                "Designed for SPAN/mirror port or inline network TAP capture. Standard non-SPAN client NICs observe only host-visible traffic."
            )
        else:
            st.caption(
                f"**Endpoint NIDS Mode** (`topology={topo}`, `promiscuous={promisc}`): "
                "Passively monitors traffic visible on the selected local host NIC (ordinary client Wi-Fi cannot observe other stations' unicast LAN traffic without monitor/SPAN)."
            )
        if cm.get("rsc_coalescing_detected"):
            st.warning(
                f"**NIC Segment Coalescing Observed** — {int(cm.get('rsc_coalesced_packets', 0))} captured packet(s) exceeded 1514 bytes "
                f"(L3 IP lengths reflecting Windows RSC / LRO coalescing). Feature engineering and OOD/uncalibrated guards handle this safely without active probing."
            )
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            cap_accent = SOC_COLORS["green"] if state.capture_state == "running" else (
                SOC_COLORS["red"] if state.capture_state == "error" else SOC_COLORS["amber"]
            )
            render_metric_card(
                "Capture State",
                state.capture_state.upper(),
                f"Interface: {state.active_interface or 'auto'}",
                accent=cap_accent,
            )
        with c2:
            render_metric_card(
                "Packets Captured",
                int(cm.get("packets_captured", 0)),
                f"Processed: {int(cm.get('packets_processed', 0))} · Dropped: {int(cm.get('packets_dropped_queue_full', 0))}",
                accent=SOC_COLORS["blue"],
            )
        with c3:
            render_metric_card(
                "Active Flows",
                int(cm.get("active_flows", 0)),
                f"Emitted: {int(cm.get('flows_emitted', 0))}",
                accent=SOC_COLORS["blue"],
            )
        with c4:
            errs = int(cm.get("capture_errors", 0))
            render_metric_card(
                "Capture Errors",
                errs,
                "Passive collector diagnostics",
                accent=SOC_COLORS["red"] if errs > 0 else SOC_COLORS["green"],
            )

    snapshot = state.snapshot
    if snapshot is None:
        render_empty_state("No Telemetry", "No snapshot available.")
        return

    events = snapshot.recent_activity
    if not events:
        render_empty_state("No Network Flows", "No recent flows captured in the bounded activity buffer.")
        return

    # Filter controls
    protocols = ["ALL"] + sorted({e.protocol for e in events})
    devices = ["ALL"] + sorted({(e.device_id or e.host_scope) for e in events})
    severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    verdicts = ["ALL", "MALICIOUS", "UNCERTAIN_REVIEW", "UNUSUAL_BEHAVIOUR", "UNKNOWN_OOD", "NORMAL"]

    f1, f2, f3, f4, f5 = st.columns([1, 1.3, 1, 1.2, 1.5])
    with f1:
        sel_proto = st.selectbox("Protocol", protocols, key="lm_proto")
    with f2:
        sel_dev = st.selectbox("Device / Scope", devices, key="lm_dev")
    with f3:
        sel_sev = st.selectbox("Severity", severities, key="lm_sev")
    with f4:
        sel_verdict = st.selectbox("Verdict", verdicts, key="lm_verdict")
    with f5:
        search_q = st.text_input("Search IP / Port / Flow ID", key="lm_search")

    filtered = filter_activity_events(
        events,
        protocol=sel_proto,
        device=sel_dev,
        severity=sel_sev,
        verdict=sel_verdict,
        search=search_q,
    )

    k1, k2, k3 = st.columns(3)
    with k1:
        render_metric_card("Buffered Flows", len(events), "Bounded ring buffer", accent=SOC_COLORS["blue"])
    with k2:
        render_metric_card("Matching Flows", len(filtered), "After active filters", accent=SOC_COLORS["green"])
    with k3:
        flagged = sum(1 for e in filtered if e.verdict.value != "NORMAL")
        render_metric_card(
            "Flagged in View",
            flagged,
            "Non-NORMAL verdicts",
            accent=SOC_COLORS["amber"] if flagged else SOC_COLORS["green"],
        )

    if not filtered:
        render_empty_state("No Matching Flows", "Adjust your protocol, device, severity, or verdict filters.")
        return

    rows = [
        {
            "Timestamp (UTC)": format_utc(e.timestamp_utc),
            "Source": f"{e.src_ip}:{e.src_port}",
            "Destination": f"{e.dst_ip}:{e.dst_port}",
            "Protocol": e.protocol,
            "Device": e.device_id or e.host_scope,
            "Identity Provenance": f"{e.identity_source} ({e.identity_status})",
            "MAC": e.verified_mac or e.src_mac or "—",
            "Packets": e.total_packets,
            "Bytes": e.total_bytes,
            "Duration (ms)": round(e.flow_duration_ms, 2),
            "Verdict": e.verdict.value,
            "Severity": e.severity.value,
            "ML": "Yes" if e.ml_available else "Baseline-Only",
        }
        for e in filtered
    ]
    df = pd.DataFrame(rows)
    st.dataframe(df, use_container_width=True, hide_index=True)
