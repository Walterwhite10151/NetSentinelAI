"""Main Streamlit application entrypoint for NetSentinel AI 2.0 Dashboard."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dashboard.components import render_mode_banner
from dashboard.models import DashboardMode
from dashboard.pages.device_behaviour import render_device_behaviour_page
from dashboard.pages.incident_history import render_incident_history_page
from dashboard.pages.live_monitor import render_live_monitor_page
from dashboard.pages.model_insights import render_model_insights_page
from dashboard.pages.overview import render_overview_page
from dashboard.pages.threat_detection import render_threat_detection_page
from dashboard.service import DashboardDataService
from dashboard.theme import inject_soc_theme

PAGES = (
    "Overview",
    "Live Network Monitor",
    "Device Behaviour",
    "Threat Detection",
    "Incident History",
    "Model Insights",
)


def _get_service() -> DashboardDataService:
    if "dashboard_service" not in st.session_state:
        env_mode_str = os.environ.get("NETSENTINEL_MODE", "DEMO").strip().upper()
        init_mode = DashboardMode.LIVE if env_mode_str == "LIVE" else DashboardMode.DEMO
        auto_cap = os.environ.get("NETSENTINEL_AUTO_CAPTURE", "0").strip() in ("1", "true", "yes")
        st.session_state["dashboard_service"] = DashboardDataService(
            mode=init_mode,
            auto_start_capture=auto_cap,
        )
    return st.session_state["dashboard_service"]


def main() -> None:
    st.set_page_config(
        page_title="NetSentinel AI 2.0 — SOC Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_soc_theme()

    service = _get_service()

    with st.sidebar:
        st.title("NetSentinel AI 2.0")
        st.caption("Passive Network Intrusion Detection SOC")
        st.divider()

        mode_choice = st.radio(
            "Data Mode",
            options=[DashboardMode.DEMO.value, DashboardMode.LIVE.value],
            index=0 if service.mode is DashboardMode.DEMO else 1,
            help="DEMO uses deterministic M1 fixtures. LIVE connects to NetSentinelPipeline.",
        )
        selected_mode = DashboardMode(mode_choice)
        if selected_mode is not service.mode:
            service.set_mode(selected_mode)

        if selected_mode is DashboardMode.LIVE:
            discovered = service.list_available_interfaces()
            iface_options = ["Auto-select"] + [info.name for info in discovered]
            current_iface = service.selected_interface or "Auto-select"
            iface_idx = iface_options.index(current_iface) if current_iface in iface_options else 0
            chosen_iface = st.selectbox(
                "Capture Interface",
                options=iface_options,
                index=iface_idx,
                key="live_iface_select",
                help="Passive capture interface (read-only sniffing; no probing or injection).",
            )
            target_iface = None if chosen_iface == "Auto-select" else chosen_iface
            service.set_interface(target_iface)

            c_start, c_stop = st.columns(2)
            with c_start:
                if st.button("Start Capture", use_container_width=True):
                    service.start_live_capture(interface=target_iface)
            with c_stop:
                if st.button("Stop Capture", use_container_width=True):
                    service.stop_live_capture()

            if st.button("Retry Pipeline Init", use_container_width=True):
                service.retry_live_initialization()

            if st.button("Acknowledge Degraded Warning", use_container_width=True):
                service.acknowledge_degraded_monitoring()

            st.divider()
            st.caption("ML Bundle Profile (Explicit & Auditable)")
            root_input = st.text_input(
                "Models Directory",
                value=service.selected_models_root or "",
                placeholder="models/v2 (relative or custom directory)",
                key="live_models_root",
            )
            service.set_models_root(root_input)
            profile_opts = service.list_available_model_profiles()
            opt_ids = [o.profile_id for o in profile_opts]
            opt_labels = {o.profile_id: o.label for o in profile_opts}
            cur_prof = service.selected_model_profile or "auto"
            prof_idx = opt_ids.index(cur_prof) if cur_prof in opt_ids else 0
            chosen_prof = st.selectbox(
                "Model Profile",
                options=opt_ids,
                index=prof_idx,
                format_func=lambda pid: opt_labels.get(pid, pid),
                key="live_model_profile_select",
                help="Select candidate_003, candidate_004, candidate_005, Auto-discover, or Baseline-only.",
            )
            if chosen_prof != (service.selected_model_profile or "auto"):
                service.set_model_profile(chosen_prof, reload_pipeline=True)

            st.divider()
            st.caption("Deployment Architecture (Endpoint vs Sensor)")
            dep_opts = ["endpoint", "network_sensor"]
            dep_idx = dep_opts.index(service.deployment_mode) if service.deployment_mode in dep_opts else 0
            chosen_dep = st.selectbox(
                "Deployment Mode",
                options=dep_opts,
                index=dep_idx,
                format_func=lambda m: "Endpoint NIDS (Local Host)" if m == "endpoint" else "Network Sensor (SPAN / TAP)",
                key="live_deployment_mode",
            )
            topo_opts = ["local_nic", "span_mirror", "network_tap"]
            topo_idx = topo_opts.index(service.capture_topology) if service.capture_topology in topo_opts else 0
            chosen_topo = st.selectbox(
                "Capture Topology",
                options=topo_opts,
                index=topo_idx,
                key="live_capture_topology",
            )
            chosen_promisc = st.checkbox(
                "Promiscuous Capture",
                value=service.promiscuous,
                key="live_promiscuous",
                help="Required for SPAN/mirror/TAP network sensor capture; subject to OS & NIC driver support.",
            )
            if (
                chosen_dep != service.deployment_mode
                or chosen_topo != service.capture_topology
                or chosen_promisc != service.promiscuous
            ):
                service.set_deployment_mode(
                    chosen_dep,  # type: ignore[arg-type]
                    capture_topology=chosen_topo,
                    promiscuous=chosen_promisc,
                    reload_pipeline=True,
                )

        if st.button("Refresh Telemetry", use_container_width=True):
            st.rerun()

        st.divider()
        selected_page = st.radio("Navigation", options=PAGES, key="nav_page")

        st.divider()
        st.caption("Passive Advisory Mode: No automatic firewall or network blocking.")

    state = service.get_state()
    render_mode_banner(state)

    for warn in state.warnings:
        st.warning(warn)

    if selected_page == "Overview":
        render_overview_page(state)
    elif selected_page == "Live Network Monitor":
        render_live_monitor_page(state)
    elif selected_page == "Device Behaviour":
        render_device_behaviour_page(state)
    elif selected_page == "Threat Detection":
        render_threat_detection_page(state)
    elif selected_page == "Incident History":
        render_incident_history_page(state)
    elif selected_page == "Model Insights":
        render_model_insights_page(state, bundle_metadata=service.get_model_metadata())


if __name__ == "__main__":
    main()
