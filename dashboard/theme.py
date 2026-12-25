"""Dark SOC theme CSS and status color tokens for NetSentinel AI 2.0."""

from __future__ import annotations

import streamlit as st

SOC_COLORS = {
    "bg_primary": "#0B1120",
    "bg_secondary": "#111827",
    "bg_card": "#162033",
    "border": "#1E293B",
    "text_primary": "#F8FAFC",
    "text_secondary": "#CBD5E1",
    "text_muted": "#94A3B8",
    "red": "#EF4444",
    "amber": "#F59E0B",
    "green": "#10B981",
    "blue": "#3B82F6",
    "slate": "#64748B",
}


def inject_soc_theme() -> None:
    """Inject restrained dark SOC styling into the Streamlit app."""
    st.markdown(
        """
        <style>
        /* Core canvas & sidebar */
        .stApp {
            background-color: #0B1120;
            color: #F8FAFC;
        }
        section[data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1E293B;
        }
        header[data-testid="stHeader"] {
            background-color: #0B1120;
            border-bottom: 1px solid #1E293B;
        }

        /* Typography */
        h1, h2, h3, h4 {
            color: #F8FAFC;
            letter-spacing: -0.01em;
        }
        .soc-mono {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.85rem;
        }

        /* Metric & section cards */
        .soc-card {
            background-color: #162033;
            border: 1px solid #1E293B;
            border-radius: 6px;
            padding: 0.9rem 1.05rem;
            margin-bottom: 0.6rem;
        }
        .soc-card-label {
            color: #94A3B8;
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            margin-bottom: 0.25rem;
        }
        .soc-card-value {
            color: #F8FAFC;
            font-size: 1.55rem;
            font-weight: 600;
            line-height: 1.2;
        }
        .soc-card-sub {
            color: #94A3B8;
            font-size: 0.78rem;
            margin-top: 0.25rem;
        }

        /* Mode banner */
        .soc-banner {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            padding: 0.65rem 1rem;
            border-radius: 6px;
            border: 1px solid #1E293B;
            margin-bottom: 1rem;
            background-color: #111827;
        }
        .soc-banner-demo {
            border-left: 4px solid #F59E0B;
        }
        .soc-banner-live {
            border-left: 4px solid #10B981;
        }
        .soc-banner-error {
            border-left: 4px solid #EF4444;
        }

        /* Badges */
        .soc-badge {
            display: inline-block;
            padding: 0.16rem 0.5rem;
            border-radius: 4px;
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.03em;
            border: 1px solid transparent;
            white-space: nowrap;
        }
        .soc-badge-red {
            background-color: rgba(239, 68, 68, 0.14);
            color: #FCA5A5;
            border-color: rgba(239, 68, 68, 0.35);
        }
        .soc-badge-amber {
            background-color: rgba(245, 158, 11, 0.14);
            color: #FCD34D;
            border-color: rgba(245, 158, 11, 0.35);
        }
        .soc-badge-green {
            background-color: rgba(16, 185, 129, 0.14);
            color: #6EE7B7;
            border-color: rgba(16, 185, 129, 0.35);
        }
        .soc-badge-blue {
            background-color: rgba(59, 130, 246, 0.14);
            color: #93C5FD;
            border-color: rgba(59, 130, 246, 0.35);
        }
        .soc-badge-slate {
            background-color: rgba(100, 116, 139, 0.18);
            color: #CBD5E1;
            border-color: rgba(100, 116, 139, 0.35);
        }

        /* Empty state */
        .soc-empty {
            background-color: #111827;
            border: 1px dashed #334155;
            border-radius: 6px;
            padding: 1.5rem;
            text-align: center;
            color: #94A3B8;
            margin: 0.75rem 0;
        }
        .soc-empty-title {
            color: #E2E8F0;
            font-weight: 600;
            margin-bottom: 0.25rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
