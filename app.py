"""AgentShield AI — application entry point.

Routing uses ``st.navigation`` with an explicit page registry (``app_pages/``),
which keeps the URL paths stable and avoids the legacy ``pages/`` auto-discovery
behaviour. Each page module renders content only; layout, config and the shared
sidebar live here.
"""

from __future__ import annotations

import streamlit as st

from database import db
from modules import demo_data, llm
from modules.config import APP_NAME, APP_TAGLINE, APP_VERSION
from ui.theme import apply_theme

st.set_page_config(
    page_title=f"{APP_NAME} — AI security & governance",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Idempotent: creates tables on first run, no-ops afterwards.
db.init_db()

PAGES = [
    st.Page(
        "app_pages/1_Dashboard.py",
        title="Dashboard",
        icon=":material/space_dashboard:",
        default=True,
        url_path="dashboard",
    ),
    st.Page(
        "app_pages/2_Security_Scanner.py",
        title="Security Scanner",
        icon=":material/security:",
        url_path="scanner",
    ),
    st.Page(
        "app_pages/3_Prompt_Analyzer.py",
        title="Prompt Analyzer",
        icon=":material/psychology_alt:",
        url_path="prompts",
    ),
    st.Page(
        "app_pages/4_Agent_Monitoring.py",
        title="Agent Monitoring",
        icon=":material/monitoring:",
        url_path="monitoring",
    ),
    st.Page(
        "app_pages/5_AI_Assistant.py",
        title="AI Assistant",
        icon=":material/support_agent:",
        url_path="assistant",
    ),
    st.Page(
        "app_pages/6_Reports.py",
        title="Reports",
        icon=":material/description:",
        url_path="reports",
    ),
]

with st.sidebar:
    st.markdown(f"#### {APP_NAME}")
    st.caption(APP_TAGLINE)

page = st.navigation(PAGES, position="sidebar", expanded=True)

with st.sidebar:
    st.divider()

    stats = db.dashboard_stats()
    config = llm.load_llm_config(llm.load_secrets())
    provider_label = f"{config.provider} · {config.model}" if config.configured else "offline knowledge base"

    with st.container(horizontal=True, gap="small"):
        st.badge(f"{stats['scan_count']} scans", color="blue")
        st.badge(f"{stats['total_findings']} findings", color="orange" if stats["total_findings"] else "gray")

    st.caption(f"AI provider: {provider_label}")
    st.caption(f"Database: `{db.db_path().name}` · {db.health()['size_kb']} KB")

    with st.expander("Workspace data", icon=":material/database:"):
        if st.button(
            "Load demo workspace",
            icon=":material/auto_awesome:",
            width="stretch",
            help="Seeds three sample agent configurations, three prompt analyses and 14 days of telemetry.",
        ):
            summary = demo_data.seed_demo_data(clear_first=True)
            st.toast(
                f"Seeded {summary['scans']} scans, {summary['prompts']} prompts, "
                f"{summary['events']} events",
                icon=":material/check_circle:",
            )
            st.rerun()

        confirm_clear = st.checkbox("I understand this deletes local data", value=False)
        if st.button(
            "Clear all data",
            icon=":material/delete_sweep:",
            width="stretch",
            disabled=not confirm_clear,
        ):
            db.clear_database()
            st.session_state.pop("chat_history", None)
            st.toast("Local database cleared", icon=":material/check_circle:")
            st.rerun()

    st.caption(f"v{APP_VERSION} · static analysis only")

apply_theme()
page.run()
