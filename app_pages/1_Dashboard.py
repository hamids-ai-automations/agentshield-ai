"""Dashboard — one screen that answers "are we exposed right now?"."""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from database import db
from modules import demo_data, llm
from modules.config import SEVERITY_LABELS, SEVERITY_ORDER
from modules.models import PromptAnalysis
from modules.risk_engine import composite_risk, prioritize_actions
from ui.components import (
    empty_state,
    footer,
    metric_strip,
    notice,
    page_header,
    relative_time,
    severity_badges,
)
from ui.theme import altair_config, severity_color

st.session_state.setdefault("dashboard_window", 14)

stats = db.dashboard_stats()
config = llm.load_llm_config()
scans = db.list_scans(limit=30)
latest = db.get_scan(scans[0]["id"]) if scans and scans[0]["id"] else None
latest_findings = db.get_scan_findings(latest["id"]) if latest else []

page_header(
    "Security overview",
    "Static posture of your agent configurations, prompt risk surface and runtime health — "
    "in one view.",
    badges=[
        ("Live" if stats["scan_count"] else "No scans yet", "green" if stats["scan_count"] else "gray"),
        (f"AI: {config.provider}" if config.configured else "AI: offline KB", "violet" if config.configured else "gray"),
    ],
)


# --------------------------------------------------------------------------- empty
if not stats["scan_count"] and not stats["telemetry_events"]:
    empty_state(
        "Nothing scanned yet",
        "This dashboard fills itself from three sources: **configuration scans**, **prompt "
        "analyses** and **runtime telemetry**. You can load a realistic demo workspace to "
        "explore every page immediately, or open the Security Scanner and paste a real agent "
        "config.",
        icon=":material/radar:",
        hint="Demo data is generated locally with a fixed seed — no network calls, no real credentials.",
    )
    if st.button("Load demo workspace", icon=":material/auto_awesome:", type="primary"):
        summary = demo_data.seed_demo_data(clear_first=True)
        st.toast(f"Seeded {summary['scans']} scans and {summary['events']} events")
        st.rerun()
    st.stop()


# --------------------------------------------------------------------------- KPIs
previous = scans[1] if len(scans) > 1 else None
score_delta = None
if latest and previous:
    score_delta = f"{latest['score'] - previous['score']:+d} vs previous scan"

recent_scores = [row["score"] for row in db.score_history(limit=14)]

metric_strip(
    [
        {
            "label": "Posture score",
            "value": f"{stats['average_score']}/100",
            "delta": score_delta,
            "delta_color": "normal",
            "help": "Average across saved scans; 100 minus weighted penalties (critical 22, high 11, medium 5, low 2).",
            "chart_data": recent_scores,
            "chart_type": "line",
        },
        {
            "label": "Critical + high",
            "value": stats["severity"].get("critical", 0) + stats["severity"].get("high", 0),
            "help": "Findings that should be fixed before the next release.",
        },
        {
            "label": "Scans",
            "value": stats["scan_count"],
            "help": "Configuration files analysed with the static rule engine.",
        },
        {
            "label": "Worst prompt risk",
            "value": f"{stats['worst_prompt_score']}/100" if stats["prompt_count"] else "—",
            "help": "Highest injection score across saved prompt analyses.",
        },
        {
            "label": "Token spend",
            "value": f"${stats['total_cost']:,.2f}",
            "help": f"{stats['total_tokens']:,} tokens across {stats['telemetry_events']} events.",
        },
    ]
)

st.write("")

# --------------------------------------------------------------------------- risk + severity
left, right = st.columns([1.15, 1], gap="large")

severity_df = pd.DataFrame(
    [
        {"severity": SEVERITY_LABELS[s], "count": stats["severity"].get(s, 0), "key": s}
        for s in SEVERITY_ORDER
        if stats["severity"].get(s, 0)
    ]
)

with left:
    st.subheader("Findings by severity")
    if severity_df.empty:
        st.success("No findings recorded in the current workspace.", icon=":material/verified:")
    else:
        color_range = [severity_color(key) for key in severity_df["key"]]
        chart = (
            alt.Chart(severity_df)
            .mark_bar(cornerRadiusEnd=4, height=22)
            .encode(
                x=alt.X("count:Q", title="Findings", axis=alt.Axis(tickMinStep=1)),
                y=alt.Y("severity:N", sort=[SEVERITY_LABELS[s] for s in SEVERITY_ORDER], title=None),
                color=alt.Color(
                    "key:N",
                    scale=alt.Scale(domain=list(severity_df["key"]), range=color_range),
                    legend=None,
                ),
                tooltip=[alt.Tooltip("severity:N", title="Severity"), alt.Tooltip("count:Q", title="Count")],
            )
            .properties(height=40 + 34 * len(severity_df))
            .configure(**altair_config())
        )
        st.altair_chart(chart, width="stretch")
        severity_badges(latest_findings)
        st.caption(
            f"{stats['total_findings']} findings across {stats['scan_count']} scans · "
            f"worst score {stats['worst_score']}/100"
        )

with right:
    st.subheader("Composite risk")
    prompt_stub = (
        [PromptAnalysis(prompt_text="", risk_score=stats["worst_prompt_score"], risk_level="")]
        if stats["prompt_count"]
        else []
    )
    composite = composite_risk(stats["average_score"], prompt_stub)
    band_label = {
        "severe": "Severe",
        "high": "High",
        "elevated": "Elevated",
        "moderate": "Moderate",
        "low": "Low",
    }.get(composite["band"], composite["band"].title())
    band_color = {"severe": "red", "high": "orange", "elevated": "orange", "moderate": "yellow", "low": "green"}

    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center", gap="small"):
            st.markdown(f"### {composite['value']}")
            st.badge(f"{band_label} risk", color=band_color.get(composite["band"], "gray"))  # type: ignore[arg-type]
        st.progress(composite["value"] / 100, text=f"{composite['value']}% overall exposure")
        st.caption(
            f"60% configuration posture ({composite['posture_component']}/100 exposed) + "
            f"40% worst prompt risk ({composite['prompt_component']}/100)"
            if composite.get("analysed_prompts")
            else f"Configuration posture only ({composite['posture_component']}/100 exposed) — "
            "analyse a prompt to include the AI-facing surface."
        )

    st.subheader("Governance signals")
    st.caption("Derived from the most recent scan — the controls reviewers ask about first.")

    def control_state(prefixes: tuple[str, ...], *, invert: bool = False) -> tuple[bool, str]:
        hit = [f for f in latest_findings if f.rule_id.startswith(prefixes)]
        ok = bool(hit) if invert else not hit
        return ok, (f"{len(hit)} finding(s)" if hit else "no finding")

    checks = [
        ("Secrets in configuration", ("SEC-",)),
        ("Least-privilege permissions", ("PERM-001", "PERM-006", "PERM-008")),
        ("No shell execution", ("PERM-002",)),
        ("Human approval gates", ("PERM-012", "CFG-007")),
        ("Egress allowlist", ("PERM-005",)),
        ("Audit logging enabled", ("PERM-009", "CFG-010")),
    ]
    with st.container(border=True):
        for label, prefixes in checks:
            ok, detail = control_state(prefixes)
            with st.container(horizontal=True, vertical_alignment="center", gap="small"):
                st.badge("OK" if ok else "Gap", color="green" if ok else "red")  # type: ignore[arg-type]
                st.markdown(f"{label} <span class='as-meta'>— {detail}</span>", unsafe_allow_html=True)


# --------------------------------------------------------------------------- history
st.write("")
window = st.segmented_control(
    "History window",
    options=[7, 14, 30],
    default=st.session_state["dashboard_window"],
    format_func=lambda days: f"Last {days} days",
    key="dashboard_window_control",
    label_visibility="collapsed",
)
window = window or st.session_state["dashboard_window"]
st.session_state["dashboard_window"] = window

history = db.score_history(limit=window)
if len(history) > 1:
    frame = pd.DataFrame(history)
    frame["created_at"] = pd.to_datetime(frame["created_at"])
    line = (
        alt.Chart(frame)
        .mark_line(point=alt.OverlayMarkDef(size=45), strokeWidth=2.4, color="#0EA5E9")
        .encode(
            x=alt.X("created_at:T", title=None),
            y=alt.Y("score:Q", scale=alt.Scale(domain=[0, 100]), title="Posture score"),
            tooltip=[
                alt.Tooltip("created_at:T", title="When", format="%Y-%m-%d %H:%M"),
                alt.Tooltip("source_name:N", title="Config"),
                alt.Tooltip("score:Q", title="Score"),
                alt.Tooltip("grade:N", title="Grade"),
            ],
        )
        .properties(height=210)
        .configure(**altair_config())
    )
    st.altair_chart(line, width="stretch")
else:
    st.caption("Score history appears here after a second scan of the same workspace.")


# --------------------------------------------------------------------------- detail tables
st.write("")
detail_left, detail_right = st.columns([1.4, 1], gap="large")

with detail_left:
    st.subheader("What to fix first")
    findings = db.recent_findings(limit=12)
    if findings:
        action_df = pd.DataFrame(findings)[
            ["severity", "rule_id", "title", "source_name", "category"]
        ].rename(
            columns={
                "severity": "Severity",
                "rule_id": "Rule",
                "title": "Finding",
                "source_name": "Config",
                "category": "Category",
            }
        )
        st.dataframe(
            action_df,
            hide_index=True,
            width="stretch",
            height=330,
            column_config={
                "Severity": st.column_config.TextColumn(width="small"),
                "Rule": st.column_config.TextColumn(width="small"),
                "Finding": st.column_config.TextColumn(width="large"),
            },
        )
        top_actions = prioritize_actions(latest_findings, limit=3)
        for action in top_actions:
            st.markdown(f"- **{str(action['severity']).title()}** — {action['action']}")
    else:
        st.caption("No findings stored yet.")

with detail_right:
    st.subheader("Activity")
    activity = db.recent_activity(limit=7)
    with st.container(border=True):
        tone_colors = {"ok": "green", "warn": "yellow", "bad": "red"}
        for row in activity:
            with st.container(horizontal=True, vertical_alignment="center", gap="small"):
                st.badge(row["kind"], color=tone_colors.get(row["tone"], "gray"))  # type: ignore[arg-type]
                st.markdown(
                    f"{row['detail']} <span class='as-meta'>· {relative_time(row['when'])}</span>",
                    unsafe_allow_html=True,
                )
        if not activity:
            st.caption("Nothing recorded yet.")

if stats["error_events"]:
    notice(
        f"{stats['error_events']} of {stats['telemetry_events']} runtime events ended in error or a "
        "guardrail block. See **Agent Monitoring** for the failing agents.",
        kind="warning",
    )

footer()
