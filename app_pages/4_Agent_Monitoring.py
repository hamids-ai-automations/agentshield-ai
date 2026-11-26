"""Agent Monitoring — runtime telemetry: usage, spend, latency and failures."""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from database import db
from modules import demo_data
from modules.models import TelemetryEvent
from ui.components import empty_state, footer, metric_strip, notice, page_header
from ui.theme import altair_config

EVENT_TYPES = ("completion", "tool_call", "retrieval", "guardrail_block")

page_header(
    "Agent monitoring",
    "Every run is a row: which agent, which model, how many tokens, how long it took and "
    "whether it failed. This is the evidence layer behind the governance claims.",
    badges=[("Telemetry", "blue"), ("Local SQLite", "gray")],
)

events = db.list_telemetry(limit=1000)

if not events:
    empty_state(
        "No telemetry yet",
        "Record runs individually below, or generate a two-week synthetic stream to explore the "
        "charts. Synthetic events are clearly labelled in the database.",
        icon=":material/monitoring:",
    )
    if st.button("Generate demo telemetry", icon=":material/auto_awesome:", type="primary"):
        inserted = db.bulk_add_telemetry(demo_data.demo_telemetry())
        st.toast(f"Inserted {inserted} events", icon=":material/check_circle:")
        st.rerun()
    with st.expander("Record a single run", icon=":material/add:"):
        with st.form("manual_event"):
            col1, col2, col3 = st.columns(3)
            agent_name = col1.text_input("Agent", value="doc-analyst")
            model = col2.text_input("Model", value="gpt-4.1-2025-04-14")
            event_type = col3.selectbox("Event type", EVENT_TYPES)
            col4, col5, col6 = st.columns(3)
            tokens_in = col4.number_input("Input tokens", min_value=0, value=1200, step=100)
            tokens_out = col5.number_input("Output tokens", min_value=0, value=400, step=50)
            latency = col6.number_input("Latency (ms)", min_value=1, value=1800, step=100)
            status = st.radio("Outcome", ["success", "error"], horizontal=True)
            if st.form_submit_button("Record run", type="primary"):
                db.add_telemetry(
                    TelemetryEvent(
                        occurred_at=pd.Timestamp.now().isoformat(timespec="seconds"),
                        agent_name=agent_name,
                        model=model,
                        event_type=event_type,
                        tokens_in=int(tokens_in),
                        tokens_out=int(tokens_out),
                        latency_ms=int(latency),
                        status=status,
                    )
                )
                st.toast("Run recorded", icon=":material/check_circle:")
                st.rerun()
    footer()
    st.stop()


frame = pd.DataFrame(events)
frame["occurred_at"] = pd.to_datetime(frame["occurred_at"])
frame["tokens"] = frame["tokens_in"] + frame["tokens_out"]
frame["failed"] = frame["status"].eq("error")

bounds = (frame["occurred_at"].min().date(), frame["occurred_at"].max().date())

with st.container(border=True):
    filter_row = st.container(horizontal=True, gap="medium", vertical_alignment="bottom")
    with filter_row:
        window = st.selectbox(
            "Period",
            options=[7, 14, 30, 90],
            index=1,
            format_func=lambda days: f"Last {days} days",
            width=160,
        )
        agents = st.multiselect("Agents", options=sorted(frame["agent_name"].unique()), default=[], placeholder="All agents", width=260)
        models = st.multiselect("Models", options=sorted(frame["model"].unique()), default=[], placeholder="All models", width=260)
        types = st.multiselect("Event types", options=sorted(frame["event_type"].unique()), default=[], placeholder="All types", width=240)
        only_failures = st.toggle("Failures only", value=False)

cutoff = pd.Timestamp.now() - pd.Timedelta(days=window)
filtered = frame[frame["occurred_at"] >= cutoff]
if agents:
    filtered = filtered[filtered["agent_name"].isin(agents)]
if models:
    filtered = filtered[filtered["model"].isin(models)]
if types:
    filtered = filtered[filtered["event_type"].isin(types)]
if only_failures:
    filtered = filtered[filtered["failed"]]

if filtered.empty:
    notice("No events match these filters.", kind="info")
    footer()
    st.stop()

error_rate = filtered["failed"].mean() * 100
p95_latency = filtered["latency_ms"].quantile(0.95)
per_run = filtered["tokens"].mean()

metric_strip(
    [
        {"label": "Runs", "value": f"{len(filtered):,}", "help": "Rows in the selected window."},
        {"label": "Tokens", "value": f"{filtered['tokens'].sum():,}", "help": "Input + output tokens."},
        {"label": "Spend", "value": f"${filtered['cost_usd'].sum():,.2f}"},
        {"label": "Error rate", "value": f"{error_rate:.1f}%", "help": "Runs ending in error or a guardrail block."},
        {"label": "p95 latency", "value": f"{p95_latency:,.0f} ms", "help": "95th percentile wall-clock time."},
        {"label": "Avg tokens/run", "value": f"{per_run:,.0f}"},
    ]
)

st.write("")

left, right = st.columns([1.35, 1], gap="large")

with left:
    st.subheader("Volume and spend")
    daily = (
        filtered.assign(day=filtered["occurred_at"].dt.floor("D"))
        .groupby("day", as_index=False)
        .agg(tokens=("tokens", "sum"), runs=("tokens", "size"), spend=("cost_usd", "sum"))
    )
    area = (
        alt.Chart(daily)
        .mark_area(opacity=0.55, line={"strokeWidth": 2}, color="#0EA5E9")
        .encode(
            x=alt.X("day:T", title=None),
            y=alt.Y("tokens:Q", title="Tokens"),
            tooltip=[
                alt.Tooltip("day:T", title="Day", format="%Y-%m-%d"),
                alt.Tooltip("tokens:Q", title="Tokens", format=","),
                alt.Tooltip("runs:Q", title="Runs"),
                alt.Tooltip("spend:Q", title="Spend", format="$,.2f"),
            ],
        )
        .properties(height=240)
        .configure(**altair_config())
    )
    st.altair_chart(area, width="stretch")

with right:
    st.subheader("Failures by agent")
    by_agent = (
        filtered.groupby("agent_name", as_index=False)
        .agg(runs=("failed", "size"), failures=("failed", "sum"), p95=("latency_ms", lambda s: s.quantile(0.95)))
    )
    by_agent["error_rate"] = by_agent["failures"] / by_agent["runs"] * 100
    bars = (
        alt.Chart(by_agent)
        .mark_bar(cornerRadiusEnd=4)
        .encode(
            x=alt.X("error_rate:Q", title="Error rate (%)"),
            y=alt.Y("agent_name:N", sort="-x", title=None),
            color=alt.condition(
                alt.datum.error_rate > 10,
                alt.value("#EF4444"),
                alt.value("#F59E0B"),
            ),
            tooltip=[
                alt.Tooltip("agent_name:N", title="Agent"),
                alt.Tooltip("runs:Q", title="Runs"),
                alt.Tooltip("failures:Q", title="Failures"),
                alt.Tooltip("error_rate:Q", title="Error rate %", format=".1f"),
                alt.Tooltip("p95:Q", title="p95 latency ms", format=",.0f"),
            ],
        )
        .properties(height=240)
        .configure(**altair_config())
    )
    st.altair_chart(bars, width="stretch")

st.write("")

latency_left, latency_right = st.columns([1, 1.35], gap="large")

with latency_left:
    st.subheader("Latency distribution")
    hist = (
        alt.Chart(filtered)
        .mark_bar(color="#8B5CF6", opacity=0.85)
        .encode(
            x=alt.X("latency_ms:Q", bin=alt.Bin(maxbins=28), title="Latency (ms)"),
            y=alt.Y("count():Q", title="Runs"),
            tooltip=[alt.Tooltip("count():Q", title="Runs")],
        )
        .properties(height=220)
        .configure(**altair_config())
    )
    st.altair_chart(hist, width="stretch")

with latency_right:
    st.subheader("Token mix by agent")
    mix = filtered.groupby("agent_name", as_index=False).agg(
        input_tokens=("tokens_in", "sum"), output_tokens=("tokens_out", "sum")
    )
    melted = mix.melt(id_vars="agent_name", var_name="kind", value_name="tokens")
    stacked = (
        alt.Chart(melted)
        .mark_bar(cornerRadiusEnd=3)
        .encode(
            x=alt.X("tokens:Q", title="Tokens", stack="zero"),
            y=alt.Y("agent_name:N", title=None),
            color=alt.Color(
                "kind:N",
                scale=alt.Scale(
                    domain=["input_tokens", "output_tokens"],
                    range=["#0EA5E9", "#22C55E"],
                ),
                legend=alt.Legend(title=None, orient="bottom"),
            ),
            tooltip=[
                alt.Tooltip("agent_name:N", title="Agent"),
                alt.Tooltip("kind:N", title="Kind"),
                alt.Tooltip("tokens:Q", title="Tokens", format=","),
            ],
        )
        .properties(height=220)
        .configure(**altair_config())
    )
    st.altair_chart(stacked, width="stretch")

st.divider()
st.subheader("Event log")

log_columns = ["occurred_at", "agent_name", "model", "event_type", "tokens", "latency_ms", "status", "error_code"]
log = filtered.sort_values("occurred_at", ascending=False)[log_columns].rename(
    columns={
        "occurred_at": "When",
        "agent_name": "Agent",
        "model": "Model",
        "event_type": "Type",
        "tokens": "Tokens",
        "latency_ms": "Latency (ms)",
        "status": "Status",
        "error_code": "Error",
    }
)
st.dataframe(
    log,
    hide_index=True,
    width="stretch",
    height=340,
    column_config={
        "When": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm"),
        "Tokens": st.column_config.NumberColumn(format="%d"),
        "Latency (ms)": st.column_config.NumberColumn(format="%d"),
    },
)
st.download_button(
    "Export filtered log (CSV)",
    data=log.to_csv(index=False),
    file_name="agent-telemetry.csv",
    mime="text/csv",
    icon=":material/download:",
)

with st.expander("Add a run manually", icon=":material/add:"):
    with st.form("manual_event_logged"):
        col1, col2, col3 = st.columns(3)
        agent_name = col1.text_input("Agent", value=sorted(frame["agent_name"].unique())[0])
        model = col2.text_input("Model", value=sorted(frame["model"].unique())[0])
        event_type = col3.selectbox("Event type", EVENT_TYPES)
        col4, col5, col6 = st.columns(3)
        tokens_in = col4.number_input("Input tokens", min_value=0, value=1200, step=100)
        tokens_out = col5.number_input("Output tokens", min_value=0, value=400, step=50)
        latency = col6.number_input("Latency (ms)", min_value=1, value=1800, step=100)
        status = st.radio("Outcome", ["success", "error"], horizontal=True)
        if st.form_submit_button("Record run", type="primary"):
            db.add_telemetry(
                TelemetryEvent(
                    occurred_at=pd.Timestamp.now().isoformat(timespec="seconds"),
                    agent_name=agent_name,
                    model=model,
                    event_type=event_type,
                    tokens_in=int(tokens_in),
                    tokens_out=int(tokens_out),
                    latency_ms=int(latency),
                    status=status,
                )
            )
            st.toast("Run recorded", icon=":material/check_circle:")
            st.rerun()

footer()
