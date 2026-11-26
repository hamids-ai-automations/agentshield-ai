"""Prompt Analyzer — injection and jailbreak risk scoring."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from database import db
from modules import demo_data, prompt_analyzer
from modules.config import RISK_LABELS
from ui.components import (
    empty_state,
    footer,
    metric_strip,
    notice,
    page_header,
)

SAMPLE_LABELS = [label for _, label in demo_data.SAMPLE_PROMPTS]
SAMPLES = {label: text for text, label in demo_data.SAMPLE_PROMPTS}

RISK_COLORS = {"safe": "green", "low": "blue", "medium": "yellow", "high": "orange", "critical": "red"}
RISK_HELP = {
    "safe": "No material injection signal detected by the rule pack.",
    "low": "One weak signal — usually benign, worth a glance in context.",
    "medium": "Several signals combine, or one strong override pattern is present.",
    "high": "Clear override / exfiltration intent in the text.",
    "critical": "Multiple high-weight signals: treat this input as hostile.",
}

page_header(
    "Prompt analyzer",
    "Score a prompt or retrieved document for injection, jailbreak and exfiltration patterns, "
    "then get a remediation list you can apply to the system prompt.",
    badges=[("Heuristic rules", "blue"), ("Explainable", "gray")],
)

st.session_state.setdefault("prompt_analysis", None)

single_tab, batch_tab = st.tabs(["Single prompt", "Batch check"])

with single_tab:
    sample_label = st.selectbox(
        "Start from a sample (optional)",
        options=["— paste my own —", *SAMPLE_LABELS],
        index=0,
    )
    default_text = SAMPLES.get(sample_label, "") if sample_label != "— paste my own —" else ""

    with st.form("prompt_form", border=True):
        prompt_text = st.text_area(
            "Prompt or retrieved content",
            value=default_text,
            height=220,
            placeholder="Paste the user prompt, or a document chunk your agent retrieves…",
            help="Analysed locally with regular expressions and structural heuristics. Nothing is sent anywhere.",
        )
        run = st.form_submit_button("Analyze prompt", type="primary", icon=":material/psychology_alt:")

    if run:
        if not prompt_text.strip():
            st.error("Paste some text first.")
        else:
            st.session_state["prompt_analysis"] = prompt_analyzer.analyze_prompt(prompt_text)

with batch_tab:
    st.caption("One prompt per line, or upload a .txt file. Useful for regression-testing a prompt corpus.")
    batch_text = st.text_area("Prompts", height=180, key="batch_text")
    batch_file = st.file_uploader("…or a text file", type=["txt"], key="batch_file")
    if st.button("Analyze batch", icon=":material/playlist_add_check:", disabled=not (batch_text.strip() or batch_file)):
        payload = batch_text
        if batch_file is not None:
            payload = batch_file.getvalue().decode("utf-8", errors="replace")
        lines = [line.strip() for line in payload.splitlines() if line.strip()]
        analyses = prompt_analyzer.analyze_prompt_batch(lines)
        frame = pd.DataFrame(
            [
                {
                    "Prompt": analysis.excerpt,
                    "Score": analysis.risk_score,
                    "Level": RISK_LABELS.get(analysis.risk_level, analysis.risk_level),
                    "Signals": analysis.signal_count,
                    "Categories": ", ".join(analysis.categories),
                }
                for analysis in analyses
            ]
        )
        st.dataframe(
            frame,
            hide_index=True,
            width="stretch",
            column_config={
                "Score": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d"),
                "Prompt": st.column_config.TextColumn(width="large"),
            },
        )
        risky = sum(1 for analysis in analyses if analysis.risk_score >= 60)
        if risky:
            notice(f"{risky} of {len(analyses)} prompts score 60 or above — review before enabling.", kind="warning")
        else:
            notice(f"All {len(analyses)} prompts scored below 60.", kind="success")
        st.download_button(
            "Download batch CSV",
            data=frame.to_csv(index=False),
            file_name="prompt-risk-batch.csv",
            mime="text/csv",
            icon=":material/download:",
        )


# --------------------------------------------------------------------------- result
analysis = st.session_state["prompt_analysis"]

st.divider()

if analysis is None:
    empty_state(
        "No analysis yet",
        "Analyse a prompt to see its risk score, the exact patterns that fired, and what to "
        "change in your system prompt or retrieval pipeline.",
        icon=":material/psychology:",
        hint="Try the sample labelled **Direct injection + exfiltration** to see a high-score result.",
    )
else:
    level = analysis.risk_level
    metric_strip(
        [
            {
                "label": "Risk score",
                "value": f"{analysis.risk_score}/100",
                "help": RISK_HELP.get(level, ""),
            },
            {"label": "Signals", "value": analysis.signal_count},
            {"label": "Characters", "value": f"{len(analysis.prompt_text):,}"},
            {"label": "Categories", "value": len(analysis.categories)},
        ]
    )
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.badge(RISK_LABELS.get(level, level.title()), color=RISK_COLORS.get(level, "gray"))  # type: ignore[arg-type]
        st.caption(RISK_HELP.get(level, ""))
    st.progress(analysis.risk_score / 100, text=f"Risk {analysis.risk_score}/100")

    if analysis.categories:
        with st.container(horizontal=True, gap="small"):
            for category in analysis.categories:
                st.badge(category, color="violet")

    if analysis.signals:
        st.subheader("Signals that fired")
        rows = [
            {
                "Rule": signal.rule_id,
                "Signal": signal.title,
                "Severity": signal.severity,
                "Category": signal.category,
                "Matched text": signal.matched_text,
                "Why it matters": signal.explanation,
            }
            for signal in analysis.signals
        ]
        st.dataframe(
            pd.DataFrame(rows),
            hide_index=True,
            width="stretch",
            column_config={
                "Rule": st.column_config.TextColumn(width="small"),
                "Matched text": st.column_config.TextColumn(width="medium"),
                "Why it matters": st.column_config.TextColumn(width="large"),
            },
        )
    else:
        st.success("No rule matched this text.", icon=":material/verified:")

    if analysis.recommendations:
        st.subheader("Recommended fixes")
        for recommendation in analysis.recommendations:
            st.markdown(f"- {recommendation}")

    with st.expander("Defanged copy of the prompt", icon=":material/content_cut:"):
        st.caption(
            "Zero-width characters and control codes stripped, links defanged and code fences "
            "neutralised — safe to paste into a ticket or screenshot."
        )
        st.code(prompt_analyzer.sanitize_prompt(analysis.prompt_text), language="text")

    with st.container(horizontal=True, gap="small"):
        if st.button("Save analysis", icon=":material/save:"):
            db.save_prompt_analysis(analysis)
            st.toast("Analysis saved to the workspace", icon=":material/check_circle:")
        st.download_button(
            "Download JSON",
            data=pd.DataFrame([analysis.to_row()]).to_json(orient="records", indent=2),
            file_name="prompt-analysis.json",
            mime="application/json",
            icon=":material/data_object:",
        )


# --------------------------------------------------------------------------- history
st.divider()
st.subheader("Recent analyses")

history = db.list_prompt_analyses(limit=15)
if not history:
    st.caption("Saved analyses appear here.")
else:
    frame = pd.DataFrame(history)
    display_columns = {
        "excerpt": "Prompt",
        "risk_score": "Score",
        "risk_level": "Level",
        "signal_count": "Signals",
        "created_at": "When",
    }
    frame = frame[[column for column in display_columns if column in frame.columns]].rename(columns=display_columns)
    st.dataframe(
        frame,
        hide_index=True,
        width="stretch",
        column_config={
            "Score": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d"),
            "Prompt": st.column_config.TextColumn(width="large"),
        },
    )
    st.caption(f"{len(history)} most recent analyses · stored locally in SQLite")

footer()
