"""Reports — assemble, preview and export audit deliverables."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from database import db
from modules import demo_data
from modules import report_generator as rg
from modules.models import ScanResult
from ui.components import empty_state, footer, metric_strip, notice, page_header, relative_time

page_header(
    "Reports",
    "Turn saved scans into a deliverable: a reviewer-ready PDF per configuration, a portfolio-wide "
    "Markdown summary, or machine-readable JSON/CSV for the ticket tracker.",
    badges=[("PDF · Markdown · JSON · CSV", "blue")],
)

saved = db.list_scans(limit=50)

if not saved:
    empty_state(
        "Nothing to report on yet",
        "Reports are built from saved scans. Scan a configuration in **Security Scanner**, save it, "
        "then come back — or load the demo dataset to see a finished report.",
        icon=":material/description:",
    )
    if st.button("Load demo dataset", icon=":material/auto_awesome:", type="primary"):
        counts = demo_data.seed_demo_data()
        st.toast(
            "Seeded {} scans, {} prompt analyses and {} telemetry events".format(
                counts.get("scans", 0), counts.get("prompt_analyses", 0), counts.get("telemetry", 0)
            ),
            icon=":material/check_circle:",
        )
        st.rerun()
    footer()
    st.stop()


def hydrate(row: dict) -> ScanResult:
    """Rebuild a ScanResult from its database row plus stored findings."""
    findings = db.get_scan_findings(row["id"])
    return ScanResult(
        source_name=row["source_name"],
        source_format=row["source_format"],
        findings=tuple(findings),
        score=row["score"],
        grade=row["grade"],
        created_at=row["created_at"],
        config_keys=tuple(row.get("config_keys") or ()),
        notes=row.get("notes") or "",
    )


labels = {
    row["id"]: f"{row['source_name']} · {row['score']}/100 · {relative_time(row['created_at'])}"
    for row in saved
}

with st.container(border=True):
    st.markdown("**Report scope**")
    chosen_ids = st.multiselect(
        "Configurations",
        options=list(labels),
        default=[row["id"] for row in saved[:3]],
        format_func=lambda value: labels[value],
    )
    meta_left, meta_right, meta_toggle = st.columns([0.4, 0.32, 0.28], vertical_alignment="bottom")
    with meta_left:
        title = st.text_input("Report title", value="AI agent security review")
    with meta_right:
        analyst = st.text_input("Prepared by", placeholder="Name or team")
    with meta_toggle:
        include_findings = st.toggle("Include full findings", value=True)

if not chosen_ids:
    notice("Select at least one configuration to build a report.", kind="info")
    footer()
    st.stop()

selected = [hydrate(row) for row in saved if row["id"] in chosen_ids]
selected.sort(key=lambda item: item.score)

metric_strip(
    [
        {"label": "Configurations", "value": len(selected)},
        {"label": "Average score", "value": f"{round(sum(item.score for item in selected) / len(selected))}/100"},
        {"label": "Findings", "value": sum(item.total_findings for item in selected)},
        {"label": "Worst grade", "value": selected[0].grade, "help": f"{selected[0].source_name}"},
    ]
)

markdown_report = rg.build_markdown_report(
    selected,
    title=title or "AI agent security review",
    analyst=analyst,
    include_findings=include_findings,
)

st.divider()
preview_col, export_col = st.columns([1.5, 1], gap="large")

with preview_col:
    st.subheader("Preview")
    with st.container(border=True, height=520):
        st.markdown(markdown_report)

with export_col:
    st.subheader("Exports")

    all_findings = [finding for item in selected for finding in item.findings]
    dataset = {
        "generated_at": pd.Timestamp.now().isoformat(timespec="seconds"),
        "title": title,
        "analyst": analyst,
        "scans": [
            json.loads(rg.scan_to_json(item))
            for item in selected
        ],
    }

    st.download_button(
        "Markdown report",
        data=markdown_report,
        file_name="agentshield-review.md",
        mime="text/markdown",
        icon=":material/article:",
        width="stretch",
    )
    st.download_button(
        "JSON dataset (all scans)",
        data=json.dumps(dataset, indent=2, ensure_ascii=False),
        file_name="agentshield-review.json",
        mime="application/json",
        icon=":material/data_object:",
        width="stretch",
    )
    st.download_button(
        "CSV of every finding",
        data=rg.findings_to_csv(all_findings),
        file_name="agentshield-findings.csv",
        mime="text/csv",
        icon=":material/table_view:",
        width="stretch",
    )
    st.download_button(
        "Findings (JSON)",
        data=json.dumps(
            [
                {
                    "source": item.source_name,
                    "findings": json.loads(rg.scan_to_json(item))["findings"],
                }
                for item in selected
            ],
            indent=2,
            ensure_ascii=False,
        ),
        file_name="agentshield-findings.json",
        mime="application/json",
        icon=":material/data_object:",
        width="stretch",
    )

    st.markdown("**Per-configuration PDF**")
    pdf_target = st.selectbox(
        "Configuration",
        options=selected,
        format_func=lambda item: f"{item.source_name} · {item.score}/100",
        label_visibility="collapsed",
    )
    try:
        pdf_bytes = rg.build_pdf_report(pdf_target, analyst=analyst, notes=pdf_target.notes)
    except Exception as exc:  # pragma: no cover - environmental
        st.caption(f"PDF engine unavailable: {exc}")
    else:
        st.download_button(
            "Download PDF",
            data=pdf_bytes,
            file_name=rg.report_filename(pdf_target, "pdf"),
            mime="application/pdf",
            icon=":material/picture_as_pdf:",
            type="primary",
            width="stretch",
        )
        st.caption(f"{len(pdf_bytes) / 1024:,.0f} KB · severity-ranked findings with remediation table")

    st.divider()
    st.caption(
        "Every export is generated from the same normalised payload, so totals in the PDF, CSV and "
        "JSON always agree."
    )

st.divider()
with st.expander("Fix-first summary", icon=":material/build:"):
    actions = rg.prioritize_actions(all_findings)
    if not actions:
        st.caption("No actionable findings in this selection.")
    else:
        st.dataframe(
            pd.DataFrame(actions),
            hide_index=True,
            width="stretch",
            column_config={
                "action": st.column_config.TextColumn("Recommended action", width="large"),
                "rules": st.column_config.ListColumn("Rules"),
                "count": st.column_config.NumberColumn("Findings", format="%d"),
            },
        )

footer()
