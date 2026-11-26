"""Security Scanner — static analysis of agent configuration files."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

import streamlit as st

from database import db
from modules import demo_data, report_generator, scanner
from modules.config import (
    MAX_SCAN_BYTES,
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    SUPPORTED_CONFIG_SUFFIXES,
)
from modules.models import ScanResult
from ui.components import (
    empty_state,
    finding_card,
    footer,
    metric_strip,
    notice,
    page_header,
    relative_time,
    severity_badges,
)
from ui.theme import grade_color

MAX_UPLOADS = 10

st.session_state.setdefault("scanner_results", [])

page_header(
    "Security scanner",
    "Upload or paste an agent configuration and get a rule-by-rule posture score. Files are "
    "parsed as data — never imported, executed or evaluated.",
    badges=[("Static analysis", "blue"), ("No network calls", "gray")],
)


# --------------------------------------------------------------------------- input
upload_tab, paste_tab, demo_tab = st.tabs(["Upload files", "Paste config", "Reference samples"])

results: list[ScanResult] = []

with upload_tab:
    uploaded = st.file_uploader(
        "Agent configuration files",
        type=[suffix.lstrip(".") for suffix in SUPPORTED_CONFIG_SUFFIXES],
        accept_multiple_files=True,
        help=f"JSON, YAML, TOML, .env or plain text. Max {MAX_SCAN_BYTES // 1024} KB per file, "
        f"{MAX_UPLOADS} files per scan.",
    )
    notes = st.text_input("Scan note (optional)", placeholder="e.g. pre-release review of support agent")
    if uploaded and len(uploaded) > MAX_UPLOADS:
        notice(f"Only the first {MAX_UPLOADS} files are analysed in one pass.", kind="warning")
    if st.button("Scan files", type="primary", icon=":material/play_arrow:", disabled=not uploaded):
        payloads: list[tuple[str, str]] = []
        for item in uploaded[:MAX_UPLOADS]:
            raw = item.getvalue()
            if len(raw) > MAX_SCAN_BYTES:
                st.warning(f"{item.name} skipped — larger than {MAX_SCAN_BYTES // 1024} KB.")
                continue
            payloads.append((item.name, raw.decode("utf-8", errors="replace")))
        if payloads:
            with st.spinner("Applying rule pack…", show_time=True):
                results = [
                    replace(result, notes=notes) if notes else result
                    for result in scanner.scan_many(payloads)
                ]
            st.session_state["scanner_results"] = results

with paste_tab:
    with st.form("paste_scan", border=True):
        paste_name = st.text_input("Label", value="pasted-agent-config")
        paste_format = st.selectbox("Format hint", ["auto", "json", "yaml", "toml", "env"])
        paste_text = st.text_area(
            "Configuration",
            height=240,
            placeholder='agent:\n  permissions: ["*"]\n  shell: true\n',
        )
        submitted = st.form_submit_button("Scan pasted config", type="primary", icon=":material/play_arrow:")
    if submitted:
        if not paste_text.strip():
            st.error("Nothing to scan — paste a configuration first.")
        else:
            name = paste_name.strip() or "pasted-agent-config"
            if paste_format != "auto":
                name = f"{name}.{paste_format}"
            st.session_state["scanner_results"] = [scanner.scan_config(paste_text, name)]

with demo_tab:
    st.caption(
        "Three reference configurations ship with the app: a deliberately risky autopilot, a "
        "half-hardened pilot, and a reviewer-approved baseline."
    )
    chosen = st.multiselect(
        "Samples",
        options=list(demo_data.SAMPLE_CONFIGS),
        default=list(demo_data.SAMPLE_CONFIGS),
    )
    if st.button("Scan samples", icon=":material/play_arrow:", disabled=not chosen):
        st.session_state["scanner_results"] = scanner.scan_many(
            [(name, demo_data.SAMPLE_CONFIGS[name]) for name in chosen]
        )

results = st.session_state["scanner_results"]


# --------------------------------------------------------------------------- results
def render_scan(result: ScanResult, *, key: str) -> None:
    """Render one ScanResult: headline metrics, filtered findings, exports."""
    counts = result.counts_by_severity()
    metric_strip(
        [
            {"label": "Score", "value": f"{result.score}/100", "help": "100 minus weighted severity penalties."},
            {"label": "Grade", "value": result.grade, "help": "A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F below."},
            {"label": "Findings", "value": result.total_findings},
            {
                "label": "Critical + high",
                "value": counts.get("critical", 0) + counts.get("high", 0),
            },
        ]
    )
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.badge(f"Grade {result.grade}", color=grade_color(result.grade))  # type: ignore[arg-type]
        st.caption(
            f"`{result.source_name}` · {result.source_format} · {len(result.config_keys)} top-level "
            f"keys · {relative_time(result.created_at)}"
        )
    st.progress(result.score / 100, text=f"Posture score {result.score}/100")

    if not result.findings:
        st.success(
            "No findings against the current rule pack. That means the configuration matches the "
            "baseline for permissions, secrets, logging and guardrails — not that the agent is "
            "certified safe at runtime.",
            icon=":material/verified:",
        )
        return

    categories = sorted({finding.category for finding in result.findings})
    selected = st.multiselect(
        "Filter by category",
        options=categories,
        default=categories,
        key=f"{key}_categories",
        label_visibility="collapsed",
        placeholder="All categories",
    )
    visible = [finding for finding in result.findings if finding.category in selected]
    grouped: dict[str, list] = defaultdict(list)
    for finding in visible:
        grouped[finding.severity].append(finding)

    severity_badges(visible, include_zero=True)

    for severity in SEVERITY_ORDER:
        bucket = grouped.get(severity, [])
        if not bucket:
            continue
        with st.expander(f"{SEVERITY_LABELS[severity]} · {len(bucket)}", expanded=severity in {"critical", "high"}):
            for finding in bucket:
                finding_card(finding)

    with st.container(horizontal=True, gap="small"):
        st.download_button(
            "Download JSON",
            data=report_generator.scan_to_json(result),
            file_name=report_generator.report_filename(result, "json"),
            mime="application/json",
            icon=":material/data_object:",
            key=f"{key}_json",
        )
        st.download_button(
            "Download CSV",
            data=report_generator.findings_to_csv(result.findings),
            file_name=report_generator.report_filename(result, "csv"),
            mime="text/csv",
            icon=":material/table_view:",
            key=f"{key}_csv",
        )
        try:
            pdf_bytes = report_generator.build_pdf_report(result)
        except Exception as exc:  # pragma: no cover - reportlab failure is environmental
            st.caption(f"PDF export unavailable: {exc}")
        else:
            st.download_button(
                "Download PDF",
                data=pdf_bytes,
                file_name=report_generator.report_filename(result, "pdf"),
                mime="application/pdf",
                icon=":material/picture_as_pdf:",
                key=f"{key}_pdf",
            )


st.divider()

if results:
    st.subheader("Scan results")
    if len(results) > 1:
        aggregate = scanner.aggregate(results)
        notice(
            f"{len(results)} configurations analysed — average score "
            f"**{aggregate['average_score']}/100**, worst **{aggregate['worst_score']}**, "
            f"{aggregate['severity_counts'].get('critical', 0)} critical and "
            f"{aggregate['severity_counts'].get('high', 0)} high findings in total, "
            f"{aggregate['findings']} findings overall."

        )
        labels = [f"{result.source_name} ({result.score})" for result in results]
        active = st.selectbox("Configuration", options=range(len(results)), format_func=lambda i: labels[i])
    else:
        active = 0

    render_scan(results[active], key=f"fresh_{active}")

    with st.container(horizontal=True, gap="small"):
        if st.button("Save to workspace", icon=":material/save:"):
            saved = sum(db.save_scan(result) for result in results)
            st.toast(f"Saved {saved} scan(s) to the local database", icon=":material/check_circle:")
        if st.button("Clear results", icon=":material/close:"):
            st.session_state["scanner_results"] = []
            st.rerun()
else:
    empty_state(
        "No scan in this session",
        "Once you scan a configuration the result appears here with a severity breakdown, "
        "a fix for each finding and JSON/CSV/PDF exports. Saved scans stay available below.",
        icon=":material/search:",
    )


# --------------------------------------------------------------------------- history
st.divider()
st.subheader("Saved scans")

saved_scans = db.list_scans(limit=20)
if not saved_scans:
    st.caption("Nothing saved yet. Scan a file and press **Save to workspace** to keep it.")
else:
    for row in saved_scans[:8]:
        with st.container(border=True):
            head, tail = st.columns([0.78, 0.22], vertical_alignment="center")
            with head:
                st.markdown(f"**{row['source_name']}**")
                st.caption(
                    f"{row['source_format']} · {row['finding_count']} findings · "
                    f"{relative_time(row['created_at'])}"
                )
            with tail:
                with st.container(horizontal_alignment="right"):
                    st.badge(f"{row['score']} · {row['grade']}", color=grade_color(row["grade"]))  # type: ignore[arg-type]
            if st.toggle("Show details", key=f"saved_scan_{row['id']}"):
                detail = db.get_scan(row["id"])
                findings = db.get_scan_findings(row["id"])
                if detail:
                    for finding in findings[:12]:
                        finding_card(finding)

footer()
