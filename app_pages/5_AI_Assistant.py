"""AI Assistant — grounded security Q&A over the current workspace."""

from __future__ import annotations

import streamlit as st

from database import db
from modules import assistant, llm
from ui.components import footer, page_header, relative_time
from ui.theme import grade_color

st.session_state.setdefault("chat_history", [])

config = llm.load_llm_config(llm.load_secrets())
saved_scans = db.list_scans(limit=20)

page_header(
    "AI security assistant",
    "Ask about a finding, a control or your posture score. Answers are grounded in your saved "
    "scans first, then in a curated agent-security knowledge base.",
    badges=[
        (f"{config.provider} · {config.model}" if config.configured else "Offline knowledge base",
         "violet" if config.configured else "gray"),
        ("Grounded", "green"),
    ],
)

# --------------------------------------------------------------------------- context
with st.container(border=True):
    st.markdown("**Context**")
    column_a, column_b, column_c = st.columns([0.42, 0.3, 0.28], vertical_alignment="bottom")
    with column_a:
        if saved_scans:
            scan_labels = {
                row["id"]: f"{row['source_name']} · {row['score']}/100 · {relative_time(row['created_at'])}"
                for row in saved_scans
            }
            scan_choice = st.selectbox(
                "Attach a scan",
                options=[0, *scan_labels],
                format_func=lambda value: "No scan (general guidance)" if value == 0 else scan_labels[value],
            )
        else:
            st.caption("No saved scans yet — answers will be general guidance.")
            scan_choice = 0
    with column_b:
        use_llm = st.toggle(
            "Use model provider",
            value=config.configured,
            disabled=not config.configured,
            help="When off (or unconfigured) answers come from the built-in knowledge base.",
        )
    with column_c:
        if st.button("Clear conversation", icon=":material/delete_sweep:", width="stretch"):
            st.session_state["chat_history"] = []
            st.rerun()

context_scan = db.get_scan(scan_choice) if scan_choice else None
context_findings = db.get_scan_findings(scan_choice) if scan_choice else []
if context_scan:
    from modules.models import ScanResult

    scan_object = ScanResult(
        source_name=context_scan["source_name"],
        source_format=context_scan["source_format"],
        findings=tuple(context_findings),
        score=context_scan["score"],
        grade=context_scan["grade"],
        created_at=context_scan["created_at"],
        config_keys=tuple(context_scan.get("config_keys") or ()),
        notes=context_scan.get("notes") or "",
    )
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        st.badge(f"Grade {context_scan['grade']}", color=grade_color(context_scan["grade"]))  # type: ignore[arg-type]
        st.caption(f"{len(context_findings)} findings from `{context_scan['source_name']}` attached to this conversation")
else:
    scan_object = None


# --------------------------------------------------------------------------- chat
if not st.session_state["chat_history"]:
    st.write("")
    st.caption("Start with one of these:")
    questions = assistant.starter_questions(scan_object)
    with st.container(horizontal=True, gap="small", wrap=True):
        for index, question in enumerate(questions):
            if st.button(question, key=f"starter_{index}", icon=":material/help:"):
                st.session_state["pending_question"] = question
                st.rerun()

for message in st.session_state["chat_history"]:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])
        if message.get("meta"):
            st.caption(message["meta"])


def respond(question: str) -> None:
    st.session_state["chat_history"].append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.markdown(question)

    with st.chat_message("assistant"):
        with st.spinner("Checking your workspace and the knowledge base…", show_time=True):
            payload = assistant.answer_question(
                question,
                scan=scan_object,
                use_llm=use_llm,
                llm_config=config,
            )
        st.markdown(payload["answer"])
        meta_bits = []
        if payload["mode"] == "augmented":
            meta_bits.append(f"answered by {config.model}")
        else:
            meta_bits.append("answered from the built-in knowledge base")
        if payload["sources"]:
            meta_bits.append("sources: " + ", ".join(payload["sources"]))
        meta = " · ".join(meta_bits)
        if payload["notice"]:
            st.info(payload["notice"], icon=":material/info:")
        st.caption(meta)

    st.session_state["chat_history"].append(
        {"role": "assistant", "content": payload["answer"], "meta": meta}
    )


pending = st.session_state.pop("pending_question", None)
if pending:
    respond(pending)

if question := st.chat_input("Ask about a finding, a control, or your posture score…"):
    respond(question)

# --------------------------------------------------------------------------- actions
st.divider()
st.subheader("Generate")
action_left, action_right = st.columns(2, gap="large")

with action_left:
    if st.button("Remediation plan", icon=":material/healing:", width="stretch"):
        st.session_state["assistant_report"] = assistant.harden_plan(scan_object)

with action_right:
    if st.button("Explain the top finding", icon=":material/report:", width="stretch"):
        if context_findings:
            top = sorted(context_findings, key=lambda f: f.severity)[0]
            st.session_state["assistant_report"] = assistant.explain_finding(top)
        else:
            st.session_state["assistant_report"] = (
                "No scan is attached. Attach one above, or ask a general question instead."
            )

report = st.session_state.get("assistant_report")
if report:
    with st.container(border=True):
        st.markdown(report)
        st.download_button(
            "Download as Markdown",
            data=report,
            file_name="agentshield-advice.md",
            mime="text/markdown",
            icon=":material/download:",
        )

footer()
