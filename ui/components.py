"""Reusable presentation helpers.

Everything here is a thin composition of native Streamlit elements — no bespoke
HTML for data, so the app stays accessible, themeable and screenshot-stable.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

import streamlit as st

from modules.config import APP_NAME, APP_VERSION, SEVERITY_LABELS, SEVERITY_ORDER
from modules.models import Finding
from modules.risk_engine import severity_counts
from ui.theme import apply_theme, grade_color, severity_badge_color


def page_header(
    title: str,
    subtitle: str,
    badges: Sequence[tuple[str, str]] = (),
) -> None:
    """Standard page masthead: title, one-line purpose, optional status badges."""
    apply_theme()
    left, right = st.columns([0.72, 0.28], vertical_alignment="bottom")
    with left:
        st.title(title)
        st.caption(subtitle)
    if badges:
        with right:
            with st.container(horizontal=True, horizontal_alignment="right", gap="small"):
                for label, color in badges:
                    st.badge(label, color=color)  # type: ignore[arg-type]


def metric_strip(metrics: Sequence[dict]) -> None:
    """Render a row of metrics that collapses gracefully on narrow screens.

    Each item: ``{"label", "value", "delta"?, "help"?, "chart_data"?, "border"?}``.
    """
    with st.container(horizontal=True, gap="small", width="stretch"):
        for item in metrics:
            st.metric(
                label=item["label"],
                value=item["value"],
                delta=item.get("delta"),
                delta_color=item.get("delta_color", "normal"),
                help=item.get("help"),
                border=True,
                chart_data=item.get("chart_data"),
                chart_type=item.get("chart_type", "line"),
            )


def severity_badges(findings: Sequence[Finding], *, include_zero: bool = False) -> None:
    """One badge per severity present in ``findings``."""
    counts = severity_counts(findings)
    with st.container(horizontal=True, gap="small"):
        for severity in SEVERITY_ORDER:
            count = counts.get(severity, 0)
            if not count and not include_zero:
                continue
            st.badge(
                f"{SEVERITY_LABELS[severity]} · {count}",
                color=severity_badge_color(severity),  # type: ignore[arg-type]
            )


def finding_card(finding: Finding, *, show_remediation: bool = True) -> None:
    """A bordered card for a single finding."""
    with st.container(border=True):
        head, tag = st.columns([0.78, 0.22], vertical_alignment="center")
        with head:
            st.markdown(f"**{finding.title}**")
        with tag:
            with st.container(horizontal_alignment="right"):
                st.badge(
                    SEVERITY_LABELS.get(finding.severity, finding.severity),
                    color=severity_badge_color(finding.severity),  # type: ignore[arg-type]
                )
        st.markdown(
            f'<div class="as-meta"><span class="as-rule">{finding.rule_id}</span> · '
            f"{finding.category} · {finding.location or 'location unknown'}</div>",
            unsafe_allow_html=True,
        )
        if finding.description:
            st.markdown(finding.description)
        if finding.evidence:
            st.markdown(
                f'<div class="as-evidence">{_escape(finding.evidence)}</div>',
                unsafe_allow_html=True,
            )
        if show_remediation and finding.remediation:
            st.markdown(f"**Fix** — {finding.remediation}")
        if finding.owasp_ref:
            st.caption(f"Framework: {finding.owasp_ref}")


def empty_state(
    title: str,
    body: str,
    *,
    icon: str = ":material/shield:",
    hint: str = "",
) -> None:
    """Friendly bordered placeholder for pages with no data yet."""
    with st.container(border=True):
        st.markdown(f"#### {icon} {title}")
        st.markdown(body)
        if hint:
            st.caption(hint)


def notice(message: str, *, kind: str = "info") -> None:
    """Consistent inline notice used for degraded / fallback states."""
    renderer = {"info": st.info, "warning": st.warning, "success": st.success, "error": st.error}
    renderer.get(kind, st.info)(message, icon=":material/info:" if kind == "info" else None)


def grade_pill(grade: str, score: int) -> None:
    """Grade + score badge pair shared by dashboard and scanner."""
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        st.badge(f"Grade {grade}", color=grade_color(grade))  # type: ignore[arg-type]
        st.caption(f"{score}/100 posture score")


def footer() -> None:
    st.markdown('<div class="as-divider"></div>', unsafe_allow_html=True)
    st.caption(
        f"{APP_NAME} v{APP_VERSION} · static analysis only — uploaded configurations are parsed "
        "as data and never executed · Built with Streamlit"
    )


def relative_time(iso_timestamp: str) -> str:
    """Human-friendly age for timestamps stored as ISO strings."""
    try:
        moment = datetime.fromisoformat(str(iso_timestamp))
    except (TypeError, ValueError):
        return str(iso_timestamp) or "—"
    now = datetime.now(UTC) if moment.tzinfo else datetime.now()
    seconds = (now - moment).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 604800:
        return f"{int(seconds // 86400)} d ago"
    return moment.strftime("%Y-%m-%d")


def to_markdown_table(rows: Iterable[dict], columns: Sequence[tuple[str, str]]) -> str:
    """Small helper for download-preview blocks; ``columns`` is (key, header)."""
    headers = [header for _, header in columns]
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        cells = [str(row.get(key, "")).replace("|", "\\|").replace("\n", " ") for key, _ in columns]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
