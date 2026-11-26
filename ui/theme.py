"""Theme helpers.

Colour values come from ``.streamlit/config.toml`` wherever possible. Only
structural CSS lives here (a metric strip that stays on one row on desktop, a
compact caption, a monospace evidence block) and it is written against
Streamlit's own CSS custom properties so light/dark mode keeps working without
a second stylesheet.
"""

from __future__ import annotations

import streamlit as st

from modules.config import SEVERITY_COLORS

_BASE_CSS = """
<style>
  /* Tighten the empty space above the first heading. */
  .block-container { padding-top: 2.2rem; }

  /* Metric strip: four or five tiles stay on one line on desktop. */
  .as-metric-strip [data-testid="stMetric"] {
      border: 1px solid var(--st-border-color, rgba(128,128,128,.25));
      border-radius: 8px;
      padding: 10px 12px;
      background: var(--st-secondary-background-color, transparent);
  }
  .as-metric-strip [data-testid="stMetricValue"] { font-size: 1.5rem; }
  .as-metric-strip [data-testid="stMetricLabel"] { opacity: .85; }

  /* Evidence / config snippets inside cards. */
  .as-evidence {
      font-family: var(--st-code-font, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-size: 0.78rem;
      line-height: 1.45;
      padding: 6px 9px;
      border-radius: 6px;
      background: var(--st-code-background-color, rgba(128,128,128,.12));
      overflow-wrap: anywhere;
      margin: 4px 0 0 0;
  }
  .as-meta { font-size: 0.78rem; opacity: .72; }
  .as-rule { font-family: var(--st-code-font, ui-monospace, monospace); font-size: 0.78rem; opacity: .8; }
  .as-quiet { opacity: .7; font-size: 0.85rem; }
  .as-divider { height: 1px; background: var(--st-border-color, rgba(128,128,128,.25)); margin: 6px 0 10px 0; }
</style>
"""


def apply_theme() -> None:
    """Inject structural CSS. Cheap enough to call on every page render."""
    st.markdown(_BASE_CSS, unsafe_allow_html=True)


def is_dark() -> bool:
    """Detect the active Streamlit theme without re-reading config files."""
    try:
        theme_type = getattr(st.context.theme, "type", None)
    except Exception:  # pragma: no cover - defensive for older runtimes
        theme_type = None
    return str(theme_type).lower() in {"dark"}


def severity_color(severity: str) -> str:
    """Return the theme-appropriate colour for a severity token."""
    palette = SEVERITY_COLORS.get(severity, {"light": "#475569", "dark": "#94A3B8"})
    return palette["dark" if is_dark() else "light"]


def severity_badge_color(severity: str) -> str:
    """Map a severity onto one of Streamlit's supported badge colours."""
    return {
        "critical": "red",
        "high": "orange",
        "medium": "yellow",
        "low": "blue",
        "info": "gray",
    }.get(severity, "gray")


def grade_color(grade: str) -> str:
    return {
        "A": "green",
        "B": "green",
        "C": "yellow",
        "D": "orange",
        "F": "red",
    }.get(grade, "gray")


def altair_config() -> dict:
    """Consistent, theme-aware chart styling for Altair/Plotly-free charts."""
    text = "#F1F5F9" if is_dark() else "#0F172A"
    grid = "#334155" if is_dark() else "#E2E8F0"
    return {
        "background": "transparent",
        "font": "Inter, system-ui, sans-serif",
        "axis": {
            "labelColor": text,
            "titleColor": text,
            "gridColor": grid,
            "domainColor": grid,
            "tickColor": grid,
        },
        "legend": {"labelColor": text, "titleColor": text},
        "title": {"color": text},
        "view": {"stroke": "transparent"},
    }
