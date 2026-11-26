"""Central configuration for AgentShield AI.

Everything that other modules need to agree on (paths, severity taxonomy,
scoring weights, colour tokens) lives here so the UI, the scanner and the
report generator never drift apart.
"""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "AgentShield AI"
APP_TAGLINE = "AI security scanning & governance console for agentic systems"
APP_VERSION = "1.0.0"

REPO_ROOT = Path(__file__).resolve().parent.parent

# Local runtime data (SQLite database). Override with AGENTSHIELD_DATA_DIR /
# AGENTSHIELD_DB so tests never touch the developer's real database.
DATA_DIR = Path(os.getenv("AGENTSHIELD_DATA_DIR", REPO_ROOT / "data"))
DB_PATH = Path(os.getenv("AGENTSHIELD_DB", DATA_DIR / "agentshield.db"))

# ---------------------------------------------------------------------------
# Severity taxonomy
# ---------------------------------------------------------------------------

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

# Points deducted from the 100 point posture score per finding. The risk engine
# applies diminishing returns for repeated findings of the same severity.
SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 22,
    "high": 11,
    "medium": 5,
    "low": 2,
    "info": 0,
}

SEVERITY_ICONS: dict[str, str] = {
    "critical": ":material/dangerous:",
    "high": ":material/error:",
    "medium": ":material/warning:",
    "low": ":material/info:",
    "info": ":material/label:",
}

# Category colours are semantic (severity), so they are intentionally explicit
# rather than inherited from the theme's categorical palette. Each entry has a
# light-mode and dark-mode variant to keep contrast above 4.5:1.
SEVERITY_COLORS: dict[str, dict[str, str]] = {
    "critical": {"light": "#7F1D1D", "dark": "#FCA5A5"},
    "high": {"light": "#C2410C", "dark": "#FB923C"},
    "medium": {"light": "#B45309", "dark": "#FBBF24"},
    "low": {"light": "#0369A1", "dark": "#38BDF8"},
    "info": {"light": "#475569", "dark": "#94A3B8"},
}

GRADE_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (0, "F"),
)

GRADE_DESCRIPTIONS: dict[str, str] = {
    "A": "Hardened — no material findings outstanding.",
    "B": "Solid posture with a small number of fixable gaps.",
    "C": "Acceptable for internal pilots, blocking for production.",
    "D": "Multiple high-impact weaknesses; restrict agent autonomy.",
    "F": "Unsafe to deploy. Address critical findings before any rollout.",
}

# ---------------------------------------------------------------------------
# Prompt risk bands
# ---------------------------------------------------------------------------

RISK_BANDS: tuple[tuple[int, str], ...] = (
    (70, "critical"),
    (45, "high"),
    (25, "medium"),
    (1, "low"),
    (0, "safe"),
)

RISK_LABELS: dict[str, str] = {
    "critical": "Critical risk — likely prompt injection",
    "high": "High risk — multiple manipulation signals",
    "medium": "Medium risk — suspicious constructs",
    "low": "Low risk — minor hygiene issues",
    "safe": "No injection signals detected",
}

# ---------------------------------------------------------------------------
# Guard rails
# ---------------------------------------------------------------------------

MAX_SCAN_BYTES = 512 * 1024  # Refuse to statically analyse anything larger.
MAX_SECRET_EVIDENCE_CHARS = 48
SUPPORTED_CONFIG_SUFFIXES: tuple[str, ...] = (
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".env",
    ".txt",
    ".md",
)

OWASP_LLM_TOP10_URL = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
