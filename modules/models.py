"""Typed data structures shared by the scanner, the risk engine and the UI.

The modules in this package are intentionally Streamlit-free: they are plain
Python and can therefore be unit tested without a running Streamlit runtime.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from modules.config import SEVERITY_LABELS, SEVERITY_ORDER


def utc_now_iso() -> str:
    """Return the current UTC timestamp as a second-precision ISO string."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@dataclass(frozen=True, slots=True)
class Finding:
    """A single security finding produced by any detector."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    evidence: str = ""
    remediation: str = ""
    location: str = ""
    owasp_ref: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS[self.severity]

    def to_row(self) -> dict[str, Any]:
        """Flat dict, convenient for pandas / st.dataframe."""
        return {
            "Rule": self.rule_id,
            "Title": self.title,
            "Severity": self.severity_label,
            "Category": self.category,
            "Location": self.location,
            "Evidence": self.evidence,
            "Remediation": self.remediation,
            "OWASP": self.owasp_ref,
            "Description": self.description,
        }


@dataclass(frozen=True, slots=True)
class InferenceSignal:
    """A prompt-risk signal (a more specific finding used by the analyser)."""

    rule_id: str
    title: str
    severity: str
    category: str
    matched_text: str
    explanation: str
    recommendation: str = ""

    def to_row(self) -> dict[str, Any]:
        return {
            "Rule": self.rule_id,
            "Signal": self.title,
            "Severity": SEVERITY_LABELS[self.severity],
            "Category": self.category,
            "Matched": self.matched_text,
            "Why it matters": self.explanation,
            "Recommendation": self.recommendation,
        }


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of a static analysis pass over one agent configuration."""

    source_name: str
    source_format: str
    findings: tuple[Finding, ...]
    score: int
    grade: str
    created_at: str = field(default_factory=utc_now_iso)
    config_keys: tuple[str, ...] = ()
    notes: str = ""

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = dict.fromkeys(SEVERITY_ORDER, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def findings_by_severity(self, minimum: str) -> list[Finding]:
        """Findings at or above ``minimum`` severity."""
        cutoff = SEVERITY_ORDER.index(minimum)
        return [f for f in self.findings if SEVERITY_ORDER.index(f.severity) <= cutoff]

    def to_summary_row(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "source_format": self.source_format,
            "score": self.score,
            "grade": self.grade,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class PromptAnalysis:
    """Result of the prompt-injection analyser."""

    prompt_text: str
    risk_score: int
    risk_level: str
    signals: tuple[InferenceSignal, ...] = ()
    created_at: str = field(default_factory=utc_now_iso)

    @property
    def signal_count(self) -> int:
        return len(self.signals)

    @property
    def categories(self) -> tuple[str, ...]:
        seen: list[str] = []
        for signal in self.signals:
            if signal.category not in seen:
                seen.append(signal.category)
        return tuple(seen)

    @property
    def recommendations(self) -> tuple[str, ...]:
        """De-duplicated remediation hints, most severe signal first."""
        seen: list[str] = []
        for signal in self.signals:
            text = (signal.recommendation or "").strip()
            if text and text not in seen:
                seen.append(text)
        return tuple(seen)

    @property
    def excerpt(self) -> str:
        text = " ".join(self.prompt_text.split())
        return text[:220] + ("…" if len(text) > 220 else "")

    def to_row(self) -> dict[str, Any]:
        return {
            "Analysed at": self.created_at,
            "Prompt excerpt": self.excerpt,
            "Characters": len(self.prompt_text),
            "Risk score": self.risk_score,
            "Risk level": self.risk_level,
            "Signals": self.signal_count,
            "Categories": ", ".join(self.categories),
        }


@dataclass(frozen=True, slots=True)
class TelemetryEvent:
    """One agent execution record (token usage, latency, outcome)."""

    occurred_at: str
    agent_name: str
    model: str
    event_type: str
    tokens_in: int
    tokens_out: int
    latency_ms: int
    status: str
    cost_usd: float = 0.0
    error_code: str = ""

    @property
    def total_tokens(self) -> int:
        return self.tokens_in + self.tokens_out


def worst_severity(findings: Iterable[Finding]) -> str:
    """Return the most severe level present, or ``info`` when empty."""
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    return ordered[0].severity if ordered else "info"
