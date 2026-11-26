"""Risk aggregation: turns individual findings into a defensible score.

Design notes
------------
* Repeated findings of the same severity hit diminishing returns (0.55 factor),
  so ten low findings cannot outrank one critical one. This keeps the score
  monotonic: fixing a finding never lowers the score.
* Everything here is pure and synchronous, which is what makes the scoring
  unit-testable without Streamlit or a database.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence

from modules.config import (
    GRADE_DESCRIPTIONS,
    GRADE_THRESHOLDS,
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
)
from modules.models import Finding, PromptAnalysis, ScanResult


def _deduction_for(severity: str, count: int) -> float:
    """Total deduction for ``count`` findings of ``severity`` (diminishing)."""
    if count <= 0:
        return 0.0
    base = SEVERITY_WEIGHTS.get(severity, 0)
    if base == 0:
        return 0.0
    # Geometric series: base * (1 + 0.55 + 0.55^2 + ...)
    ratio = 0.55
    return base * (1 - ratio**count) / (1 - ratio)


def finding_sort_key(finding: Finding) -> tuple[int, str, str]:
    """Sort findings from most to least severe, then by rule id."""
    return (
        SEVERITY_ORDER.index(finding.severity),
        finding.category,
        finding.rule_id,
    )


def severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    """Count findings per severity, always returning every severity key."""
    counter = Counter(finding.severity for finding in findings)
    return {severity: counter.get(severity, 0) for severity in SEVERITY_ORDER}


def posture_score(findings: Iterable[Finding]) -> int:
    """Compute a 0-100 security posture score (higher is better)."""
    counts = severity_counts(findings)
    penalty = sum(_deduction_for(severity, counts[severity]) for severity in SEVERITY_ORDER)
    return max(0, min(100, int(round(100 - penalty))))


def grade_for(score: int) -> str:
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def grade_description(grade: str) -> str:
    return GRADE_DESCRIPTIONS.get(grade, "")


def category_breakdown(findings: Iterable[Finding]) -> dict[str, int]:
    counter = Counter(finding.category for finding in findings)
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def risk_index(findings: Iterable[Finding]) -> int:
    """Un-normalised weighted risk index, useful for trend lines."""
    counts = severity_counts(findings)
    return sum(SEVERITY_WEIGHTS.get(sev, 0) * counts[sev] for sev in SEVERITY_ORDER)


def top_findings(findings: Iterable[Finding], limit: int = 5) -> list[Finding]:
    return sorted(findings, key=lambda f: finding_sort_key(f))[:limit]


def prioritize_actions(findings: Iterable[Finding], limit: int = 8) -> list[dict[str, object]]:
    """Group remediation advice by severity, keeping the highest-impact first.

    Returns dictionaries ready for rendering: severity, action, count, rules.
    """
    grouped: dict[tuple[str, str], dict[str, object]] = {}
    for finding in findings:
        key = (finding.severity, finding.remediation)
        entry = grouped.setdefault(
            key,
            {
                "severity": finding.severity,
                "severity_label": SEVERITY_LABELS.get(finding.severity, finding.severity),
                "action": finding.remediation,
                "count": 0,
                "rules": [],
            },
        )
        entry["count"] = int(entry["count"]) + 1
        rules = entry["rules"]
        if isinstance(rules, list) and finding.rule_id not in rules:
            rules.append(finding.rule_id)

    ordered = sorted(
        grouped.values(),
        key=lambda entry: (
            SEVERITY_ORDER.index(str(entry["severity"])),
            -int(entry["count"]),
        ),
    )
    return ordered[:limit]


def quick_wins(findings: Iterable[Finding], limit: int = 5) -> list[Finding]:
    """Low-effort fixes: low/medium severity items that need no re-architecture."""
    candidates = [f for f in findings if f.severity in {"low", "medium"}]
    return sorted(candidates, key=lambda f: finding_sort_key(f))[:limit]


def scan_summary(result: ScanResult) -> dict[str, object]:
    """Summary dictionary for a completed scan (used by the dashboard + reports)."""
    return {
        "source_name": result.source_name,
        "source_format": result.source_format,
        "score": result.score,
        "grade": result.grade,
        "total_findings": len(result.findings),
        "severity_counts": result.counts_by_severity(),
        "categories": category_breakdown(result.findings),
        "risk_index": risk_index(result.findings),
    }


def composite_risk(posture: int, prompt_analyses: Sequence[PromptAnalysis]) -> dict[str, object]:
    """Blend configuration posture with observed prompt risk into one gauge value.

    Configuration posture is the anchor (60% of the blend) because it is the
    durable control; prompt findings are transient and weighted 40%.
    """
    if prompt_analyses:
        worst = max(analysis.risk_score for analysis in prompt_analyses)
        average = sum(a.risk_score for a in prompt_analyses) / len(prompt_analyses)
        prompt_component = 0.7 * worst + 0.3 * average
    else:
        prompt_component = 0.0

    blended = 0.6 * posture + 0.4 * (100 - prompt_component)
    value = max(0, min(100, int(round(blended))))

    if value >= 85:
        band = "healthy"
    elif value >= 70:
        band = "watch"
    elif value >= 50:
        band = "elevated"
    else:
        band = "critical"

    return {
        "value": value,
        "band": band,
        "posture_component": posture,
        "prompt_component": int(round(prompt_component)),
        "analysed_prompts": len(prompt_analyses),
    }


def trend_from_scans(scans: Sequence[ScanResult]) -> list[dict[str, object]]:
    """Chronological series for the posture trend chart."""
    ordered = sorted(scans, key=lambda scan: scan.created_at)
    return [
        {
            "scan": (scan.source_name or scan.source_format)[:32],
            "created_at": scan.created_at.isoformat(timespec="seconds"),
            "score": scan.score,
            "findings": len(scan.findings),
        }
        for scan in ordered
    ]
