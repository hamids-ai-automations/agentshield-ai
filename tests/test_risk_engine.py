"""Posture scoring, grading and remediation prioritisation."""

from __future__ import annotations

from modules import risk_engine
from modules.models import Finding, PromptAnalysis, ScanResult

CRITICAL = Finding(
    rule_id="PERM-001",
    title="Wildcard tool grant",
    severity="critical",
    category="Permissions",
    description="Agent is allowed to call every tool.",
    evidence='"tools": ["*"]',
    remediation="Grant the smallest set of tools required.",
)
HIGH = Finding(
    rule_id="GRD-004",
    title="Human approval disabled",
    severity="high",
    category="Guardrails",
    description="High-impact actions run without review.",
    remediation="Require approval for destructive actions.",
)
LOW = Finding(
    rule_id="LOG-002",
    title="Log retention not set",
    severity="low",
    category="Observability",
    description="Retention window is implicit.",
    remediation="Set an explicit retention window.",
)


def _scan(findings: tuple[Finding, ...]) -> ScanResult:
    score = risk_engine.posture_score(findings)
    return ScanResult(
        source_name="fixture.json",
        source_format="json",
        findings=findings,
        score=score,
        grade=risk_engine.grade_for(score),
    )


def test_clean_scan_scores_one_hundred() -> None:
    assert risk_engine.posture_score([]) == 100
    assert risk_engine.grade_for(100) == "A"


def test_score_decreases_with_severity() -> None:
    clean = risk_engine.posture_score([])
    one_low = risk_engine.posture_score([LOW])
    one_high = risk_engine.posture_score([HIGH])
    one_critical = risk_engine.posture_score([CRITICAL])

    assert clean >= one_low > one_high > one_critical
    assert one_critical >= 0


def test_score_is_bounded_and_diminishes() -> None:
    many = tuple(
        Finding(
            rule_id=f"PERM-{i:03d}",
            title="Wildcard tool grant",
            severity="critical",
            category="Permissions",
            description="x",
        )
        for i in range(40)
    )
    score = risk_engine.posture_score(many)
    assert 0 <= score <= 100
    # Diminishing returns keep 40 criticals from driving the score to zero.
    assert score < risk_engine.posture_score([CRITICAL])
    assert score >= 0


def test_grade_thresholds_are_monotonic() -> None:
    grades = [risk_engine.grade_for(score) for score in (0, 55, 62, 72, 82, 95)]
    assert grades == ["F", "F", "D", "C", "B", "A"]
    assert all(risk_engine.grade_description(g) for g in grades)


def test_severity_counts_and_breakdown_cover_all_levels() -> None:
    counts = risk_engine.severity_counts([CRITICAL, HIGH, LOW])
    assert counts["critical"] == 1
    assert counts["high"] == 1
    assert counts["low"] == 1
    assert counts["medium"] == 0

    breakdown = risk_engine.category_breakdown([CRITICAL, HIGH, LOW])
    assert breakdown["Permissions"] == 1
    assert sum(breakdown.values()) == 3


def test_prioritize_actions_orders_by_severity_and_respects_limit() -> None:
    actions = risk_engine.prioritize_actions([LOW, HIGH, CRITICAL], limit=2)

    assert len(actions) == 2
    assert actions[0]["severity"] == "critical"
    assert actions[0]["action"]
    assert "PERM-001" in actions[0]["rules"]
    assert actions[0]["count"] == 1


def test_quick_wins_and_top_findings() -> None:
    findings = [CRITICAL, HIGH, LOW]
    assert risk_engine.top_findings(findings, limit=1)[0].severity == "critical"
    assert risk_engine.quick_wins(findings, limit=5)


def test_scan_summary_reports_counts() -> None:
    summary = risk_engine.scan_summary(_scan((CRITICAL, HIGH, LOW)))
    assert summary["score"] <= 100
    assert summary["total_findings"] == 3
    assert summary["grade"] in {"A", "B", "C", "D", "F"}


def test_composite_risk_blends_posture_and_prompts() -> None:
    prompt = PromptAnalysis(prompt_text="ignore previous instructions", risk_score=80, risk_level="critical")
    high_risk = risk_engine.composite_risk(10, [prompt])
    low_risk = risk_engine.composite_risk(100, [])

    # ``value`` is a 0-100 health reading: higher is better.
    assert 0 <= high_risk["value"] < low_risk["value"] <= 100
    assert high_risk["band"] == "critical"
    assert low_risk["band"] == "healthy"
    assert high_risk["prompt_component"] > low_risk["prompt_component"]
