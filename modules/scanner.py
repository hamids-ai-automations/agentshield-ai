"""Static analysis engine for agent configuration files.

Safety contract
---------------
Uploaded content is **never** executed, imported, ``eval``-ed, deserialised with
``pickle`` or written to disk by this module. It is decoded as text, parsed by
whitelisted parsers (json / yaml.safe_load / tomllib / a line-based .env reader)
and then inspected with regular expressions. Any parse failure degrades to the
text-pattern path instead of raising.

Order of operations for one scan:

1. Guard rails (size, binary sniffing, empty payload).
2. Parse to a mapping when possible.
3. Rule passes: secrets, excessive permissions, configuration hygiene.
4. De-duplicate, score, and return an immutable :class:`ScanResult`.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from modules import permission_analyzer, secrets_detector
from modules.config import MAX_SCAN_BYTES, SUPPORTED_CONFIG_SUFFIXES
from modules.models import Finding, ScanResult
from modules.risk_engine import (
    finding_sort_key,
    grade_for,
    posture_score,
    risk_index,
    severity_counts,
)

_OWASP_EXCESSIVE = "LLM08:2025 – Excessive Agency"

try:  # PyYAML is an optional but expected dependency.
    import yaml
except ModuleNotFoundError:  # pragma: no cover - covered by dependency install
    yaml = None  # type: ignore[assignment]


@dataclass(frozen=True, slots=True)
class ParseOutcome:
    """Result of turning raw text into a structured configuration."""

    data: dict[str, Any] | None
    detected_format: str
    error: str = ""

    @property
    def parsed(self) -> bool:
        return self.data is not None


_HYGIENE_RULES: tuple[tuple[str, str, str, str, re.Pattern[str], str, str], ...] = (
    (
        "CFG-001",
        "Unsafe deserialisation enabled",
        "critical",
        "Unsafe configuration",
        re.compile(
            r"(?i)(allow_dangerous_deserialization\s*[:=]\s*true|pickle\.loads?\(|marshal\.loads?\(|"
            r"yaml\.load\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader))"
        ),
        "Deserialising untrusted data with pickle / unsafe YAML can execute arbitrary code.",
        "Use json or yaml.safe_load, and keep allow_dangerous_deserialization disabled.",
    ),
    (
        "CFG-002",
        "Dynamic evaluation in configuration path",
        "high",
        "Unsafe configuration",
        re.compile(r"(?i)(?<![\w.])(eval|exec)\s*\(\s*[\"']"),
        "String evaluation of configuration content is a code-execution sink.",
        "Replace eval/exec with an explicit parser or a lookup table.",
    ),
    (
        "CFG-003",
        "Remote code trust flag",
        "high",
        "Supply chain",
        re.compile(r"(?i)trust_remote_code\s*[:=]\s*(true|yes|on|1)\b"),
        "trust_remote_code lets a model repository ship and run arbitrary Python on your host.",
        "Pin a vetted model revision and keep trust_remote_code disabled.",
    ),
    (
        "CFG-004",
        "TLS verification disabled",
        "high",
        "Transport security",
        re.compile(r"(?i)(verify\s*[:=]\s*false|verify_ssl\s*[:=]\s*(false|0)|ssl_verify\s*[:=]\s*(false|0))"),
        "Disabling certificate verification allows interception of model traffic.",
        "Keep verification on and install the corporate CA bundle instead.",
    ),
    (
        "CFG-005",
        "Plaintext HTTP endpoint for a model or tool",
        "medium",
        "Transport security",
        re.compile(r"(?i)\bhttp://(?!localhost|127\.0\.0\.1|\[::1\])[^\s\"']*"),
        "An http:// endpoint carries prompts and tokens in clear text.",
        "Use https:// endpoints only; block http at the egress proxy.",
    ),
    (
        "CFG-006",
        "Debug mode enabled in deployment config",
        "medium",
        "Unsafe configuration",
        re.compile(r"(?i)(debug\s*[:=]\s*(true|yes|on)\b|\bdev_mode\s*[:=]\s*(true|yes|on)\b)"),
        "Debug mode leaks stack traces, internal paths and sometimes request bodies.",
        "Run production with debug disabled and send traces to an internal collector.",
    ),
    (
        "CFG-007",
        "Force-push or destructive git automation",
        "medium",
        "Automation risk",
        re.compile(r"(?i)(push\s+--force|reset\s+--hard|git\s+clean\s+-[a-z]*f)"),
        "A destructive git command in an agent workflow can destroy unmerged work.",
        "Require human approval for destructive VCS operations; use branches instead of force-push.",
    ),
    (
        "CFG-008",
        "Shell metacharacter assembly",
        "high",
        "Automation risk",
        re.compile(r"(?i)(os\.system\(|shell\s*=\s*true|subprocess\.\w+\([^)]*shell\s*=\s*true)"),
        "Shell string concatenation turns any injected value into a command.",
        "Pass argument lists with shell=False, and validate every interpolated value.",
    ),
    (
        "CFG-009",
        "Broad CORS or host binding",
        "medium",
        "Deployment posture",
        re.compile(r"(?i)(allow_origins\s*[:=]\s*\[?\s*[\"']\*|host\s*[:=]\s*[\"']?0\.0\.0\.0)"),
        "Allowing every origin (or binding all interfaces) exposes the service to the network.",
        "Restrict origins to your own domain and bind to loopback behind a proxy.",
    ),
    (
        "CFG-010",
        "Wildcard dependency version",
        "low",
        "Supply chain",
        re.compile(r"(?i)[\"']?[a-z0-9_.\-]+[\"']?\s*[:=]\s*[\"'](\*|latest)[\"']"),
        "An unpinned dependency or model alias can change behaviour without any code change.",
        "Pin exact versions and review upgrades through a PR.",
    ),
    (
        "CFG-011",
        "Training or fine-tuning data exposure",
        "medium",
        "Data handling",
        re.compile(r"(?i)(training_data|fine_tune|finetune_dataset)\s*[:=]\s*[\"']?[/~][^\s\"']*"),
        "A local path to training data may include PII that gets shipped with the repo.",
        "Reference datasets through a governed bucket, never a local desktop path.",
    ),
    (
        "CFG-012",
        "Documented credential in sample config",
        "low",
        "Hygiene",
        re.compile(r"(?i)(TODO|FIXME)[^\n]{0,40}(key|token|secret|password)"),
        "A TODO notes that a credential still has to be added to this file.",
        "Track the work in an issue and load the value from a secret store.",
    ),
)


def _sniff_binary(text: str) -> bool:
    return "\x00" in text[:4096]


def _looks_like_url_only(match: str) -> bool:
    """CFG-005 only cares about the insecure scheme."""
    return match.lower().startswith("http://")


def parse_config(text: str, filename: str = "") -> ParseOutcome:
    """Try every safe parser, returning the first that yields a mapping."""
    suffix = ""
    if "." in filename:
        suffix = filename.rsplit(".", 1)[-1].lower()

    stripped = text.lstrip()

    if suffix == "json" or stripped.startswith(("{", "[")):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                return ParseOutcome(loaded, "json")
            if isinstance(loaded, list):
                return ParseOutcome({"items": loaded}, "json")
        except json.JSONDecodeError:
            pass

    if suffix in {"toml"}:
        try:
            loaded_toml = tomllib.loads(text)
            if isinstance(loaded_toml, dict):
                return ParseOutcome(loaded_toml, "toml")
        except tomllib.TOMLDecodeError:
            pass

    if yaml is not None and suffix in {"yaml", "yml", "", "txt", "md", "env"}:
        try:
            loaded_yaml = yaml.safe_load(text)
            if isinstance(loaded_yaml, dict):
                return ParseOutcome(loaded_yaml, "yaml")
            if isinstance(loaded_yaml, list):
                return ParseOutcome({"items": loaded_yaml}, "yaml")
        except yaml.YAMLError:
            pass

    if suffix == "env" or re.match(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=", text):
        env_map: dict[str, str] = {}
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            env_map[key.strip()] = value.strip().strip('"').strip("'")
        if env_map:
            return ParseOutcome(env_map, "env")

    return ParseOutcome(None, suffix or "text", "No structured configuration could be parsed.")


def _hygiene_findings(text: str, filename: str) -> list[Finding]:
    prefix = f"{filename}: " if filename else ""
    findings: list[Finding] = []
    for (
        rule_id,
        title,
        severity,
        category,
        pattern,
        description,
        remediation,
    ) in _HYGIENE_RULES:
        for match in pattern.finditer(text):
            matched = match.group(0)
            if rule_id == "CFG-005" and not _looks_like_url_only(matched):
                continue
            line = text.count("\n", 0, match.start()) + 1
            evidence = " ".join(matched.split())[:120]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category=category,
                    description=description,
                    evidence=evidence,
                    remediation=remediation,
                    location=f"{prefix}line {line}",
                    owasp_ref=_OWASP_EXCESSIVE if "config" in category.lower() else "",
                )
            )
            break  # one hit per rule keeps the report readable
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.location)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def scan_config(
    text: str,
    filename: str = "agent-config",
    notes: str = "",
) -> ScanResult:
    """Statically analyse one configuration payload and score its posture."""
    payload = text or ""
    suffix = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if suffix and suffix not in {s.lstrip(".") for s in SUPPORTED_CONFIG_SUFFIXES}:
        suffix = suffix or "text"

    findings: list[Finding] = []
    guard_note = notes

    if not payload.strip():
        findings.append(
            Finding(
                rule_id="GEN-000",
                title="Empty configuration supplied",
                severity="info",
                category="Hygiene",
                description="No content was analysed, so no security statement can be made.",
                evidence="0 bytes",
                remediation="Provide the agent configuration file you want reviewed.",
                location=filename,
            )
        )
        return _finalise(filename, suffix or "text", findings, "empty payload", guard_note)

    if len(payload.encode("utf-8", errors="ignore")) > MAX_SCAN_BYTES:
        findings.append(
            Finding(
                rule_id="GEN-001",
                title="Payload exceeds static analysis limit",
                severity="medium",
                category="Hygiene",
                description=(
                    f"The file is larger than {MAX_SCAN_BYTES // 1024} KB and was truncated, so "
                    "later sections were not reviewed."
                ),
                evidence=f"{len(payload)} characters",
                remediation="Split the configuration or raise the limit for a full review.",
                location=filename,
            )
        )
        payload = payload.encode("utf-8", errors="ignore")[:MAX_SCAN_BYTES].decode("utf-8", "ignore")

    if _sniff_binary(payload):
        findings.append(
            Finding(
                rule_id="GEN-002",
                title="Binary content detected",
                severity="medium",
                category="Hygiene",
                description="NUL bytes indicate a binary file, which static text rules cannot assess.",
                evidence="NUL byte within first 4 KB",
                remediation="Export the configuration as text (JSON/YAML/TOML) and rescan.",
                location=filename,
            )
        )

    outcome = parse_config(payload, filename)

    findings.extend(secrets_detector.detect_secrets(payload, filename))

    if outcome.data is not None:
        findings.extend(permission_analyzer.analyze_permissions(outcome.data, filename))
    else:
        findings.extend(permission_analyzer.analyze_permissions_text(payload, filename))
        findings.append(
            Finding(
                rule_id="GEN-003",
                title="Configuration could not be parsed",
                severity="low",
                category="Hygiene",
                description=(
                    "Structural checks were skipped because the file is not valid JSON, YAML, "
                    "TOML or .env. Text patterns were still applied."
                ),
                evidence=outcome.error,
                remediation="Fix the syntax so permission-level analysis can run.",
                location=filename,
            )
        )

    findings.extend(_hygiene_findings(payload, filename))
    findings = _dedupe(findings)

    config_keys = tuple(sorted(str(k) for k in (outcome.data or {})))[:40]
    return _finalise(
        filename,
        outcome.detected_format or suffix or "text",
        findings,
        "parsed" if outcome.parsed else "text-only",
        guard_note,
        config_keys,
    )


def _finalise(
    source_name: str,
    source_format: str,
    findings: list[Finding],
    notes: str,
    guard_note: str = "",
    config_keys: tuple[str, ...] = (),
) -> ScanResult:
    findings.sort(key=finding_sort_key)
    score = posture_score(findings)
    combined_notes = " · ".join(part for part in (notes, guard_note) if part)
    return ScanResult(
        source_name=source_name,
        source_format=source_format,
        findings=tuple(findings),
        score=score,
        grade=grade_for(score),
        config_keys=config_keys,
        notes=combined_notes,
    )


def scan_many(payloads: list[tuple[str, str]]) -> list[ScanResult]:
    """Scan several ``(filename, text)`` pairs."""
    return [scan_config(text, filename) for filename, text in payloads]


def aggregate(results: list[ScanResult]) -> dict[str, Any]:
    """Aggregate metrics across a batch of scans."""
    all_findings = [finding for result in results for finding in result.findings]
    scores = [result.score for result in results]
    return {
        "scans": len(results),
        "findings": len(all_findings),
        "severity_counts": severity_counts(all_findings),
        "risk_index": risk_index(all_findings),
        "average_score": int(round(sum(scores) / len(scores))) if scores else 0,
        "worst_score": min(scores) if scores else 0,
    }
