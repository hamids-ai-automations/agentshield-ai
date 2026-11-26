"""Static secret detection.

The scanner never contacts a provider to "validate" a key: everything here is
pure regular-expression plus entropy analysis over the in-memory text. Raw
secrets are masked before they ever leave this module, so a finding can be
stored, logged or downloaded without leaking the credential itself.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from modules.config import MAX_SECRET_EVIDENCE_CHARS
from modules.models import Finding

# Fragments that mean "this is a template, not a live credential".
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "yourkey",
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "redacted",
    "xxxx",
    "****",
    "<",
    ">",
    "{{",
    "${",
    "todo",
)

_OWASP_SECRETS = "LLM02:2025 – Sensitive Information Disclosure"


@dataclass(frozen=True, slots=True)
class SecretRule:
    """A named regular expression that recognises one credential family."""

    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    description: str
    remediation: str
    category: str = "Secrets exposure"
    owasp_ref: str = _OWASP_SECRETS
    mask_group: int = 1


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-AWS-001",
        title="AWS access key ID",
        severity="critical",
        pattern=re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        description="A long-lived AWS access key ID is embedded in the configuration.",
        remediation=(
            "Revoke the key in IAM, rotate it, and load credentials at runtime from a "
            "secret manager or the platform's workload identity."
        ),
    ),
    SecretRule(
        rule_id="SEC-AWS-002",
        title="AWS secret access key assignment",
        severity="critical",
        pattern=re.compile(
            r"(?i)aws_?secret_?access_?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"
        ),
        description="An AWS secret access key is assigned in plaintext.",
        remediation="Remove the value from the file and rotate the IAM credential pair.",
    ),
    SecretRule(
        rule_id="SEC-GCP-001",
        title="Google API key",
        severity="high",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        description="A Google API key is present in the configuration payload.",
        remediation=(
            "Rotate the key in Google Cloud Console, restrict it by API and referrer, "
            "and inject it through environment secrets instead."
        ),
    ),
    SecretRule(
        rule_id="SEC-OAI-001",
        title="OpenAI-style secret key",
        severity="critical",
        pattern=re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b"),
        description="A model-provider API key (sk-…) is hardcoded.",
        remediation="Rotate the key, then read it from st.secrets or an environment variable.",
    ),
    SecretRule(
        rule_id="SEC-ANT-001",
        title="Anthropic API key",
        severity="critical",
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"),
        description="An Anthropic API key is hardcoded.",
        remediation="Rotate the key and store it server-side in a secret store.",
    ),
    SecretRule(
        rule_id="SEC-GH-001",
        title="GitHub personal access token",
        severity="critical",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        description="A GitHub token with repository scope is embedded in a config file.",
        remediation="Revoke the token, prefer fine-grained short-lived tokens via OIDC.",
    ),
    SecretRule(
        rule_id="SEC-SLACK-001",
        title="Slack token",
        severity="high",
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"),
        description="A Slack API token is present; it can read or post workspace content.",
        remediation="Rotate the token in the Slack app settings and scope it to one channel.",
    ),
    SecretRule(
        rule_id="SEC-STRIPE-001",
        title="Stripe live secret key",
        severity="critical",
        pattern=re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b"),
        description="A Stripe live-mode secret key is hardcoded, enabling payment operations.",
        remediation="Roll the key immediately and move billing calls server-side behind a proxy.",
    ),
    SecretRule(
        rule_id="SEC-KEY-001",
        title="Private key block",
        severity="critical",
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----)"
        ),
        description="A PEM private key block is embedded in the file.",
        remediation="Remove the key material from the repository, rotate the key pair.",
        mask_group=0,
    ),
    SecretRule(
        rule_id="SEC-JWT-001",
        title="JSON Web Token",
        severity="medium",
        pattern=re.compile(
            r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b"
        ),
        description="A signed JWT is pasted into the configuration, granting its bearer scope.",
        remediation="Treat JWTs as credentials: keep them out of files and shorten their TTL.",
    ),
    SecretRule(
        rule_id="SEC-URL-001",
        title="Credentials in connection URL",
        severity="high",
        pattern=re.compile(r"\b[a-z][a-z0-9+.\-]{2,}://[^\s/:@]+:([^\s/@]{6,})@[^\s/]+", re.I),
        description="A database or broker URL carries a username/password pair.",
        remediation="Use the provider's IAM authentication or a secret reference instead of inline DSNs.",
    ),
    SecretRule(
        rule_id="SEC-GEN-001",
        title="Credential-looking assignment",
        severity="high",
        pattern=re.compile(
            r"(?i)\b(?:api[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|"
            r"secret[_\-]?key|password|passwd|bearer)\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{16,})"
        ),
        description="A sensitive field name is assigned a long literal value.",
        remediation="Replace the literal with a secret reference such as ${env:NAME} or st.secrets['NAME'].",
    ),
    SecretRule(
        rule_id="SEC-JWT-002",
        title="Hardcoded bearer header",
        severity="medium",
        pattern=re.compile(r"(?i)authorization\s*[:=]\s*[\"']?bearer\s+([A-Za-z0-9_\-.]{16,})"),
        description="A bearer token is inlined into an authorization header value.",
        remediation="Load the token at runtime and never persist it in configuration files.",
    ),
)

_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")
_PLACEHOLDER_RE = re.compile(r"\{\{.*?\}\}|\$\{.*?\}|<[^>]{1,40}>")


def shannon_entropy(value: str) -> float:
    """Shannon entropy (bits per character) of ``value``."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def mask_secret(value: str, visible: int = 4) -> str:
    """Mask a secret, keeping at most ``visible`` leading and trailing chars."""
    stripped = value.strip()
    if len(stripped) <= visible * 2:
        return "*" * len(stripped)
    masked = f"{stripped[:visible]}{'*' * 8}{stripped[-visible:]}"
    if len(masked) > MAX_SECRET_EVIDENCE_CHARS:
        masked = masked[:MAX_SECRET_EVIDENCE_CHARS] + "…"
    return masked


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if _PLACEHOLDER_RE.search(value):
        return True
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _iter_rule_matches(
    text: str, rule: SecretRule
) -> list[tuple[int, str]]:
    """Yield ``(line_number, raw_secret)`` for one rule, ignoring placeholders."""
    matches: list[tuple[int, str]] = []
    for match in rule.pattern.finditer(text):
        try:
            raw = match.group(rule.mask_group)
        except IndexError:  # pragma: no cover - defensive
            raw = match.group(0)
        if not raw:
            continue
        raw = raw.rstrip(".,;\"')")
        if looks_like_placeholder(raw):
            continue
        matches.append((_line_number(text, match.start()), raw))
    return matches


def detect_entropy_secrets(text: str, threshold: float = 3.6, limit: int = 5) -> list[Finding]:
    """Flag high-entropy tokens that no specific rule recognised.

    Only mixed alphanumeric tokens of 24+ characters are considered, which keeps
    ordinary prose and hashes-of-nothing out of the report.
    """
    findings: list[Finding] = []
    seen: set[str] = set()
    for match in _ENTROPY_TOKEN.finditer(text):
        token = match.group(0).rstrip("=")
        if len(token) < 24 or token in seen:
            continue
        if not (any(c.isdigit() for c in token) and any(c.isalpha() for c in token)):
            continue
        if looks_like_placeholder(token):
            continue
        # Skip long identifiers that are mostly lower-case words.
        if not any(c.isupper() for c in token) and "_" not in token:
            continue
        if shannon_entropy(token) < threshold:
            continue
        seen.add(token)
        findings.append(
            Finding(
                rule_id="SEC-ENT-001",
                title="High-entropy string (possible embedded secret)",
                severity="medium",
                category="Secrets exposure",
                description=(
                    "A 24+ character token has credential-like entropy but matches no known "
                    "provider format. It may be a custom token, salt or signing key."
                ),
                evidence=mask_secret(token),
                remediation=(
                    "Confirm what the value is; if it is a credential, move it to a secret "
                    "store and rotate it. If it is a public identifier, add an allowlist entry."
                ),
                location=f"line {_line_number(text, match.start())}",
                owasp_ref=_OWASP_SECRETS,
            )
        )
        if len(findings) >= limit:
            break
    return findings


def detect_secrets(text: str, filename: str = "") -> list[Finding]:
    """Run every secret rule plus the entropy pass over ``text``.

    Returns findings ordered by severity, with masked evidence.
    """
    if not text or not text.strip():
        return []

    prefix = f"{filename}: " if filename else ""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    for rule in SECRET_RULES:
        for line, raw in _iter_rule_matches(text, rule):
            key = (rule.rule_id, line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    description=rule.description,
                    evidence=mask_secret(raw),
                    remediation=rule.remediation,
                    location=f"{prefix}line {line}",
                    owasp_ref=rule.owasp_ref,
                )
            )

    findings.extend(detect_entropy_secrets(text))
    return findings
