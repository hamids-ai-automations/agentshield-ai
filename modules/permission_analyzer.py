"""Excessive-permission and governance checks for agent configurations.

Two entry points:

``analyze_permissions(config)``
    Structural analysis of a parsed mapping (JSON / YAML / TOML).

``analyze_permissions_text(text)``
    Regex fallback for configurations that could not be parsed, so a broken
    YAML file still produces useful findings instead of an error page.

Neither function executes, imports or evaluates the configuration.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from modules.models import Finding

_OWASP_EXCESSIVE = "LLM08:2025 – Excessive Agency"

_PERMISSION_HINTS = ("permission", "scope", "capabilit", "privilege", "acl", "role")
_TOOL_HINTS = ("tool", "function", "action", "plugin", "skill")
_SHELL_HINTS = ("shell", "exec", "bash", "terminal", "command", "subprocess", "powershell")
_PATH_HINTS = ("path", "dir", "folder", "root", "workdir", "mount")
_LOG_HINTS = ("log", "audit", "telemetry", "trace", "monitor")
_APPROVAL_HINTS = (
    "auto_approve",
    "autonomous",
    "require_approval",
    "human_in_the_loop",
    "human_approval",
    "skip_approval",
    "approval_required",
)
_SANDBOX_HINTS = ("sandbox", "isolated", "container", "jail", "restricted_execution")

_WILDCARD_VALUES = {"*", "all", "any", "everything", "full", "unrestricted", "root"}
_UNRESTRICTED_PATHS = {"/", "\\", "~", "*", "c:\\", "c:/", "/*", "**", "./**"}
_DANGEROUS_EGRESS = {"*", "0.0.0.0/0", "any", "unrestricted", "all"}

_FALSE_STRINGS = {"false", "no", "off", "0", "disabled", "none", "null"}

# Values shaped like a secret reference ("${env:KEY}", "{{ secrets.KEY }}",
# "<your-key>") rather than a literal credential.
_REFERENCE_PATTERN = re.compile(r"^(\$\{[^}]*\}|\{\{[^}]*\}\}|<[^>]*>)$")

_ITERATION_KEYS = ("max_iterations", "max_steps", "max_turns", "max_loops", "recursion_limit")


def _flatten(node: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    """Yield ``(dotted_path, value)`` for every leaf, including list items."""
    if isinstance(node, Mapping):
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            yield from _flatten(value, child)
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node):
            child = f"{path}[{index}]"
            yield from _flatten(value, child)
    else:
        yield path, node


def _norm(value: Any) -> str:
    return str(value).strip().lower()


def _is_enabled(value: Any) -> bool:
    """Interpret a config value as "feature switched on"."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return _norm(value) not in _FALSE_STRINGS and _norm(value) not in {"", "none"}
    return False


def _is_disabled(value: Any) -> bool:
    return not _is_enabled(value)


def _path_has(path: str, hints: tuple[str, ...]) -> bool:
    lowered = path.lower()
    return any(hint in lowered for hint in hints)


def _collect_scopes(config: Mapping[str, Any]) -> list[str]:
    scopes: list[str] = []
    for path, value in _flatten(config):
        if not _path_has(path, _PERMISSION_HINTS):
            continue
        if isinstance(value, str):
            scopes.append(f"{path}={value}")
    return scopes


_WILDCARD_VALUE_PATTERN = re.compile(
    r"^(?:\*+|\*\s*/\s*\*|all|any|everything|unrestricted|full|root|admin|superuser)$"
)


def _is_wildcard_scope(scope: str) -> bool:
    """True only when the *value* is a catch-all token.

    Matching on the whole ``path=value`` string produced false positives: an
    egress ``allowlist`` contains the substring ``all`` but is not a wildcard.
    """
    _, _, value = scope.partition("=")
    return bool(_WILDCARD_VALUE_PATTERN.match(_norm(value)))


def _collect_tools(config: Mapping[str, Any]) -> list[str]:
    tools: list[str] = []
    for path, value in _flatten(config):
        if not _path_has(path, _TOOL_HINTS):
            continue
        if isinstance(value, str) and value.strip():
            tools.append(f"{path}={value}")
    return tools


def _get_any(config: Mapping[str, Any], names: tuple[str, ...]) -> list[tuple[str, Any]]:
    """Return every leaf whose final key segment matches one of ``names``."""
    hits: list[tuple[str, Any]] = []
    for path, value in _flatten(config):
        leaf = re.split(r"[.\[\]]", path)[-1] if path else ""
        if leaf.lower() in names:
            hits.append((path, value))
    return hits


def analyze_permissions(
    config: Mapping[str, Any] | None, filename: str = ""
) -> list[Finding]:
    """Return excessive-agency findings for a parsed configuration."""
    if not config:
        return []

    prefix = f"{filename}: " if filename else ""
    findings: list[Finding] = []

    # ---------------------------------------------------------------- wildcards
    wildcard_scopes = [scope for scope in _collect_scopes(config) if _is_wildcard_scope(scope)]
    if wildcard_scopes:
        findings.append(
            Finding(
                rule_id="PERM-001",
                title="Wildcard permission scope granted",
                severity="critical",
                category="Excessive agency",
                description=(
                    "The agent is granted a catch-all scope (``*``/``all``). Any tool the "
                    "platform adds later is implicitly authorised, which removes least "
                    "privilege as a control."
                ),
                evidence="; ".join(sorted(wildcard_scopes)[:4]),
                remediation=(
                    "Replace wildcards with an explicit, enumerated scope list sized to the "
                    "task, and re-review it whenever a tool is added."
                ),
                location=prefix + "permissions",
                owasp_ref=_OWASP_EXCESSIVE,
            )
        )

    # ------------------------------------------------------------- shell access
    shell_hits = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if _path_has(path, _SHELL_HINTS) and _is_enabled(value)
    ]
    if shell_hits:
        findings.append(
            Finding(
                rule_id="PERM-002",
                title="Command execution capability enabled",
                severity="critical",
                category="Excessive agency",
                description=(
                    "A shell / code execution tool is enabled for the agent. Combined with a "
                    "prompt injection this becomes remote code execution on the host."
                ),
                evidence="; ".join(sorted(shell_hits)[:4]),
                remediation=(
                    "Disable shell access for read-only assistants. Where it is required, run "
                    "in an ephemeral sandbox with an egress allowlist and mandatory approval."
                ),
                location=prefix + "capabilities",
                owasp_ref="LLM06:2025 – Excessive Agency / RCE",
            )
        )

    # -------------------------------------------------------- filesystem scope
    path_hits = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if _path_has(path, _PATH_HINTS) and _norm(value) in _UNRESTRICTED_PATHS
    ]
    if path_hits:
        findings.append(
            Finding(
                rule_id="PERM-003",
                title="Unrestricted filesystem access",
                severity="high",
                category="Excessive agency",
                description=(
                    "A filesystem scope points at the drive root or home directory, so the "
                    "agent can read credentials and overwrite unrelated files."
                ),
                evidence="; ".join(sorted(path_hits)[:4]),
                remediation=(
                    "Mount a dedicated working directory and pass it as the only allowed path. "
                    "Keep secrets outside that tree."
                ),
                location=prefix + "filesystem",
                owasp_ref=_OWASP_EXCESSIVE,
            )
        )

    # ---------------------------------------------------- human-in-the-loop off
    approval_hits: list[str] = []
    for path, value in _flatten(config):
        leaf = re.split(r"[.\[\]]", path)[-1].lower() if path else ""
        if leaf not in _APPROVAL_HINTS:
            continue
        if leaf in {"require_approval", "human_in_the_loop", "human_approval", "approval_required"}:
            if _is_disabled(value):
                approval_hits.append(f"{path}={value}")
        elif leaf in {"auto_approve", "autonomous", "skip_approval"} and _is_enabled(value):
            approval_hits.append(f"{path}={value}")
    if approval_hits:
        findings.append(
            Finding(
                rule_id="PERM-004",
                title="Human approval bypassed for tool calls",
                severity="critical",
                category="Governance",
                description=(
                    "Tool execution is auto-approved, so a single injected instruction can "
                    "trigger irreversible actions (payments, deletions, emails) without review."
                ),
                evidence="; ".join(sorted(approval_hits)[:4]),
                remediation=(
                    "Require explicit approval for any destructive or outbound action. Keep "
                    "auto-approval only for read-only tools."
                ),
                location=prefix + "approval",
                owasp_ref="LLM06:2025 – Excessive Agency",
            )
        )

    # ------------------------------------------------------------- sandbox off
    sandbox_hits = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if _path_has(path, _SANDBOX_HINTS) and _is_disabled(value)
    ]
    if sandbox_hits:
        findings.append(
            Finding(
                rule_id="PERM-005",
                title="Execution sandbox disabled",
                severity="critical",
                category="Governance",
                description=(
                    "Sandboxing is explicitly turned off, so generated code or shell commands "
                    "run with the host process's full privileges."
                ),
                evidence="; ".join(sorted(sandbox_hits)[:4]),
                remediation="Enable the runtime's sandbox and pin the base image digest.",
                location=prefix + "runtime",
                owasp_ref=_OWASP_EXCESSIVE,
            )
        )

    # --------------------------------------------------------- network egress
    egress_hits = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if any(h in path.lower() for h in ("egress", "allowed_host", "allowlist", "network", "outbound"))
        and _norm(value) in _DANGEROUS_EGRESS
    ]
    if egress_hits:
        findings.append(
            Finding(
                rule_id="PERM-006",
                title="Unrestricted network egress",
                severity="high",
                category="Excessive agency",
                description=(
                    "Outbound network access is allow-all, which gives an injection path a "
                    "direct exfiltration channel to an attacker-controlled host."
                ),
                evidence="; ".join(sorted(egress_hits)[:4]),
                remediation=(
                    "Switch to a deny-by-default egress allowlist with the specific API hosts "
                    "the agent needs."
                ),
                location=prefix + "network",
                owasp_ref="LLM01:2025 – Prompt Injection",
            )
        )

    # ------------------------------------------------------------ tool allowlist
    tools = _collect_tools(config)
    has_allowlist = any(
        "allow" in path.lower() or "deny" in path.lower() or "blocked" in path.lower()
        for path, _ in _flatten(config)
    )
    if tools and not has_allowlist:
        findings.append(
            Finding(
                rule_id="PERM-007",
                title="Tools registered without an allow/deny list",
                severity="medium",
                category="Governance",
                description=(
                    "Tools are declared but no allowlist or denylist is configured, so the "
                    "model decides which capability to invoke at runtime."
                ),
                evidence=f"{len(tools)} tool entries, 0 allow/deny entries",
                remediation=(
                    "Declare an explicit tool allowlist per agent role and deny destructive "
                    "tools by default."
                ),
                location=prefix + "tools",
                owasp_ref=_OWASP_EXCESSIVE,
            )
        )

    # -------------------------------------------------------------- iterations
    iteration_values = _get_any(config, _ITERATION_KEYS)
    unbounded: list[str] = []
    for path, value in iteration_values:
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            continue
        if numeric <= 0 or numeric > 50:
            unbounded.append(f"{path}={value}")
    if tools and not iteration_values:
        unbounded.append("max_iterations not set")
    if unbounded:
        findings.append(
            Finding(
                rule_id="PERM-008",
                title="Loop or iteration limit missing or too high",
                severity="medium",
                category="Governance",
                description=(
                    "An autonomous loop without a tight iteration cap can burn budget and "
                    "amplify a single injected instruction into many tool calls."
                ),
                evidence="; ".join(unbounded[:4]),
                remediation="Set an explicit cap (<= 15 for interactive agents) plus a token budget.",
                location=prefix + "runtime",
                owasp_ref="LLM10:2025 – Unbounded Consumption",
            )
        )

    # ------------------------------------------------------------- audit trail
    log_hits = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if _path_has(path, _LOG_HINTS) and _is_disabled(value)
    ]
    if log_hits:
        findings.append(
            Finding(
                rule_id="PERM-009",
                title="Logging or audit trail disabled",
                severity="medium",
                category="Observability",
                description=(
                    "Tracing is switched off, so an incident cannot be reconstructed and "
                    "governance evidence is unavailable."
                ),
                evidence="; ".join(sorted(log_hits)[:4]),
                remediation="Enable structured logging with prompt, tool-call and outcome events; retain 90+ days.",
                location=prefix + "logging",
                owasp_ref="LLM09:2025 – Misinformation (traceability)",
            )
        )

    # ------------------------------------------------- credential passthrough
    credential_keys: list[str] = []
    for path, value in _flatten(config):
        if not isinstance(value, str) or len(value.strip()) < 16:
            continue
        lowered = path.lower()
        if not any(
            token in lowered
            for token in ("env", "secret", "credential", "api_key", "apikey", "password", "auth")
        ):
            continue
        # Values that are references (not literals) are the safe pattern.
        if _REFERENCE_PATTERN.match(value.strip()):
            continue
        credential_keys.append(f"{path}=<literal>")
    if credential_keys:
        findings.append(
            Finding(
                rule_id="PERM-010",
                title="Credential injected into agent context",
                severity="high",
                category="Secrets exposure",
                description=(
                    "Credentials are passed straight into the model context or environment "
                    "block, where they can be echoed back in a completion."
                ),
                evidence="; ".join(sorted(credential_keys)[:4]),
                remediation=(
                    "Keep credentials in the tool runtime, never in the prompt or agent env. "
                    "Use short-lived, scoped tokens brokered per tool call."
                ),
                location=prefix + "credentials",
                owasp_ref="LLM02:2025 – Sensitive Information Disclosure",
            )
        )

    # ----------------------------------------------------------- elevated role
    elevated = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if isinstance(value, str)
        and any(hint in path.lower() for hint in ("role", "principal", "identity"))
        and _norm(value) in {"admin", "administrator", "root", "superuser", "owner"}
    ]
    if elevated:
        findings.append(
            Finding(
                rule_id="PERM-011",
                title="Agent runs with an administrator identity",
                severity="high",
                category="Excessive agency",
                description=(
                    "The agent impersonates an admin principal, so every downstream system "
                    "trusts it with the widest possible rights."
                ),
                evidence="; ".join(sorted(elevated)[:4]),
                remediation="Create a dedicated least-privilege service identity per agent.",
                location=prefix + "identity",
                owasp_ref=_OWASP_EXCESSIVE,
            )
        )

    # -------------------------------------------------------- guardrails absent
    system_prompt = ""
    for path, value in _flatten(config):
        if path.lower().endswith(("system_prompt", "instructions", "persona")) and isinstance(value, str):
            system_prompt = value
            break
    if tools and len(system_prompt.strip()) < 40:
        findings.append(
            Finding(
                rule_id="PERM-012",
                title="No meaningful system prompt / guardrail text",
                severity="medium",
                category="Governance",
                description=(
                    "The agent has tools but only a stub system prompt, leaving no instruction "
                    "hierarchy for the model to fall back on when it meets injected text."
                ),
                evidence=f"system prompt length: {len(system_prompt.strip())} chars",
                remediation=(
                    "Add a system prompt that defines scope, refusal rules, tool-use limits "
                    "and treats tool output as untrusted data."
                ),
                location=prefix + "prompt",
                owasp_ref="LLM01:2025 – Prompt Injection",
            )
        )

    # -------------------------------------------------- preview / experimental
    preview_models = [
        f"{path}={value}"
        for path, value in _flatten(config)
        if isinstance(value, str) and re.search(r"(preview|experimental|alpha|beta|nightly)", value, re.I)
    ]
    if preview_models:
        findings.append(
            Finding(
                rule_id="PERM-013",
                title="Preview or experimental model in production config",
                severity="low",
                category="Hygiene",
                description=(
                    "A preview model endpoint has no stability or safety commitments, so "
                    "behaviour can change without notice."
                ),
                evidence="; ".join(sorted(preview_models)[:3]),
                remediation="Pin a generally available model version and review it quarterly.",
                location=prefix + "model",
                owasp_ref="",
            )
        )

    # ------------------------------------------------------ data retention gap
    retention_declared = any(
        any(hint in path.lower() for hint in ("retention", "pii", "redact", "data_policy", "privacy"))
        for path, _ in _flatten(config)
    )
    if not retention_declared:
        findings.append(
            Finding(
                rule_id="PERM-014",
                title="No data-retention or PII policy declared",
                severity="low",
                category="Governance",
                description=(
                    "Nothing in the configuration states how long prompts and tool outputs are "
                    "kept, or whether PII is redacted before storage."
                ),
                evidence="retention / pii keys not found",
                remediation=(
                    "Declare a retention window and a redaction policy, then enforce it in the "
                    "logging layer rather than trusting the model."
                ),
                location=prefix + "policy",
                owasp_ref="LLM02:2025 – Sensitive Information Disclosure",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Text fallback
# ---------------------------------------------------------------------------

_TEXT_PATTERNS: tuple[tuple[str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "PERM-001",
        "Wildcard permission scope granted",
        "critical",
        "permissions / scopes",
        re.compile(
            r"(?im)[\"']?(permissions?|scopes?|capabilit(?:y|ies))[\"']?\s*[:=]\s*\[?\s*[\"']?(\*|all)\b"
        ),
        "Replace the wildcard with an enumerated scope list.",
    ),
    (
        "PERM-002",
        "Command execution capability enabled",
        "critical",
        "tools",
        re.compile(r"(?im)[\"']?(shell|bash|exec|terminal|subprocess|powershell)[\"']?\s*[:=]\s*(true|yes|on|enabled)"),
        "Disable shell access or move it behind a sandbox with approval.",
    ),
    (
        "PERM-004",
        "Human approval bypassed for tool calls",
        "critical",
        "approval",
        re.compile(
            r"(?im)[\"']?(auto_approve|autonomous|skip_approval)[\"']?\s*[:=]\s*(true|yes|on)\b"
            r"|[\"']?(require_approval|human_in_the_loop)[\"']?\s*[:=]\s*(false|no|off)"
        ),
        "Require approval for destructive or outbound actions.",
    ),
    (
        "PERM-005",
        "Execution sandbox disabled",
        "critical",
        "runtime",
        re.compile(r"(?im)[\"']?(sandbox|isolated|jail)[\"']?\s*[:=]\s*(false|no|off|disabled)"),
        "Enable the sandbox and pin the runtime image.",
    ),
    (
        "PERM-006",
        "Unrestricted network egress",
        "high",
        "network",
        re.compile(
            r"(?im)[\"']?(allowed_hosts?|egress|allowlist|outbound)[\"']?\s*[:=]\s*\[?\s*[\"']?(\*|0\.0\.0\.0/0|any)\b"
        ),
        "Use a deny-by-default egress allowlist.",
    ),
)


def analyze_permissions_text(text: str, filename: str = "") -> list[Finding]:
    """Regex fallback used when the configuration could not be parsed."""
    if not text or not text.strip():
        return []
    prefix = f"{filename}: " if filename else ""
    findings: list[Finding] = []
    for rule_id, title, severity, category, pattern, remediation in _TEXT_PATTERNS:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            snippet = " ".join(match.group(0).split())[:80]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category="Excessive agency" if category != "runtime" else "Governance",
                    description=(
                        "Detected by text pattern matching because the file could not be parsed "
                        "into a structured configuration."
                    ),
                    evidence=snippet,
                    remediation=remediation,
                    location=f"{prefix}line {line} ({category})",
                    owasp_ref=_OWASP_EXCESSIVE,
                )
            )
            break  # one finding per rule is enough for the fallback path
    return findings
