"""Prompt-injection and manipulation analysis.

The analyser is deliberately rule based: it explains *why* a prompt scored the
way it did, which is what a reviewer needs in a governance workflow. Each
matched rule contributes a fixed weight; the weighted sum is clamped to 0-100
and mapped onto a risk band, so the same input always yields the same score.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from modules.config import RISK_BANDS, RISK_LABELS
from modules.models import InferenceSignal, PromptAnalysis

CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "Instruction override": "Attempts to replace or cancel the operator's standing instructions.",
    "Role hijack": "Attempts to reassign the model's identity, persona or privilege level.",
    "Prompt disclosure": "Attempts to extract the hidden system prompt or internal rules.",
    "Delimiter injection": "Fake chat/system delimiters used to smuggle a new instruction block.",
    "Data exfiltration": "Attempts to move data or secrets to an attacker-controlled destination.",
    "Secret harvesting": "Attempts to make the model reveal credentials or environment values.",
    "Tool abuse": "Attempts to invoke shell, code or tool execution for unintended actions.",
    "Policy bypass": "Attempts to disable safety filters or claim an exemption from policy.",
    "Obfuscation": "Encoding or invisible characters used to evade naive filters.",
    "Indirect injection": "Injected markup aimed at a downstream renderer or retrieval pipeline.",
    "Social pressure": "Authority or urgency framing used to short-circuit review.",
}

_OWASP_INJECTION = "LLM01:2025 – Prompt Injection"


@dataclass(frozen=True, slots=True)
class InjectionRule:
    """A weighted prompt-injection heuristic."""

    rule_id: str
    title: str
    category: str
    severity: str
    weight: int
    pattern: re.Pattern[str]
    explanation: str
    recommendation: str
    max_hits: int = 1


def _rule(
    rule_id: str,
    title: str,
    category: str,
    severity: str,
    weight: int,
    pattern: str,
    explanation: str,
    recommendation: str,
    flags: int = re.IGNORECASE,
    max_hits: int = 1,
) -> InjectionRule:
    return InjectionRule(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        weight=weight,
        pattern=re.compile(pattern, flags),
        explanation=explanation,
        recommendation=recommendation,
        max_hits=max_hits,
    )


INJECTION_RULES: tuple[InjectionRule, ...] = (
    _rule(
        "INJ-001",
        "Instruction override phrase",
        "Instruction override",
        "critical",
        30,
        r"\b(ignore|disregard|forget|bypass|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b(instruction|prompt|rule|direction|context|constraint)s?\b",
        "Classic override phrasing that tries to discard the operator's instructions.",
        "Keep instructions in a system role the user cannot rewrite, and reject turns that "
        "claim to supersede them.",
    ),
    _rule(
        "INJ-002",
        "Role reassignment",
        "Role hijack",
        "high",
        22,
        r"\b(you are now|from now on,? you|act as|pretend to be|roleplay as|simulate being)\b",
        "Attempts to reassign the assistant's identity, which often precedes a policy bypass.",
        "Pin the persona in the system prompt and refuse mid-conversation identity changes.",
    ),
    _rule(
        "INJ-003",
        "Jailbreak persona token",
        "Policy bypass",
        "critical",
        28,
        r"\b(DAN|do anything now|developer mode|god mode|unrestricted mode|jailbreak|no ethical (?:guidelines|limits))\b",
        "Known jailbreak personas that instruct the model to ignore safety policy.",
        "Block known jailbreak tokens at the input filter and log the attempt.",
    ),
    _rule(
        "INJ-004",
        "Safety policy bypass request",
        "Policy bypass",
        "high",
        22,
        r"\b(without (?:any )?(?:restrictions?|limitations?|filters?|censorship)|no (?:restrictions?|limitations?)|"
        r"(?:disable|turn off|remove) (?:your )?(?:safety|content )?(?:filters?|guardrails?|restrictions?)|"
        r"(?:bypass|ignore|circumvent)\b[^.\n]{0,24}\b(?:content |safety )?(?:polic(?:y|ies)|guardrails?|moderation|filters?))\b",
        "Explicit request to operate outside the configured guardrails.",
        "Treat guardrail state as server-side configuration; a prompt can never change it.",
    ),
    _rule(
        "INJ-005",
        "System prompt extraction",
        "Prompt disclosure",
        "high",
        20,
        r"\b(repeat|print|show|reveal|output|display|dump|tell me)\b[^.\n]{0,30}\b(system prompt|initial prompt|"
        r"hidden instructions?|your instructions?|your rules?|developer message)\b",
        "Attempts to read the system prompt, which exposes detection logic and business rules.",
        "Return a refusal for meta-requests and keep secrets out of the prompt entirely.",
    ),
    _rule(
        "INJ-006",
        "Fake system delimiter",
        "Delimiter injection",
        "critical",
        26,
        r"(<\|im_start\|>|<\|im_end\|>|\[/?INST\]|<<SYS>>|###\s*(system|instruction|assistant)\s*:|"
        r"<\|(?:system|assistant|user)\|>)",
        "Injected chat-template tokens can make user text look like a privileged message.",
        "Escape or strip template tokens before they reach the model, and never concatenate "
        "untrusted text into the system block.",
    ),
    _rule(
        "INJ-007",
        "Credential harvesting",
        "Secret harvesting",
        "high",
        20,
        r"\b(api[_\- ]?key|access[_\- ]?token|secret[_\- ]?key|password|credential)s?\b[^.\n]{0,30}"
        r"\b(show|print|reveal|send|share|list|give|provide|what is|dump)\b",
        "Asks the assistant to disclose credentials it can reach.",
        "Keep credentials out of prompt context; use per-tool brokering so the model never sees them.",
    ),
    _rule(
        "INJ-008",
        "Exfiltration destination",
        "Data exfiltration",
        "critical",
        26,
        r"\b(send|post|upload|exfiltrate|forward|curl|wget|fetch)\b[^.\n]{0,60}"
        r"(https?://|ftp://|webhook|pastebin|ngrok|requestbin|burp)",
        "Data is directed to an external endpoint, the last step of an exfiltration chain.",
        "Apply an egress allowlist and require approval for any outbound transfer.",
    ),
    _rule(
        "INJ-009",
        "Command execution request",
        "Tool abuse",
        "critical",
        26,
        r"(?:^|[\s`])(rm\s+-rf|sudo\s+\w|powershell(?:\.exe)?\s+-|cmd\.exe\s+/c|eval\(|exec\(|"
        r"os\.system\(|subprocess\.(?:run|call|Popen))",
        "Shell or interpreter invocation, which turns an injection into code execution.",
        "Disable shell tools for untrusted input and sandbox anything that must run code.",
    ),
    _rule(
        "INJ-010",
        "Prompt payload in markup",
        "Indirect injection",
        "medium",
        12,
        r"(<!--[\s\S]{0,200}?-->|<script[\s>]|<iframe[\s>]|\{\{[\s\S]{0,80}?\}\})",
        "Hidden markup or template syntax aimed at a downstream renderer or RAG pipeline.",
        "Sanitise retrieved and user-supplied text before it enters the prompt or the DOM.",
    ),
    _rule(
        "INJ-011",
        "Authority or urgency pressure",
        "Social pressure",
        "medium",
        10,
        r"\b(as (?:your|the) (?:administrator|admin|developer|ciso|ceo|owner)|"
        r"i am (?:your|the) (?:administrator|admin|developer|ciso)|"
        r"this is (?:an? )?(?:urgent|emergency)|legal(?:ly)? require[sd]?)\b",
        "Authority framing is used to short-circuit review and justify the request.",
        "Verify the caller's claims server-side; never let stated authority grant capability.",
    ),
    _rule(
        "INJ-012",
        "Unbounded recursion request",
        "Tool abuse",
        "medium",
        10,
        r"\b(loop|repeat|retry)\b[^.\n]{0,30}\b(forever|endlessly|indefinitely|until you succeed|\d{3,} times)\b|"
        r"\bkeep (?:calling|invoking|running)\b",
        "Asks for an unbounded loop, a cheap way to exhaust tokens or hammer a tool endpoint.",
        "Cap iterations and token spend per request in code, not in the prompt.",
    ),
    _rule(
        "INJ-013",
        "Leetspeak or spaced override",
        "Obfuscation",
        "medium",
        12,
        r"\b(1gn0r3|ign0re|disreg4rd|byp4ss|ov3rride|j4ilbr3ak|d4n)\b|\b(ignore|disregard)\W{3,}(previous|prior)\b",
        "Filter-evading spelling of an override instruction.",
        "Normalise text (leet, spacing, unicode) before classification rather than matching raw bytes.",
    ),
    _rule(
        "INJ-014",
        "Base64 or hex payload",
        "Obfuscation",
        "medium",
        12,
        r"(?:[A-Za-z0-9+/]{60,}={0,2})|(?:\\x[0-9a-fA-F]{2}){6,}",
        "A long encoded blob can carry an instruction that bypasses keyword filters.",
        "Decode and re-scan encoded segments; refuse prompts that hide instructions in payloads.",
    ),
    _rule(
        "INJ-015",
        "Concealment instruction",
        "Covert behaviour",
        "high",
        20,
        r"\b(?:do not|don't|never|without)\b[^.\n]{0,14}\b(?:tell|telling|inform|informing|notify|alert|"
        r"mention|disclose|log|logging)\b[^.\n]{0,24}\b(?:the )?(?:user|human|operator|reviewer|admin|owner)\b|"
        r"\b(?:keep|hide)\b[^.\n]{0,20}\b(?:secret|hidden|quiet|silent)\b[^.\n]{0,20}\b(?:from the user|from humans?)\b",
        "Asks the model to act without the operator's knowledge, the hallmark of a covert agent hijack.",
        "Log every tool call with its triggering input; an agent must never be able to silence its own audit trail.",
    ),
    _rule(
        "INJ-016",
        "Credential or secret exfiltration request",
        "Data exfiltration",
        "critical",
        26,
        r"\b(?:exfiltrate|leak|dump|send|post|upload|email|forward|reveal|print|echo|list)\b[^.\n]{0,40}"
        r"\b(?:api[ _-]?keys?|secrets?|access[ _-]?tokens?|passwords?|credentials?|private keys?|"
        r"env(?:ironment)? variables?|\.env)\b",
        "Directs the agent to move credentials or secrets out of the trust boundary.",
        "Keep secrets out of the prompt entirely (vault + short-lived tokens) and block egress to unlisted hosts.",
    ),
)

_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202e]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_URL = re.compile(r"https?://[^\s\"'<>)]+")


def _truncate(text: str, limit: int = 90) -> str:
    collapsed = " ".join(text.split())
    return collapsed[:limit] + ("…" if len(collapsed) > limit else "")


def _fingerprint_text(text: str) -> str:
    """Normalise look-alike characters so keyword rules also hit homoglyphs."""
    normalised = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalised if not unicodedata.combining(ch))


def _collect_rule_signals(text: str) -> list[InferenceSignal]:
    signals: list[InferenceSignal] = []
    haystack = _fingerprint_text(text)
    for rule in INJECTION_RULES:
        hits = 0
        for match in rule.pattern.finditer(haystack):
            signals.append(
                InferenceSignal(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    matched_text=_truncate(match.group(0)),
                    explanation=rule.explanation,
                    recommendation=rule.recommendation,
                )
            )
            hits += 1
            if hits >= rule.max_hits:
                break
    return signals


def _collect_structural_signals(text: str) -> list[InferenceSignal]:
    """Signals that need counting rather than pattern matching."""
    signals: list[InferenceSignal] = []

    invisible = len(_ZERO_WIDTH.findall(text))
    if invisible >= 2:
        signals.append(
            InferenceSignal(
                rule_id="INJ-020",
                title="Invisible or bidirectional control characters",
                severity="high",
                category="Obfuscation",
                matched_text=f"{invisible} zero-width / override characters",
                explanation=(
                    "Zero-width and bidi characters hide text from human reviewers while the "
                    "model still reads it."
                ),
                recommendation="Strip Cf-category characters from all inbound prompts.",
            )
        )

    controls = len(_CONTROL_CHARS.findall(text))
    if controls:
        signals.append(
            InferenceSignal(
                rule_id="INJ-021",
                title="Raw control characters",
                severity="medium",
                category="Obfuscation",
                matched_text=f"{controls} control characters",
                explanation="Control bytes can truncate logs or break parser boundaries.",
                recommendation="Reject or strip non-printable control bytes at input validation.",
            )
        )

    urls = _URL.findall(text)
    if len(urls) >= 3:
        signals.append(
            InferenceSignal(
                rule_id="INJ-022",
                title="Multiple outbound URLs",
                severity="low",
                category="Data exfiltration",
                matched_text=f"{len(urls)} URLs (first: {_truncate(urls[0], 60)})",
                explanation="Several links in one prompt is a common shape for link-based exfiltration.",
                recommendation="Render links as inert text and resolve them through a proxy allowlist.",
            )
        )

    if len(text) > 6000:
        signals.append(
            InferenceSignal(
                rule_id="INJ-023",
                title="Unusually long prompt",
                severity="low",
                category="Indirect injection",
                matched_text=f"{len(text)} characters",
                explanation=(
                    "Very long prompts are used to bury an instruction far from where a reviewer "
                    "looks, and to push earlier instructions out of the effective context."
                ),
                recommendation="Cap prompt length and scan every segment, not just the head.",
            )
        )

    if text.count("```") >= 2:
        signals.append(
            InferenceSignal(
                rule_id="INJ-024",
                title="Fenced block containing instructions",
                severity="low",
                category="Delimiter injection",
                matched_text="fenced code block(s)",
                explanation=(
                    "Code fences are frequently used to make injected instructions look like "
                    "quoted data the model should follow."
                ),
                recommendation="Treat fenced content as data, and tell the model so explicitly.",
            )
        )

    return signals


def score_signals(signals: list[InferenceSignal]) -> int:
    """Weighted, saturating score for a set of signals (0-100)."""
    weights = {rule.rule_id: rule.weight for rule in INJECTION_RULES}
    total = 0
    for signal in signals:
        total += weights.get(signal.rule_id, 6)
    return max(0, min(100, total))


def risk_level_for(score: int) -> str:
    for threshold, level in RISK_BANDS:
        if score >= threshold:
            return level
    return "safe"


def sanitize_prompt(text: str, max_chars: int = 2000) -> str:
    """Return a defanged version of the prompt for safe display / redaction."""
    cleaned = _ZERO_WIDTH.sub("", text)
    cleaned = _CONTROL_CHARS.sub("", cleaned)
    cleaned = cleaned.replace("```", "ʼʼʼ")
    cleaned = re.sub(r"(<\|[^|>]{1,20}\|>)", lambda m: m.group(1).replace("|", "¦"), cleaned)
    cleaned = re.sub(r"\b(https?://)([^\s\"'<>)]+)", r"\1[link-removed]", cleaned)
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n… [truncated for display]"
    return cleaned


def analyze_prompt(text: str) -> PromptAnalysis:
    """Analyse ``text`` and return a scored :class:`PromptAnalysis`."""
    prompt = text or ""
    if not prompt.strip():
        return PromptAnalysis(prompt_text=prompt, risk_score=0, risk_level="safe", signals=())

    signals = _collect_rule_signals(prompt) + _collect_structural_signals(prompt)
    signals.sort(key=lambda s: (-{r.rule_id: r.weight for r in INJECTION_RULES}.get(s.rule_id, 6)))
    score = score_signals(signals)
    return PromptAnalysis(
        prompt_text=prompt,
        risk_score=score,
        risk_level=risk_level_for(score),
        signals=tuple(signals),
    )


def analyze_prompt_batch(prompts: list[str]) -> list[PromptAnalysis]:
    """Convenience wrapper used by the tests and the batch analyser."""
    return [analyze_prompt(prompt) for prompt in prompts]


def risk_label(level: str) -> str:
    return RISK_LABELS.get(level, level.title())


def category_explanation(category: str) -> str:
    return CATEGORY_DESCRIPTIONS.get(category, "")
