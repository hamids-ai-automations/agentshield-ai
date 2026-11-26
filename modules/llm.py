"""Optional LLM provider bridge (Gemini / OpenAI compatible).

The app is fully functional offline: the assistant falls back to a deterministic
rule-based knowledge base when no key is configured or when the API call fails.
Keys are read from Streamlit secrets first, then environment variables, and are
never logged, persisted or rendered.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

import requests

GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models"
OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"
DEFAULT_TIMEOUT = 25


class LLMError(RuntimeError):
    """Raised when a provider call fails; the message is safe to display."""


@dataclass(frozen=True, slots=True)
class LLMConfig:
    provider: str = ""
    model: str = ""
    api_key: str = field(default="", repr=False)

    @property
    def configured(self) -> bool:
        return bool(self.provider and self.model and self.api_key)


def _first(value: Mapping[str, object] | None, key: str) -> str:
    if value:
        candidate = value.get(key)
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    env_value = os.getenv(key, "").strip()
    return env_value


def load_llm_config(secrets: Mapping[str, object] | None = None) -> LLMConfig:
    """Resolve provider configuration without ever exposing the key."""
    gemini_key = _first(secrets, "GEMINI_API_KEY")
    openai_key = _first(secrets, "OPENAI_API_KEY")

    if gemini_key:
        return LLMConfig(
            provider="gemini",
            model=_first(secrets, "GEMINI_MODEL") or "gemini-2.0-flash",
            api_key=gemini_key,
        )
    if openai_key:
        return LLMConfig(
            provider="openai",
            model=_first(secrets, "OPENAI_MODEL") or "gpt-4o-mini",
            api_key=openai_key,
        )
    return LLMConfig()


def _post(url: str, payload: dict, headers: dict[str, str], timeout: int) -> dict:
    try:
        response = requests.post(url, json=payload, headers=headers, timeout=timeout)
    except requests.Timeout as exc:
        raise LLMError("The model provider timed out. Try again or use the offline knowledge base.") from exc
    except requests.RequestException as exc:
        raise LLMError("The model provider is unreachable. The offline knowledge base is still available.") from exc

    if response.status_code == 401 or response.status_code == 403:
        raise LLMError("The provider rejected the API key. Check the secret and its permissions.")
    if response.status_code == 429:
        raise LLMError("The provider rate limit was hit. Wait a moment and retry.")
    if response.status_code >= 400:
        raise LLMError(f"The provider returned HTTP {response.status_code}.")
    try:
        return response.json()
    except ValueError as exc:
        raise LLMError("The provider returned a malformed response.") from exc


def generate(
    prompt: str,
    system: str = "",
    config: LLMConfig | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> str:
    """Send one prompt to the configured provider and return plain text."""
    cfg = config or load_llm_config()
    if not cfg.configured:
        raise LLMError("No model provider is configured.")

    if cfg.provider == "gemini":
        payload = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.3, "maxOutputTokens": 1200},
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        data = _post(
            f"{GEMINI_ENDPOINT}/{cfg.model}:generateContent",
            payload,
            {"x-goog-api-key": cfg.api_key, "Content-Type": "application/json"},
            timeout,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            raise LLMError("The provider returned no answer.")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(part.get("text", "") for part in parts).strip()
        if not text:
            raise LLMError("The provider returned an empty answer.")
        return text

    if cfg.provider == "openai":
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        data = _post(
            OPENAI_ENDPOINT,
            {"model": cfg.model, "messages": messages, "temperature": 0.3},
            {"Authorization": f"Bearer {cfg.api_key}", "Content-Type": "application/json"},
            timeout,
        )
        choices = data.get("choices") or []
        if not choices:
            raise LLMError("The provider returned no answer.")
        text = (choices[0].get("message") or {}).get("content", "").strip()
        if not text:
            raise LLMError("The provider returned an empty answer.")
        return text

    raise LLMError(f"Unsupported provider: {cfg.provider}")


def probe(config: LLMConfig | None = None) -> tuple[bool, str]:
    """Cheap connectivity check used by the sidebar badge."""
    cfg = config or load_llm_config()
    if not cfg.configured:
        return False, "Offline knowledge base"
    try:
        generate("Reply with the single word: ready", system="You are a health check.", config=cfg, timeout=12)
    except LLMError as exc:
        return False, str(exc)
    return True, f"{cfg.provider} · {cfg.model}"


def mask_key(key: str) -> str:
    if not key:
        return "not set"
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}…{key[-4:]}"


def load_secrets() -> dict[str, object]:
    """Return Streamlit secrets as a plain mapping, or ``{}`` when none are configured."""
    try:
        import streamlit as st

        return {key: st.secrets[key] for key in st.secrets}
    except Exception:  # no secrets.toml, or running outside a Streamlit runtime
        return {}


__all__ = [
    "LLMConfig",
    "LLMError",
    "generate",
    "load_llm_config",
    "load_secrets",
    "mask_key",
    "probe",
]
