"""Optional external AI provider adapter (strictly disabled by default).

Uses Python built-in ``urllib.request`` only. Zero network activity occurs
unless the user explicitly sets ``ai_api_enabled=True`` and provides an API key.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
from typing import Any
import urllib.error
import urllib.request

from winperfguard.config import AppConfig
from winperfguard.exporter.base import mask_sensitive_text, mask_username_value

_SENSITIVE_KEY_NAMES = frozenset({"username", "user", "account"})


def mask_payload_for_ai(data: Any) -> Any:
    """Recursively mask usernames and Windows user-profile paths in JSON data."""
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for key, val in data.items():
            if key.lower() in _SENSITIVE_KEY_NAMES and val is not None:
                out[key] = mask_username_value(str(val))
            else:
                out[key] = mask_payload_for_ai(val)
        return out
    if isinstance(data, list):
        return [mask_payload_for_ai(item) for item in data]
    if isinstance(data, str):
        return mask_sensitive_text(data)
    return data


@dataclass(frozen=True)
class AiAnalysisResult:
    """Outcome of optional external AI summary generation."""

    used_api: bool
    provider: str
    summary_text: str | None
    error: str | None = None


def _default_http_post(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout: float = 30.0,
) -> dict[str, Any]:
    encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=encoded, headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Unexpected non-object JSON response from AI API.")
    return parsed


class OptionalAiProvider:
    """Adapter supporting optional OpenAI / Anthropic / Gemini / Custom endpoints."""

    def __init__(
        self,
        http_post_fn: Callable[
            [str, dict[str, str], dict[str, Any]], dict[str, Any]
        ]
        | None = None,
    ) -> None:
        self._http_post = http_post_fn or _default_http_post

    def enhance(
        self, summary_json: dict[str, Any], config: AppConfig
    ) -> AiAnalysisResult:
        """Call external AI only when explicitly enabled in ``config``."""
        provider = (config.ai_provider or "none").strip().lower()
        if (
            not config.ai_api_enabled
            or provider == "none"
            or not config.ai_api_key.strip()
        ):
            return AiAnalysisResult(
                used_api=False,
                provider="none",
                summary_text=None,
                error=None,
            )

        payload_data = (
            mask_payload_for_ai(summary_json)
            if config.ai_mask_sensitive_info
            else summary_json
        )
        prompt = (
            "你是 Windows 11 系統效能診斷專家。請根據下列 WinPerfGuard v1.3 摘要 JSON，"
            "以繁體中文提供簡明扼要的根因判讀與 3–5 點具體排查建議：\n\n"
            + json.dumps(payload_data, ensure_ascii=False)
        )

        try:
            url, headers, body, extractor = self._build_request(
                provider, config, prompt
            )
            response = self._http_post(url, headers, body)
            text = extractor(response)
            return AiAnalysisResult(
                used_api=True,
                provider=provider,
                summary_text=text.strip() if text else None,
                error=None,
            )
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            OSError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
        ) as exc:
            return AiAnalysisResult(
                used_api=True,
                provider=provider,
                summary_text=None,
                error=str(exc),
            )

    def _build_request(
        self, provider: str, config: AppConfig, prompt: str
    ) -> tuple[
        str,
        dict[str, str],
        dict[str, Any],
        Callable[[dict[str, Any]], str],
    ]:
        api_key = config.ai_api_key.strip()
        if provider in {"openai", "custom"}:
            base = config.ai_api_base_url.strip() or "https://api.openai.com/v1"
            url = base.rstrip("/") + "/chat/completions"
            model = config.ai_model.strip() or "gpt-4o-mini"
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            }
            body = {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
            }
            return (
                url,
                headers,
                body,
                lambda r: str(r["choices"][0]["message"]["content"]),
            )

        if provider == "anthropic":
            base = config.ai_api_base_url.strip() or "https://api.anthropic.com"
            url = base.rstrip("/") + "/v1/messages"
            model = config.ai_model.strip() or "claude-3-5-sonnet-latest"
            headers = {
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            }
            body = {
                "model": model,
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
            }
            return (
                url,
                headers,
                body,
                lambda r: str(r["content"][0]["text"]),
            )

        if provider == "gemini":
            model = config.ai_model.strip() or "gemini-2.0-flash"
            base = (
                config.ai_api_base_url.strip()
                or "https://generativelanguage.googleapis.com"
            )
            url = (
                f"{base.rstrip('/')}/v1beta/models/{model}:generateContent"
                f"?key={api_key}"
            )
            headers = {"Content-Type": "application/json"}
            body = {"contents": [{"parts": [{"text": prompt}]}]}
            return (
                url,
                headers,
                body,
                lambda r: str(
                    r["candidates"][0]["content"]["parts"][0]["text"]
                ),
            )

        raise ValueError(f"Unsupported AI provider: {provider!r}")
