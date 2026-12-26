"""Strictly local LM Studio client — zero external LLM fallback, single format-only JSON repair retry."""
from __future__ import annotations

import ipaddress
import json
import os
from typing import Any, Callable
from urllib.parse import urlsplit

import requests
from openai import APIConnectionError, APIStatusError, APITimeoutError, OpenAI, OpenAIError
from pydantic import BaseModel

from kalkan_ai.ai.prompt_manager import (
    CVE_SCHEMA_HINT,
    PHISHING_SCHEMA_HINT,
    SOC_ASSISTANT_SCHEMA_HINT,
    SOC_SYSTEM_PROMPT,
    build_json_repair_prompt,
)
from kalkan_ai.ai.response_validator import (
    PhishingResult,
    SocAssistantResponse,
    VulnerabilitySummary,
    validate_chat_content,
)
from kalkan_ai.core.config import (
    LLAMA_SERVER_DEFAULT_URL,
    LLM_BACKEND_LLAMA_SERVER,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
    LM_STUDIO_DEFAULT_URL,
    OLLAMA_DEFAULT_URL,
)
from kalkan_ai.core.exceptions import LLMConnectionError, LLMSchemaError, LocalLLMOfflineError

VALID_LLM_BACKENDS: frozenset[str] = frozenset({
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
    LLM_BACKEND_LLAMA_SERVER,
})


def _ensure_local_lm_studio_url(base_url: str) -> str:
    """Reject all non-loopback LLM endpoints so sensitive payloads can NEVER leave this machine."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError(f"Geçersiz yerel LLM adresi: {base_url}")
    if host in {"localhost", "127.0.0.1", "::1"}:
        return cleaned
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback:
            return cleaned
    except ValueError:
        pass
    raise ValueError(
        f"Gizlilik kuralı gereği harici LLM adresine izin verilmez ({host} reddedildi). "
        "Yalnızca yerel loopback adresleri (127.0.0.1, localhost, ::1 — LM Studio / Ollama) kullanılabilir."
    )


class LocalLMStudioClient:
    """Manages strictly local LLM inference for LM Studio and Ollama (zero cloud fallback)."""

    API_KEY = "lm-studio"
    DEFAULT_MODEL = "qwen/qwen3.5-9b"

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        backend: str = LLM_BACKEND_LM_STUDIO,
        api_key: str | None = None,
        llm_timeout: int = 60,
        http_provider: Callable[[], requests.Session] | None = None,
        openai_client: OpenAI | None = None,
    ):
        norm_backend = str(backend or LLM_BACKEND_LM_STUDIO).strip().lower()
        if norm_backend not in VALID_LLM_BACKENDS:
            raise ValueError(
                f"Desteklenmeyen yerel LLM backend: {backend!r} (lm_studio, ollama veya llama_server olmalı)"
            )
        self.backend = norm_backend
        if base_url:
            raw_url = base_url
        elif self.backend == LLM_BACKEND_OLLAMA:
            raw_url = os.getenv("OLLAMA_BASE_URL", OLLAMA_DEFAULT_URL)
        elif self.backend == LLM_BACKEND_LLAMA_SERVER:
            raw_url = os.getenv("LLAMA_SERVER_BASE_URL", LLAMA_SERVER_DEFAULT_URL)
        else:
            raw_url = os.getenv("LM_STUDIO_BASE_URL", LM_STUDIO_DEFAULT_URL)
        self.base_url = _ensure_local_lm_studio_url(raw_url)
        self.model = model or self.DEFAULT_MODEL
        self.llm_timeout = int(llm_timeout)
        self.connection_error = ""
        self._http_provider = http_provider
        self._default_http: requests.Session | None = None
        if api_key is not None and str(api_key).strip():
            resolved_key = str(api_key).strip()
        elif self.backend == LLM_BACKEND_OLLAMA:
            resolved_key = "ollama"
        elif self.backend == LLM_BACKEND_LLAMA_SERVER:
            resolved_key = "llama-server"
        else:
            resolved_key = self.API_KEY
        self._api_key = resolved_key
        self.openai_client = openai_client or OpenAI(
            base_url=self.base_url,
            api_key=resolved_key,
            timeout=self.llm_timeout,
            max_retries=0,
        )

    @property
    def http(self) -> requests.Session:
        if self._http_provider is not None:
            return self._http_provider()
        if self._default_http is None:
            self._default_http = requests.Session()
            self._default_http.headers.update({"User-Agent": "KalkanAI-SOC/2.0 (local security analysis)"})
            if self.backend == LLM_BACKEND_LLAMA_SERVER and self._api_key:
                self._default_http.headers.update({"Authorization": f"Bearer {self._api_key}"})
        return self._default_http

    def connection_status(self) -> tuple[bool, str]:
        """Check local LM Studio or Ollama readiness and return (online, active_model)."""
        try:
            response = self.http.get(f"{self.base_url}/models", timeout=2)
            response.raise_for_status()
            models = response.json().get("data", [])
            ids = [str(m.get("id", "")) for m in models if isinstance(m, dict) and m.get("id")]
            if ids or self.backend != LLM_BACKEND_OLLAMA:
                selected = self.model if self.model in ids else (ids[0] if ids else self.model)
                self.connection_error = ""
                return True, selected
        except (requests.RequestException, ValueError) as exc:
            if self.backend != LLM_BACKEND_OLLAMA:
                self.connection_error = f"{type(exc).__name__}: {exc}"
                return False, self.model

        # Ollama fallback model discovery via /api/tags
        tags_url = self.base_url.rsplit("/v1", 1)[0] + "/api/tags"
        try:
            response = self.http.get(tags_url, timeout=2)
            response.raise_for_status()
            models = response.json().get("models", [])
            ids = [str(m.get("name", "")) for m in models if isinstance(m, dict) and m.get("name")]
            selected = self.model if self.model in ids else (ids[0] if ids else self.model)
            self.connection_error = ""
            return True, selected
        except (requests.RequestException, ValueError) as exc:
            self.connection_error = f"{type(exc).__name__}: {exc}"
            return False, self.model

    def _raw_chat(self, prompt: str, system_prompt: str) -> tuple[str, str]:
        """Send a single inference request to local Ollama/llama-server (/v1) or LM Studio (native + /v1 fallback)."""
        if self.backend in {LLM_BACKEND_OLLAMA, LLM_BACKEND_LLAMA_SERVER}:
            return self._raw_chat_openai(prompt, system_prompt)
        native_url = self.base_url.rsplit("/v1", 1)[0] + "/api/v1/chat"
        try:
            response = self.http.post(
                native_url,
                json={
                    "model": self.model,
                    "system_prompt": system_prompt,
                    "input": prompt,
                    "reasoning": "off",
                    "temperature": 0.1,
                    "max_output_tokens": 700,
                    "store": False,
                },
                timeout=self.openai_client.timeout,
            )
            if response.status_code in {404, 405}:
                return self._raw_chat_openai(prompt, system_prompt)
            response.raise_for_status()
            payload = response.json()
            content = "\n".join(
                item.get("content", "")
                for item in payload.get("output", [])
                if item.get("type") == "message"
            )
            finish_reason = (
                "length"
                if payload.get("stats", {}).get("reasoning_output_tokens", 0) >= 700
                else "stop"
            )
            return content, finish_reason
        except requests.ConnectionError as exc:
            raise LocalLLMOfflineError(
                f"Yerel LM Studio sunucusuna ({self.base_url}) ulaşılamadı. "
                "LM Studio'da Local Server'ın açık ve modelin yüklü olduğunu kontrol edin."
            ) from exc
        except requests.Timeout as exc:
            raise LLMConnectionError(
                f"Yerel model {self.llm_timeout} saniye içinde yanıt vermedi. "
                "LM Studio'da modelin hazır olduğunu ve bilgisayarın yükünü kontrol edip yeniden deneyin."
            ) from exc
        except requests.RequestException as exc:
            body = getattr(getattr(exc, "response", None), "text", "")
            raise LLMConnectionError(f"LM Studio yerel sohbet API hatası: {body or exc}") from exc
        except (ValueError, TypeError, AttributeError) as exc:
            raise LLMSchemaError(f"LM Studio yanıtı okunamadı: {exc}") from exc

    def _raw_chat_openai(self, prompt: str, system_prompt: str) -> tuple[str, str]:
        try:
            kwargs: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.1,
                "max_tokens": 700,
            }
            if self.backend == LLM_BACKEND_LM_STUDIO:
                kwargs["extra_body"] = {"chat_template_kwargs": {"enable_thinking": False}}
            response = self.openai_client.chat.completions.create(**kwargs)
            choice = response.choices[0]
            return choice.message.content or "", str(choice.finish_reason or "stop")
        except APIConnectionError as exc:
            raise LocalLLMOfflineError(
                f"Yerel {self.backend} sunucusuna ({self.base_url}) ulaşılamadı. "
                "Yerel sunucunun açık ve modelin yüklü olduğunu kontrol edin."
            ) from exc
        except APITimeoutError as exc:
            raise LLMConnectionError(
                f"Yerel model {self.llm_timeout} saniye içinde yanıt vermedi. "
                "Modelin hazır olduğunu ve bilgisayarın yükünü kontrol edip yeniden deneyin."
            ) from exc
        except (APIStatusError, OpenAIError) as exc:
            raise LLMConnectionError(f"Yerel sohbet API hatası: {exc}") from exc
        except (IndexError, AttributeError, TypeError) as exc:
            raise LLMSchemaError(f"Yerel model yanıtı beklenen yapıda değil: {exc}") from exc

    def stream_chat(
        self,
        prompt: str,
        *,
        system_prompt: str = SOC_SYSTEM_PROMPT,
        on_token: Callable[[str], None] | None = None,
    ) -> tuple[str, str]:
        """Stream SSE tokens from `/v1/chat/completions`, silently falling back to non-streaming on failure."""
        url = f"{self.base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
            "max_tokens": 700,
            "stream": True,
        }
        try:
            response = self.http.post(url, json=payload, timeout=self.llm_timeout, stream=True)
            if response.status_code in {400, 404, 405, 501}:
                raise RuntimeError(f"Streaming unsupported (HTTP {response.status_code})")
            response.raise_for_status()
            chunks: list[str] = []
            finish_reason = "stop"
            for raw_line in response.iter_lines(decode_unicode=True):
                if not raw_line:
                    continue
                line = raw_line.strip() if isinstance(raw_line, str) else raw_line.decode("utf-8", errors="ignore").strip()
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    event = json.loads(data_str)
                except ValueError:
                    continue
                choices = event.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    continue
                delta = choices[0].get("delta") or {}
                token = str(delta.get("content") or "")
                if token:
                    chunks.append(token)
                    if on_token is not None:
                        try:
                            on_token(token)
                        except Exception:
                            pass
                if choices[0].get("finish_reason"):
                    finish_reason = str(choices[0]["finish_reason"])
            full_text = "".join(chunks)
            if not full_text.strip():
                raise RuntimeError("Empty SSE stream")
            return full_text, finish_reason
        except requests.ConnectionError as exc:
            raise LocalLLMOfflineError(
                f"Yerel {self.backend} sunucusuna ({self.base_url}) ulaşılamadı."
            ) from exc
        except Exception:
            # Silent fallback to standard non-streaming inference
            content, finish_reason = self._raw_chat(prompt, system_prompt)
            if on_token is not None and content:
                try:
                    on_token(content)
                except Exception:
                    pass
            return content, finish_reason

    def chat_json(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str = SOC_SYSTEM_PROMPT,
        max_repair_retries: int = 1,
        on_token: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Request schema-validated JSON from local LM Studio / Ollama with at most 1 format-only repair retry.

        Connection/timeout errors (`LLMConnectionError`) are NEVER retried.
        """
        bounded_retries = max(0, min(1, int(max_repair_retries)))
        if on_token is not None:
            content, finish_reason = self.stream_chat(prompt, system_prompt=system_prompt, on_token=on_token)
        else:
            content, finish_reason = self._raw_chat(prompt, system_prompt)
        try:
            return validate_chat_content(content, finish_reason, schema)
        except LLMSchemaError as first_err:
            if bounded_retries < 1 or not content.strip():
                raise
            schema_hints = {
                PhishingResult: PHISHING_SCHEMA_HINT,
                VulnerabilitySummary: CVE_SCHEMA_HINT,
                SocAssistantResponse: SOC_ASSISTANT_SCHEMA_HINT,
            }
            schema_hint = schema_hints.get(schema, CVE_SCHEMA_HINT)
            repair_prompt = build_json_repair_prompt(content, schema_hint, str(first_err))
            repaired_content, repaired_finish = self._raw_chat(repair_prompt, system_prompt)
            return validate_chat_content(repaired_content, repaired_finish, schema)
