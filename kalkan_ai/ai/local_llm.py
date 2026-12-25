"""Strictly local LM Studio client — zero external LLM fallback, single format-only JSON repair retry."""
from __future__ import annotations

import ipaddress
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
from kalkan_ai.core.exceptions import LLMConnectionError, LLMSchemaError, LocalLLMOfflineError


def _ensure_local_lm_studio_url(base_url: str) -> str:
    """Reject public cloud LLM API endpoints so sensitive payloads can never leave local/private network."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError(f"Geçersiz yerel LM Studio adresi: {base_url}")
    if host in {"localhost", "127.0.0.1", "::1"}:
        return cleaned
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_private:
            return cleaned
    except ValueError:
        if host.endswith(".local"):
            return cleaned
    raise ValueError(
        f"Gizlilik kuralı gereği harici LLM API adresine izin verilmez ({host}). "
        "Yalnızca yerel LM Studio sunucusu (ör. http://127.0.0.1:1234/v1) kullanılabilir."
    )


class LocalLMStudioClient:
    """Manages local LM Studio inference (native /api/v1/chat + OpenAI-compatible /v1 fallback)."""

    API_KEY = "lm-studio"
    DEFAULT_MODEL = "qwen/qwen3.5-9b"

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        llm_timeout: int = 60,
        http_provider: Callable[[], requests.Session] | None = None,
        openai_client: OpenAI | None = None,
    ):
        raw_url = base_url or os.getenv("LM_STUDIO_BASE_URL", "http://127.0.0.1:1234/v1")
        self.base_url = _ensure_local_lm_studio_url(raw_url)
        self.model = model or self.DEFAULT_MODEL
        self.llm_timeout = int(llm_timeout)
        self.connection_error = ""
        self._http_provider = http_provider
        self._default_http: requests.Session | None = None
        self.openai_client = openai_client or OpenAI(
            base_url=self.base_url,
            api_key=self.API_KEY,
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
        return self._default_http

    def connection_status(self) -> tuple[bool, str]:
        """Check local LM Studio readiness and return (online, active_model)."""
        try:
            response = self.http.get(f"{self.base_url}/models", timeout=2)
            response.raise_for_status()
            models = response.json().get("data", [])
            ids = [m.get("id", "") for m in models]
            selected = self.model if self.model in ids else (ids[0] if ids else self.model)
            self.connection_error = ""
            return True, selected
        except (requests.RequestException, ValueError) as exc:
            self.connection_error = f"{type(exc).__name__}: {exc}"
            return False, self.model

    def _raw_chat(self, prompt: str, system_prompt: str) -> tuple[str, str]:
        """Send a single inference request to local LM Studio (native REST, falling back to /v1 on 404/405)."""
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
            response = self.openai_client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.1,
                max_tokens=700,
                extra_body={"chat_template_kwargs": {"enable_thinking": False}},
            )
            choice = response.choices[0]
            return choice.message.content or "", str(choice.finish_reason or "stop")
        except APIConnectionError as exc:
            raise LocalLLMOfflineError(
                f"Yerel LM Studio sunucusuna ({self.base_url}) ulaşılamadı. "
                "LM Studio'da Local Server'ın açık ve modelin yüklü olduğunu kontrol edin."
            ) from exc
        except APITimeoutError as exc:
            raise LLMConnectionError(
                f"Yerel model {self.llm_timeout} saniye içinde yanıt vermedi. "
                "LM Studio'da modelin hazır olduğunu ve bilgisayarın yükünü kontrol edip yeniden deneyin."
            ) from exc
        except (APIStatusError, OpenAIError) as exc:
            raise LLMConnectionError(f"LM Studio yerel sohbet API hatası: {exc}") from exc
        except (IndexError, AttributeError, TypeError) as exc:
            raise LLMSchemaError(f"LM Studio yanıtı beklenen yapıda değil: {exc}") from exc

    def chat_json(
        self,
        prompt: str,
        schema: type[BaseModel],
        *,
        system_prompt: str = SOC_SYSTEM_PROMPT,
        max_repair_retries: int = 1,
    ) -> dict[str, Any]:
        """Request schema-validated JSON from local LM Studio with at most 1 format-only repair retry.

        Connection/timeout errors (`LLMConnectionError`) are NEVER retried.
        """
        bounded_retries = max(0, min(1, int(max_repair_retries)))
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
