"""Backward-compatibility facade — phishing, risk, and local AI logic lives in kalkan_ai/."""
from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from openai import OpenAI
from pydantic import BaseModel

from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.ai.prompt_manager import SOC_SYSTEM_PROMPT, build_cve_prompt, build_phishing_prompt
from kalkan_ai.ai.response_validator import (
    PhishingResult,
    VulnerabilitySummary,
    clean_json,
    validate_chat_content,
)
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.engines.prompt_injection import INJECTION_PHRASES, escape_untrusted_tags
from kalkan_ai.engines.risk_scoring import RiskScoringEngine
from kalkan_ai.intelligence.cisa_kev_client import CisaKevApiError, CisaKevClient, DEFAULT_KEV_URL
from kalkan_ai.intelligence.nvd_client import DEFAULT_NVD_URL, NvdClient


class KalkanSecurityEngine:
    """Backward-compatible facade delegating to kalkan_ai.engines and kalkan_ai.ai."""

    BASE_URL = os.getenv("LM_STUDIO_BASE_URL", "http://127.0.0.1:1234/v1").rstrip("/")
    API_KEY = "lm-studio"
    DEFAULT_MODEL = "qwen/qwen3.5-9b"
    NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    URL_RE = PhishingEngine.URL_RE
    SUSPICIOUS_TLDS = PhishingEngine.SUSPICIOUS_TLDS
    URL_SHORTENERS = PhishingEngine.URL_SHORTENERS
    PROTECTED_BRAND_DOMAINS = PhishingEngine.PROTECTED_BRAND_DOMAINS
    TRUSTED_DOMAINS = PhishingEngine.TRUSTED_DOMAINS
    OFFICIAL_BRAND_SIBLINGS = PhishingEngine.OFFICIAL_BRAND_SIBLINGS
    DANGEROUS_ATTACHMENT_EXTS = PhishingEngine.DANGEROUS_ATTACHMENT_EXTS
    URGENCY = PhishingEngine.URGENCY
    INJECTION = INJECTION_PHRASES
    CREDENTIAL_BAIT = PhishingEngine.CREDENTIAL_BAIT
    ACCOUNT_THREAT_TERMS = PhishingEngine.ACCOUNT_THREAT_TERMS
    LEGAL_FEE_TERMS = PhishingEngine.LEGAL_FEE_TERMS
    SMS_PHISH_LURES = PhishingEngine.SMS_PHISH_LURES
    CALLBACK_DIRECTIVES = PhishingEngine.CALLBACK_DIRECTIVES
    RISKY_ACTIONS = PhishingEngine.RISKY_ACTIONS
    BEC_TERMS = PhishingEngine.BEC_TERMS
    BANK_CHANGE_TERMS = PhishingEngine.BANK_CHANGE_TERMS
    PRESSURE_SECRECY = PhishingEngine.PRESSURE_SECRECY
    SAFE_VERIFICATION_CONTEXT = PhishingEngine.SAFE_VERIFICATION_CONTEXT
    SALE_BAIT = PhishingEngine.SALE_BAIT
    DIRECT_TRANSFER = PhishingEngine.DIRECT_TRANSFER
    SUSPICIOUS_THRESHOLD = RiskScoringEngine.SUSPICIOUS_THRESHOLD
    DANGEROUS_THRESHOLD = RiskScoringEngine.DANGEROUS_THRESHOLD

    def __init__(self, model: str | None = None, timeout: int = 20, llm_timeout: int = 60):
        self.model = model or self.DEFAULT_MODEL
        self.timeout = timeout
        self.llm_timeout = llm_timeout
        self.connection_error = ""
        self._kev_cache: dict[str, dict[str, Any]] | None = None
        self._kev_cache_time = 0.0
        self._kev_feed_released = ""
        self._http_local = threading.local()
        self.client = OpenAI(base_url=self.BASE_URL, api_key=self.API_KEY, timeout=llm_timeout, max_retries=0)
        self.risk_engine = RiskScoringEngine()
        self.phishing_engine = PhishingEngine(risk_engine=self.risk_engine)
        self.llm_client = LocalLMStudioClient(
            base_url=self.BASE_URL,
            model=self.model,
            llm_timeout=llm_timeout,
            http_provider=lambda: self.http,
            openai_client=self.client,
        )
        self.nvd_client = NvdClient(
            base_url=self.NVD_URL,
            timeout=timeout,
            max_retries=0,
            http_provider=lambda: self.http,
        )
        self.kev_client = CisaKevClient(
            feed_url=self.KEV_URL,
            timeout=timeout,
            max_retries=0,
            http_provider=lambda: self.http,
        )

    @property
    def http(self) -> requests.Session:
        session = getattr(self._http_local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({"User-Agent": "KalkanAI-SOC/2.0 (local security analysis)"})
            self._http_local.session = session
        return session

    @http.setter
    def http(self, value: requests.Session) -> None:
        self._http_local.session = value

    @staticmethod
    def clean_json(text: str) -> dict[str, Any]:
        return clean_json(text)

    @classmethod
    def normalize_defanged_text(cls, text: str) -> tuple[str, bool]:
        return PhishingEngine.normalize_defanged_text(text)

    @classmethod
    def _is_official_domain(cls, host: str) -> bool:
        return PhishingEngine.is_official_domain(host)

    @classmethod
    def _detect_lookalike_brand(cls, host: str) -> str | None:
        return PhishingEngine.detect_lookalike_brand(host)

    def connection_status(self) -> tuple[bool, str]:
        online, selected = self.llm_client.connection_status()
        self.connection_error = self.llm_client.connection_error
        return online, selected

    def prescan(self, text: str) -> dict[str, Any]:
        return self.phishing_engine.prescan(text)

    @classmethod
    def label_risk(
        cls,
        score: int,
        suspicious_threshold: int | None = None,
        dangerous_threshold: int | None = None,
    ) -> str:
        return RiskScoringEngine.label_risk(
            score,
            suspicious_threshold=suspicious_threshold,
            dangerous_threshold=dangerous_threshold,
        )

    def analyze_message(self, text: str, *, lang: str = "tr") -> dict[str, Any]:
        """Run deterministic screening first, then optional local LLM context under central risk-floor lock."""
        if not text.strip():
            raise ValueError("Analiz için bir mesaj girin.")
        scan = self.prescan(text)
        is_en = str(lang or "tr").strip().lower().startswith("en")
        if scan["risk_score"] >= self.DANGEROUS_THRESHOLD:
            tactics = scan["flags"][:6]
            if is_en:
                from kalkan_ai.ui.desktop.helpers import localize_analysis_text

                tactics_loc = [localize_analysis_text(t, lang="en") for t in tactics]
                result = PhishingResult(
                    durum=scan["risk_label"],
                    risk_skoru=scan["risk_score"],
                    saldiri_kategorisi="Phishing / Payment or Credential Lure",
                    tespit_edilen_taktikler=tactics_loc,
                    teknik_analiz=(
                        "Local prescan detected multiple high-risk indicators: "
                        + "; ".join(tactics_loc)
                        + ". Link authenticity was not verified during this offline scan."
                    ),
                    onerilen_aksiyon=(
                        "Do not open the link or enter payment/credential information. Verify with the "
                        "organization via a known official channel without using contact details from the message."
                    ),
                ).model_dump()
                result["analiz_yontemi"] = "Local rule-based fast triage; no LLM call made"
            else:
                result = PhishingResult(
                    durum=scan["risk_label"],
                    risk_skoru=scan["risk_score"],
                    saldiri_kategorisi="Oltalama / ödeme veya kimlik bilgisi tuzağı",
                    tespit_edilen_taktikler=tactics,
                    teknik_analiz=(
                        "Yerel ön tarama; yüksek riskli işaretleri birlikte buldu: "
                        + "; ".join(tactics)
                        + ". Bağlantının gerçekliği bu taramada doğrulanmadı."
                    ),
                    onerilen_aksiyon=(
                        "Bağlantıyı açmayın ve ödeme ya da kimlik bilgisi girmeyin. İlgili kurumla, "
                        "mesajdaki iletişim bilgilerini kullanmadan, bildiğiniz resmî kanaldan doğrulayın."
                    ),
                ).model_dump()
                result["analiz_yontemi"] = "Yerel kural tabanlı hızlı triyaj; LLM çağrısı yapılmadı"
            result["risk_level"] = scan["risk_level"]
            result["deterministic_floor"] = scan["risk_score"]
            result["deterministic_risk_level"] = scan["risk_level"]
            result["llm_downgrade_blocked"] = False
            result["risk_breakdown"] = scan["risk_breakdown"]
            result["on_tarama"] = scan
            return result

        prompt = build_phishing_prompt(text, scan, lang=lang)
        llm_result = self._chat_json(prompt, PhishingResult)
        combined = self.risk_engine.combine_with_llm(scan, llm_result)
        combined["analiz_yontemi"] = (
            "Local LM Studio model + central deterministic risk floor"
            if is_en
            else "Yerel LM Studio modeli + merkezi deterministik risk tabanı"
        )
        return combined

    def _chat_json(self, prompt: str, schema: type[BaseModel]) -> dict[str, Any]:
        return self.llm_client.chat_json(prompt, schema, system_prompt=SOC_SYSTEM_PROMPT, max_repair_retries=1)

    def _chat_json_openai(self, prompt: str, schema: type[BaseModel], system_prompt: str) -> dict[str, Any]:
        content, finish_reason = self.llm_client._raw_chat_openai(prompt, system_prompt)
        return validate_chat_content(content, finish_reason, schema)

    @staticmethod
    def _validate_chat_content(content: str, finish_reason: str, schema: type[BaseModel]) -> dict[str, Any]:
        return validate_chat_content(content, finish_reason, schema)

    def get_kev(self) -> dict[str, dict[str, Any]]:
        if self._kev_cache is not None and time.monotonic() - self._kev_cache_time < 900:
            return self._kev_cache
        snapshot = self.kev_client.fetch_kev(force_refresh=True)
        self._kev_feed_released = snapshot.date_released
        self._kev_cache = dict(snapshot.entries)
        self._kev_cache_time = time.monotonic()
        return self._kev_cache

    def fetch_cves(self, keyword: str = "", limit: int = 15, latest: bool = False) -> list[dict[str, Any]]:
        nvd_records = self.nvd_client.fetch_cves(keyword=keyword, limit=limit, latest=latest)
        kev_error = ""
        try:
            kev = self.get_kev()
            kev_available = True
        except (requests.RequestException, CisaKevApiError) as exc:
            kev = {}
            kev_available = False
            kev_error = f"{type(exc).__name__}: {exc}"
        records = []
        for item in nvd_records:
            cve_id = item["id"]
            kev_entry = kev.get(cve_id)
            enriched = dict(item)
            enriched.update(
                {
                    "kev": kev_entry,
                    "kev_check": "confirmed" if kev_entry else "not_listed" if kev_available else "unavailable",
                    "kev_error": kev_error,
                    "kev_feed_released": self._kev_feed_released if kev_available else "",
                    "kev_source": self.KEV_URL,
                }
            )
            records.append(enriched)
        return records

    def summarize_vulnerability(self, cve: dict[str, Any]) -> dict[str, Any]:
        prompt = build_cve_prompt(cve)
        return self._chat_json(prompt, VulnerabilitySummary)


__all__ = [
    "KalkanSecurityEngine",
    "PhishingResult",
    "VulnerabilitySummary",
    "escape_untrusted_tags",
]
