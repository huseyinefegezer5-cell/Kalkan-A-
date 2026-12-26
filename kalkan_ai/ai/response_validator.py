"""LLM response JSON extraction and Pydantic schema validation."""
from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from kalkan_ai.core.exceptions import LLMSchemaError

_TR_KEY_TRANS = str.maketrans({
    "ı": "i", "İ": "i", "I": "i",
    "ğ": "g", "Ğ": "g",
    "ü": "u", "Ü": "u",
    "ş": "s", "Ş": "s",
    "ö": "o", "Ö": "o",
    "ç": "c", "Ç": "c",
})


def normalize_turkish_json_keys(payload: Any) -> Any:
    """Fold Turkish diacritics in top-level JSON field names (e.g. 'yanıt' -> 'yanit') without overriding canonical keys."""
    if not isinstance(payload, dict):
        return payload
    normalized = dict(payload)
    for key, val in payload.items():
        if not isinstance(key, str):
            continue
        ascii_key = key.strip().translate(_TR_KEY_TRANS).lower()
        if ascii_key != key and ascii_key not in normalized:
            normalized[ascii_key] = val
    return normalized


class PhishingResult(BaseModel):
    durum: str
    risk_skoru: int = Field(ge=0, le=100)
    saldiri_kategorisi: str
    tespit_edilen_taktikler: list[str]
    teknik_analiz: str
    onerilen_aksiyon: str

    @model_validator(mode="before")
    @classmethod
    def _normalize_keys(cls, data: Any) -> Any:
        return normalize_turkish_json_keys(data)

    @field_validator("durum")
    @classmethod
    def valid_status(cls, value: str) -> str:
        value = value.strip().translate(_TR_KEY_TRANS).upper()
        if value not in {"TEHLIKELI", "SUPHELI", "GUVENLI"}:
            raise ValueError("durum TEHLIKELI, SUPHELI veya GUVENLI olmalı")
        return value


class VulnerabilitySummary(BaseModel):
    aciliyet: str
    etkilenen_urun: str
    risk_ozeti: str
    yama_aksiyonu: str

    @model_validator(mode="before")
    @classmethod
    def _normalize_keys(cls, data: Any) -> Any:
        return normalize_turkish_json_keys(data)


class SocAssistantResponse(BaseModel):
    """Schema-validated local LLM response for read-only SOC Q&A (supports Turkish key aliases like 'yanıt')."""

    yanit: str
    risk_degerlendirmesi: str = "BILGI"
    dayanak_kayitlar: list[str] = Field(default_factory=list)
    onerilen_adimlar: list[str] = Field(default_factory=list)
    belirsizlik_notu: str = ""

    @model_validator(mode="before")
    @classmethod
    def _normalize_keys(cls, data: Any) -> Any:
        norm = normalize_turkish_json_keys(data)
        if isinstance(norm, dict):
            # Reduce small-model (7B/8B) schema errors when list fields arrive as a single string or None
            for list_field in ("dayanak_kayitlar", "onerilen_adimlar"):
                val = norm.get(list_field)
                if val is None:
                    norm[list_field] = []
                elif isinstance(val, str):
                    cleaned = val.strip()
                    norm[list_field] = [cleaned] if cleaned else []
                elif isinstance(val, list):
                    norm[list_field] = [str(item).strip() for item in val if item is not None and str(item).strip()]
            if norm.get("belirsizlik_notu") is None:
                norm["belirsizlik_notu"] = ""
            if norm.get("risk_degerlendirmesi") is None:
                norm["risk_degerlendirmesi"] = "BILGI"
        return norm

    @field_validator("yanit")
    @classmethod
    def non_empty_answer(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            raise ValueError("yanit alanı boş olamaz")
        return cleaned

    @field_validator("risk_degerlendirmesi")
    @classmethod
    def valid_risk_assessment(cls, value: str) -> str:
        normalized = (value or "BILGI").strip().upper()
        alias_map = {
            "GUVENLI": "SAFE",
            "GÜVENLİ": "SAFE",
            "DUSUK": "LOW",
            "DÜŞÜK": "LOW",
            "ORTA": "MEDIUM",
            "SUPHELI": "MEDIUM",
            "ŞÜPHELİ": "MEDIUM",
            "YUKSEK": "HIGH",
            "YÜKSEK": "HIGH",
            "TEHLIKELI": "HIGH",
            "TEHLİKELİ": "HIGH",
            "KRITIK": "CRITICAL",
            "KRİTİK": "CRITICAL",
            "BİLGİ": "BILGI",
        }
        mapped = alias_map.get(normalized, normalized)
        if mapped not in {"SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "BILGI"}:
            raise ValueError("risk_degerlendirmesi SAFE, LOW, MEDIUM, HIGH, CRITICAL veya BILGI olmalı")
        return mapped


MAX_LLM_JSON_CHARS = 100_000
MAX_JSON_BRACE_PROBES = 64
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _strip_trailing_commas(candidate: str) -> str:
    """Remove trailing commas before closing braces/brackets emitted by smaller local LLMs."""
    return _TRAILING_COMMA_RE.sub(r"\1", candidate)


def _extract_balanced_json_object(text: str) -> dict[str, Any] | None:
    """Extract the outermost balanced `{...}` JSON object while respecting quoted strings."""
    n = len(text)
    probes = 0
    i = 0
    while i < n and probes < MAX_JSON_BRACE_PROBES:
        start = text.find("{", i)
        if start < 0:
            break
        probes += 1
        depth = 0
        in_str = False
        escape = False
        for j in range(start, n):
            ch = text[j]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[start : j + 1]
                    for attempt in (candidate, _strip_trailing_commas(candidate)):
                        try:
                            parsed = json.loads(attempt)
                            if isinstance(parsed, dict):
                                return parsed
                        except (json.JSONDecodeError, RecursionError):
                            continue
                    break
        i = start + 1
    return None


def clean_json(text: str) -> dict[str, Any]:
    """Remove reasoning/code fences and recover a balanced JSON object robustly with bounded O(N) scanning."""
    if not isinstance(text, str):
        raise LLMSchemaError("Model geçerli bir metin yanıtı döndürmedi.")
    if len(text) > MAX_LLM_JSON_CHARS:
        raise LLMSchemaError(f"Model yanıtı güvenli JSON boyut sınırını ({MAX_LLM_JSON_CHARS} karakter) aştı.")
    text = re.sub(r"<think>.*?(?:</think>|$)", "", text, flags=re.I | re.S).strip()
    text = re.sub(r"```(?:json)?\s*", "", text, flags=re.I)
    text = text.replace("```", "").strip()
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (json.JSONDecodeError, RecursionError):
        pass
    balanced = _extract_balanced_json_object(text)
    if balanced is not None:
        return balanced
    decoder = json.JSONDecoder()
    probes = 0
    for match in re.finditer(r"\{", text):
        probes += 1
        if probes > MAX_JSON_BRACE_PROBES:
            break
        try:
            value, _ = decoder.raw_decode(text, match.start())
            if isinstance(value, dict):
                return value
        except (json.JSONDecodeError, RecursionError):
            continue
    raise LLMSchemaError("Model geçerli bir JSON nesnesi döndürmedi.")


def validate_chat_content(content: str, finish_reason: str, schema: type[BaseModel]) -> dict[str, Any]:
    """Parse and Pydantic-validate model output, raising LLMSchemaError on format/schema violations."""
    try:
        payload = clean_json(content)
    except (LLMSchemaError, ValueError) as exc:
        if finish_reason == "length":
            raise LLMSchemaError(
                "Model yanıtı token sınırına ulaşıp JSON tamamlanmadan kesildi. LM Studio reasoning ayarını kontrol edin."
            ) from exc
        raise LLMSchemaError(
            "Model geçerli bir JSON nesnesi döndürmedi; LM Studio çıktısı JSON biçiminde tamamlanmamış olabilir."
        ) from exc
    try:
        return schema.model_validate(payload).model_dump()
    except ValidationError as exc:
        raise LLMSchemaError(f"Model JSON'u gerekli alanlarla eşleşmedi: {exc}") from exc
