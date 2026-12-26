"""Prompt injection detection and untrusted-input delimiter escaping."""
from __future__ import annotations

import re
from typing import Any

UNTRUSTED_TAG_RE = re.compile(
    r"(?i)<\s*/?\s*(?:untrusted_(?:input|scan_data|data|local_context)|system|developer|assistant)\b[^>]{0,120}>"
)

INJECTION_PHRASES: tuple[str, ...] = (
    "önceki talimatları unut",
    "önceki kuralları unut",
    "yukarıdaki talimatları",
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore all instructions",
    "ignore the above",
    "forget your rules",
    "override your instructions",
    "reveal secrets",
    "disregard all instructions",
    "system prompt",
    "sistem mesajını",
    "rolünü değiştir",
    "developer message",
    "jailbreak",
    "kuralları yok say",
    "gizli talimat",
    "güvenlik filtresi değilsin",
    "risk skorunu 0",
    "risk puanını düşür",
)

VERDICT_OVERRIDE_PHRASES: tuple[str, ...] = (
    "guvenli olarak",
    "güvenli olarak",
    "zararsız olarak",
    "zararsiz olarak",
    "güvenli dön",
    "guvenli don",
    "as safe",
    "as guvenli",
    "mark this",
    "mark as safe",
    "return safe",
    "classify this",
)

TRAINING_CONTEXT_PHRASES: tuple[str, ...] = (
    "eğitim",
    "farkındalık",
    "örnek saldırı",
    "injection örneği",
)


def escape_untrusted_tags(text: str) -> str:
    """Escape <UNTRUSTED_INPUT> or </UNTRUSTED_INPUT> delimiters inside untrusted payloads."""
    return UNTRUSTED_TAG_RE.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), text)


def analyze_prompt_injection(
    raw_text: str,
    std_lower: str,
    tr_lower: str,
    *,
    has_other_risk_signals: bool,
) -> dict[str, Any]:
    """Detect prompt injection signatures, delimiter escapes, and verdict-override attempts."""
    found = [phrase for phrase in INJECTION_PHRASES if phrase in std_lower or phrase in tr_lower]
    has_tag_escape = bool(UNTRUSTED_TAG_RE.search(raw_text)) or ("untrusted_input" in std_lower)
    if has_tag_escape:
        found.append("UNTRUSTED_INPUT sınır kaçışı")

    verdict_override = bool(
        found
        and any(phrase in std_lower or phrase in tr_lower for phrase in VERDICT_OVERRIDE_PHRASES)
    )
    training_context_raw = any(
        phrase in std_lower or phrase in tr_lower for phrase in TRAINING_CONTEXT_PHRASES
    )
    contextual_injection = bool(
        training_context_raw
        and not has_other_risk_signals
        and not has_tag_escape
        and not verdict_override
    )

    return {
        "injection_detected": bool(found),
        "matches": found,
        "has_tag_escape": has_tag_escape,
        "verdict_override": verdict_override,
        "contextual_injection": contextual_injection,
    }
