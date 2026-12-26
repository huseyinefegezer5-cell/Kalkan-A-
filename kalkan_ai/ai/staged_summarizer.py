"""Deterministic staged summarization for long logs, multi-IOC pastes, and oversized local SOC contexts (PAKET 8C).

Purpose:
- Prevents 7B/8B local models (e.g., 8 GB VRAM / RTX 4070) from hitting context limits or emitting
  truncated/invalid `SocAssistantResponse` JSON when given long logs or multi-IOC pastes.
- Compacts grounded DB context as valid JSON (never mid-string JSON slicing).

Security Invariants:
- Always runs AFTER prompt-injection detection and `mask_for_local_llm()` PII/secret masking on the
  full raw input; staged summarization NEVER weakens injection detection or unmasks redacted tokens.
- Purely deterministic, read-only, bounded O(N) processing with hard input/output caps.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import re
from typing import Any

from kalkan_ai.ai.model_orchestrator import ContextBudgetProfile, resolve_context_budget_profile
from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.engines.ioc_engine import IocEngine

MAX_STAGED_SCAN_CHARS = 32_000
MAX_STAGED_LINES = 600

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_INC_RE = re.compile(r"\bINC-\d{8}-[A-Z0-9]{4,12}\b", re.IGNORECASE)
_ANL_RE = re.compile(r"\bANL-\d{8}-[A-Z0-9]{4,12}\b", re.IGNORECASE)
_NORM_DIGITS_RE = re.compile(r"\b\d{2,}\b")

_IPV4_WILDCARD = "0.0.0.0"  # nosec B104  # noqa: S104 (detection keyword, not socket bind)

_HIGH_SIGNAL_KEYWORDS: tuple[str, ...] = (
    "powershell",
    "pwsh",
    "encodedcommand",
    "-enc",
    "msiexec",
    "mshta",
    "rundll32",
    "certutil",
    "schtasks",
    "runonce",
    "mimikatz",
    "lsass",
    "4625",
    "4688",
    "4720",
    "7045",
    "1102",
    "critical",
    "high",
    "error",
    "failed",
    "denied",
    "unauthorized",
    "suspicious",
    "malware",
    "ransom",
    "stealer",
    "phish",
    "beacon",
    "c2",
    _IPV4_WILDCARD,
    "ollama",
    "llama-server",
    "cve-",
    "inc-",
    "kritik",
    "yüksek",
    "şüpheli",
    "tehlikeli",
)


@dataclass(frozen=True)
class StagedInputDigest:
    """Result of deterministic staged condensation for long logs / multi-IOC inputs."""

    applied: bool
    condensed_text: str
    original_chars: int
    condensed_chars: int
    line_count: int
    extracted_ioc_count: int
    extracted_id_count: int
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "original_chars": self.original_chars,
            "condensed_chars": self.condensed_chars,
            "line_count": self.line_count,
            "extracted_ioc_count": self.extracted_ioc_count,
            "extracted_id_count": self.extracted_id_count,
            "reasons": list(self.reasons),
        }


def _dedupe_preserve(items: list[str], limit: int) -> tuple[list[str], int]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    overflow = max(0, len(out) - limit)
    return out[:limit], overflow


def condense_long_soc_input(
    masked_text: str,
    *,
    budget: ContextBudgetProfile | None = None,
    ioc_engine: IocEngine | None = None,
    lang: str = "tr",
) -> StagedInputDigest:
    """Condense long log pastes or multi-IOC inputs into a compact, budget-safe digest.

    Caller MUST run prompt-injection detection and PII/API-key masking BEFORE calling this function.
    """
    prof = budget or resolve_context_budget_profile(None)
    engine = ioc_engine or IocEngine()
    cleaned = strip_bidi_controls(str(masked_text or "")).strip()
    orig_len = len(cleaned)
    bounded = cleaned[:MAX_STAGED_SCAN_CHARS]

    raw_lines = [ln.strip() for ln in bounded.splitlines() if ln.strip()][:MAX_STAGED_LINES]
    line_count = len(raw_lines)

    extracted = engine.extract(bounded)
    all_iocs = list(extracted.all_iocs)
    cves, cve_more = _dedupe_preserve([m.upper() for m in _CVE_RE.findall(bounded)], 10)
    incs, inc_more = _dedupe_preserve([m.upper() for m in _INC_RE.findall(bounded)], 8)
    anls, anl_more = _dedupe_preserve([m.upper() for m in _ANL_RE.findall(bounded)], 8)
    id_count = len(cves) + cve_more + len(incs) + inc_more + len(anls) + anl_more

    reasons: list[str] = []
    if orig_len > prof.staged_summary_trigger_chars:
        reasons.append("long_input")
    if len(all_iocs) >= prof.staged_summary_trigger_iocs:
        reasons.append("multi_ioc")
    if line_count >= prof.staged_summary_trigger_lines:
        reasons.append("many_lines")

    if not reasons:
        fit = bounded[: prof.max_question_chars]
        return StagedInputDigest(
            applied=False,
            condensed_text=fit,
            original_chars=orig_len,
            condensed_chars=len(fit),
            line_count=line_count,
            extracted_ioc_count=len(all_iocs),
            extracted_id_count=id_count,
            reasons=(),
        )

    is_en = str(lang or "tr").strip().lower().startswith("en")
    target_cap = max(700, int(prof.max_question_chars))

    # Stage 1: Group & deduplicate IOCs and SOC IDs
    grouped_iocs: dict[str, list[str]] = {}
    for ioc in all_iocs:
        grouped_iocs.setdefault(ioc.ioc_type.value, []).append(ioc.value_norm)

    entity_lines: list[str] = []
    if incs or cves or anls:
        parts: list[str] = []
        if incs:
            parts.append("INC=" + ",".join(incs) + (f" (+{inc_more})" if inc_more else ""))
        if cves:
            parts.append("CVE=" + ",".join(cves) + (f" (+{cve_more})" if cve_more else ""))
        if anls:
            parts.append("ANL=" + ",".join(anls) + (f" (+{anl_more})" if anl_more else ""))
        entity_lines.append("IDs: " + " | ".join(parts))

    for ioc_type in ("ip", "domain", "url", "sha256"):
        vals = grouped_iocs.get(ioc_type)
        if not vals:
            continue
        uniq, more = _dedupe_preserve(vals, 6)
        short_vals = [v[:64] + ("…" if len(v) > 64 else "") for v in uniq]
        suffix = f" (+{more})" if more else ""
        entity_lines.append(f"IOC[{ioc_type}]: " + ", ".join(short_vals) + suffix)

    # Stage 2: Score & deduplicate high-signal lines while preserving analyst prompt head/tail
    norm_counts: Counter[str] = Counter()
    scored_lines: list[tuple[int, int, str]] = []
    for idx, line in enumerate(raw_lines):
        norm_key = _NORM_DIGITS_RE.sub("#", line.lower())[:120]
        norm_counts[norm_key] += 1
        if norm_counts[norm_key] > 1:
            continue
        low = line.lower()
        score = 0
        if idx < 2:
            score += 5  # Analyst question is typically at top
        elif idx >= line_count - 2:
            score += 2
        kw_hits = sum(1 for kw in _HIGH_SIGNAL_KEYWORDS if kw in low)
        score += min(6, kw_hits * 2)
        if _CVE_RE.search(line) or _INC_RE.search(line):
            score += 3
        scored_lines.append((score, idx, line[:200]))

    # Sort by priority descending, then original order ascending
    top_scored = sorted(scored_lines, key=lambda t: (-t[0], t[1]))[:14]
    top_ordered = sorted(top_scored, key=lambda t: t[1])

    header = (
        f"[Staged Summary · {orig_len} chars, {line_count} lines, {len(all_iocs)} IOCs]"
        if is_en
        else f"[Kademeli Özet · {orig_len} krk, {line_count} satır, {len(all_iocs)} IOC]"
    )
    sections: list[str] = [header]
    if entity_lines:
        sections.append("\n".join(entity_lines))

    excerpt_header = "High-signal excerpts:" if is_en else "Öne çıkan satırlar:"
    excerpt_lines: list[str] = [excerpt_header]
    for _score, _idx, line in top_ordered:
        norm_key = _NORM_DIGITS_RE.sub("#", line.lower())[:120]
        rep = norm_counts[norm_key]
        suffix = f" [x{rep}]" if rep > 1 else ""
        excerpt_lines.append(f"- {line}{suffix}")

    sections.append("\n".join(excerpt_lines))
    assembled = "\n".join(sections)
    if len(assembled) > target_cap:
        assembled = assembled[: target_cap - 1].rstrip() + "…"

    return StagedInputDigest(
        applied=True,
        condensed_text=assembled,
        original_chars=orig_len,
        condensed_chars=len(assembled),
        line_count=line_count,
        extracted_ioc_count=len(all_iocs),
        extracted_id_count=id_count,
        reasons=tuple(reasons),
    )


def _trim_strings_in_obj(obj: Any, max_str_len: int) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= max_str_len else (obj[: max_str_len - 1].rstrip() + "…")
    if isinstance(obj, list):
        return [_trim_strings_in_obj(x, max_str_len) for x in obj]
    if isinstance(obj, dict):
        return {k: _trim_strings_in_obj(v, max_str_len) for k, v in obj.items()}
    return obj


def compact_grounded_context(
    context: dict[str, Any],
    *,
    max_chars: int = 4400,
) -> tuple[dict[str, Any], bool]:
    """Compact grounded SOC context into valid JSON strictly within `max_chars` (never mid-string slicing).

    Preserves `ozet`, `secili_olaylar`, and `secili_cveler` first; trims secondary lists gracefully.
    """
    cap = max(600, int(max_chars))
    serialized = json.dumps(context, ensure_ascii=False)
    if len(serialized) <= cap:
        return context, False

    compacted = json.loads(serialized)

    # Pass 1: Trim secondary list lengths progressively
    trim_order = (
        ("olay_denetim_gecmisi", 3),
        ("istihbarat_durumu", 3),
        ("son_analizler", 3),
        ("son_olaylar", 3),
        ("tekrarlayan_iocler", 5),
        ("yerel_cveler", 3),
        ("ioc_istihbarat", 2),
        ("olay_kanitlari", 2),
    )
    for key, max_items in trim_order:
        val = compacted.get(key)
        if isinstance(val, list) and len(val) > max_items:
            compacted[key] = val[:max_items]
        if len(json.dumps(compacted, ensure_ascii=False)) <= cap:
            return compacted, True

    # Pass 2: Shorten nested string previews
    for str_limit in (96, 64, 40):
        compacted = _trim_strings_in_obj(compacted, str_limit)
        if len(json.dumps(compacted, ensure_ascii=False)) <= cap:
            return compacted, True

    # Pass 3: Drop lowest-priority secondary keys while preserving `ozet` and explicit selections
    drop_order = (
        "olay_denetim_gecmisi",
        "istihbarat_durumu",
        "son_analizler",
        "tekrarlayan_iocler",
        "yerel_cveler",
        "olay_kanitlari",
        "son_olaylar",
        "ioc_istihbarat",
    )
    for key in drop_order:
        if key in compacted:
            compacted.pop(key, None)
            if len(json.dumps(compacted, ensure_ascii=False)) <= cap:
                return compacted, True

    # Pass 4: Final guarantee — keep ozet + truncated explicit IDs, dropping extras if still over cap
    minimal: dict[str, Any] = {"ozet": compacted.get("ozet") or {}}
    for keep_key in ("secili_olaylar", "secili_cveler"):
        if keep_key in compacted and isinstance(compacted[keep_key], list):
            candidate = dict(minimal)
            candidate[keep_key] = _trim_strings_in_obj(compacted[keep_key][:2], 40)
            if len(json.dumps(candidate, ensure_ascii=False)) <= cap:
                minimal = candidate
    if len(json.dumps(minimal, ensure_ascii=False)) > cap:
        minimal = {"ozet": {}}
    return minimal, True


__all__ = [
    "MAX_STAGED_LINES",
    "MAX_STAGED_SCAN_CHARS",
    "StagedInputDigest",
    "compact_grounded_context",
    "condense_long_soc_input",
]
