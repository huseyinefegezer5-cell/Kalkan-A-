"""Strictly read-only BOD 26-04 CISA KEV 3-day window & forensic triage classifier (PAKET 7B).

Security & Reliability Invariants:
- 100% offline, read-only, Python standard library only (`dataclasses`, `datetime`, `re`).
- NEVER raises on malformed, missing, future, reversed, oversized, or wrong-type KEV inputs;
  always degrades cleanly to safe defaults (`window_status="unknown"`, `is_urgent_3day=False`).
- Treats BOD 26-04 / KEV metadata strictly as prioritization & analyst triage guidance,
  never as standalone proof of local exploitation or automatic remediation trigger.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

from kalkan_ai.core.sanitization import strip_bidi_controls

BOD2604_URGENT_WINDOW_DAYS = 3
BOD2604_PLAYBOOK_ID = "BOD-26-04"
MAX_KEV_TEXT_CHARS = 16_384

CRITICAL_CWE_IDS: frozenset[str] = frozenset({
    "CWE-78",
    "CWE-89",
    "CWE-306",
    "CWE-798",
})

_ISO_DATE_PREFIX_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:$|T|\s)")
_CWE_TOKEN_RE = re.compile(r"(?i)\bCWE-(\d{1,5})\b")

_FORENSIC_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forensic triage", re.compile(r"(?i)\bforensic\s+triage\b|\badli\s+triyaj\b")),
    ("forensic", re.compile(r"(?i)\bforensic(?:s)?\b|\badli\s+bili[sş]im\b")),
    ("evidence", re.compile(r"(?i)\bevidence\b|\bu[cç]ucu\s+kan[iı]t\b|\bkan[iı]t\b")),
    ("compromise", re.compile(r"(?i)\bcompromis(?:e|ed|ing)\b|\bs[iı]zma\b|\bi[hĥ]lal\b")),
    ("hunt_ioc", re.compile(r"(?i)\bindicators?\s+of\s+compromise\b|\bthreat\s+hunt")),
)


@dataclass(frozen=True)
class Bod2604Assessment:
    """Structured read-only BOD 26-04 KEV urgency, forensic triage, and CWE classification."""

    cve_id: str
    is_urgent_3day: bool = False
    window_days: int | None = None
    window_status: str = "unknown"  # "urgent_3day" | "standard" | "invalid_reversed" | "unknown"
    priority_tier: str = "UNKNOWN"  # "BOD-26-04-CRITICAL" | "BOD-26-04-ELEVATED" | "STANDARD" | "UNKNOWN"
    date_added: str = ""
    due_date: str = ""
    date_added_valid: bool = False
    due_date_valid: bool = False
    date_added_in_future: bool = False
    forensic_triage_required: bool = False
    forensic_hints: tuple[str, ...] = ()
    critical_cwes: tuple[str, ...] = ()
    recommended_playbook_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": strip_bidi_controls(self.cve_id),
            "is_urgent_3day": self.is_urgent_3day,
            "window_days": self.window_days,
            "window_status": self.window_status,
            "priority_tier": self.priority_tier,
            "date_added": strip_bidi_controls(self.date_added),
            "due_date": strip_bidi_controls(self.due_date),
            "date_added_valid": self.date_added_valid,
            "due_date_valid": self.due_date_valid,
            "date_added_in_future": self.date_added_in_future,
            "forensic_triage_required": self.forensic_triage_required,
            "forensic_hints": list(self.forensic_hints),
            "critical_cwes": list(self.critical_cwes),
            "recommended_playbook_id": self.recommended_playbook_id,
        }


def _safe_parse_iso_date(raw: Any) -> tuple[date | None, str]:
    """Parse YYYY-MM-DD (or ISO-8601 date prefix) safely without raising on invalid types/dates."""
    if not isinstance(raw, str):
        return None, ""
    cleaned = strip_bidi_controls(raw).strip()[:32]
    if not cleaned:
        return None, ""
    m = _ISO_DATE_PREFIX_RE.match(cleaned)
    if not m:
        return None, cleaned
    try:
        parsed = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None, cleaned
    return parsed, parsed.isoformat()


def _bounded_str(val: Any, max_len: int = MAX_KEV_TEXT_CHARS) -> str:
    if not isinstance(val, str):
        return ""
    return strip_bidi_controls(val[:max_len])


def _extract_critical_cwes(kev_entry: dict[str, Any], corpus: str) -> tuple[str, ...]:
    found: set[str] = set()
    raw_cwes = kev_entry.get("cwes")
    if isinstance(raw_cwes, list):
        for item in raw_cwes[:64]:
            if isinstance(item, str):
                for num in _CWE_TOKEN_RE.findall(item[:64]):
                    cid = f"CWE-{int(num)}"
                    if cid in CRITICAL_CWE_IDS:
                        found.add(cid)
    elif isinstance(raw_cwes, str):
        for num in _CWE_TOKEN_RE.findall(raw_cwes[:512]):
            cid = f"CWE-{int(num)}"
            if cid in CRITICAL_CWE_IDS:
                found.add(cid)

    for num in _CWE_TOKEN_RE.findall(corpus):
        cid = f"CWE-{int(num)}"
        if cid in CRITICAL_CWE_IDS:
            found.add(cid)
    return tuple(sorted(found))


def classify_kev_bod2604(
    kev_entry: Any,
    *,
    today: date | None = None,
) -> Bod2604Assessment:
    """Classify a CISA KEV entry under BOD 26-04 (3-day urgent window, forensic hints, critical CWEs)."""
    if not isinstance(kev_entry, dict):
        return Bod2604Assessment(cve_id="", is_urgent_3day=False, window_status="unknown", priority_tier="UNKNOWN")

    cve_id = _bounded_str(kev_entry.get("cveID") or kev_entry.get("cve_id") or "", max_len=40).strip().upper()
    added_dt, added_str = _safe_parse_iso_date(kev_entry.get("dateAdded"))
    due_dt, due_str = _safe_parse_iso_date(kev_entry.get("dueDate"))
    ref_today = today or datetime.now(timezone.utc).date()

    added_valid = added_dt is not None
    due_valid = due_dt is not None
    added_in_future = bool(added_dt is not None and added_dt > ref_today)

    window_days: int | None = None
    is_urgent_3day = False
    window_status = "unknown"

    if added_dt is not None and due_dt is not None:
        delta = (due_dt - added_dt).days
        if delta < 0:
            window_days = None
            window_status = "invalid_reversed"
            is_urgent_3day = False
        elif delta <= BOD2604_URGENT_WINDOW_DAYS:
            window_days = delta
            window_status = "urgent_3day"
            is_urgent_3day = True
        else:
            window_days = delta
            window_status = "standard"
            is_urgent_3day = False

    # Build bounded text corpus from KEV narrative fields
    text_parts = [
        _bounded_str(kev_entry.get("notes"), max_len=8192),
        _bounded_str(kev_entry.get("requiredAction"), max_len=4096),
        _bounded_str(kev_entry.get("shortDescription"), max_len=4096),
        _bounded_str(kev_entry.get("vulnerabilityName"), max_len=1024),
    ]
    corpus = "\n".join(p for p in text_parts if p)

    forensic_hints: list[str] = []
    for label, pattern in _FORENSIC_HINT_PATTERNS:
        if pattern.search(corpus):
            forensic_hints.append(label)

    critical_cwes = _extract_critical_cwes(kev_entry, corpus)
    forensic_triage_required = bool(is_urgent_3day or forensic_hints)

    if is_urgent_3day:
        priority_tier = "BOD-26-04-CRITICAL"
    elif forensic_hints or critical_cwes:
        priority_tier = "BOD-26-04-ELEVATED"
    elif window_status == "standard":
        priority_tier = "STANDARD"
    else:
        priority_tier = "UNKNOWN"

    recommended_playbook = (
        BOD2604_PLAYBOOK_ID
        if (is_urgent_3day or forensic_triage_required or bool(critical_cwes))
        else ""
    )

    return Bod2604Assessment(
        cve_id=cve_id,
        is_urgent_3day=is_urgent_3day,
        window_days=window_days,
        window_status=window_status,
        priority_tier=priority_tier,
        date_added=added_str,
        due_date=due_str,
        date_added_valid=added_valid,
        due_date_valid=due_valid,
        date_added_in_future=added_in_future,
        forensic_triage_required=forensic_triage_required,
        forensic_hints=tuple(forensic_hints),
        critical_cwes=critical_cwes,
        recommended_playbook_id=recommended_playbook,
    )


def classify_kev_catalog(
    entries: dict[str, dict[str, Any]],
    *,
    today: date | None = None,
) -> dict[str, Bod2604Assessment]:
    """Batch-classify a parsed CISA KEV catalog mapping `cve_id -> Bod2604Assessment`."""
    if not isinstance(entries, dict):
        return {}
    result: dict[str, Bod2604Assessment] = {}
    for cve_id, entry in entries.items():
        if not isinstance(cve_id, str):
            continue
        assessment = classify_kev_bod2604(entry, today=today)
        result[cve_id.strip().upper()] = assessment
    return result


__all__ = [
    "BOD2604_PLAYBOOK_ID",
    "BOD2604_URGENT_WINDOW_DAYS",
    "Bod2604Assessment",
    "CRITICAL_CWE_IDS",
    "classify_kev_bod2604",
    "classify_kev_catalog",
]
