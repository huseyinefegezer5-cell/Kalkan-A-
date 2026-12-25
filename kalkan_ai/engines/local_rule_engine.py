"""Pure-Python, zero-C-dependency local static pattern rule engine (YARA-like, PAKET 3D).

Security & Reliability Invariants:
- Loads rule catalog via `resource_path("kalkan_ai", "data", "local_static_rules.json")` (no Path.cwd() reliance).
- Strictly bounded scan window (`MAX_RULE_SCAN_BYTES = 2 MB`) with ReDoS-safe patterns.
- Never crashes on missing or malformed rule JSON; falls back cleanly to an empty rule list with warning.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kalkan_ai.core.resources import resource_path

MAX_RULE_SCAN_BYTES = 2 * 1024 * 1024  # 2 MB
VALID_SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
_SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Process-level compiled rule catalog cache keyed by (resolved_path_str, mtime_ns, size_bytes)
_RULE_CATALOG_CACHE: dict[tuple[str, int, int], tuple[tuple["_CompiledRule", ...], str]] = {}


@dataclass(frozen=True)
class StaticRule:
    """Single compiled local static pattern rule (MITRE-ready for PAKET 3H)."""

    rule_id: str
    name: str
    severity: str
    category: str
    tags: tuple[str, ...]
    mitre_id: str
    description_tr: str
    description_en: str
    byte_patterns: tuple[str, ...]
    regex_patterns: tuple[str, ...]


@dataclass(frozen=True)
class RuleMatch:
    """Single matched local static rule with bounded evidence tokens."""

    rule_id: str
    name: str
    severity: str
    category: str
    tags: tuple[str, ...]
    mitre_id: str
    description_tr: str
    description_en: str
    matched_patterns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "category": self.category,
            "tags": list(self.tags),
            "mitre_id": self.mitre_id,
            "description_tr": self.description_tr,
            "description_en": self.description_en,
            "matched_patterns": list(self.matched_patterns),
        }


@dataclass(frozen=True)
class RuleScanResult:
    """Output of scanning a bounded byte buffer against the local static rule catalog."""

    matches: tuple[RuleMatch, ...]
    scanned_bytes: int
    truncated: bool
    rules_loaded: int
    load_warning: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "matches": [m.to_dict() for m in self.matches],
            "scanned_bytes": self.scanned_bytes,
            "truncated": self.truncated,
            "rules_loaded": self.rules_loaded,
            "load_warning": self.load_warning,
        }


@dataclass(frozen=True)
class _CompiledRule:
    rule: StaticRule
    ascii_needles: tuple[tuple[str, bytes], ...]
    utf16_needles: tuple[tuple[str, bytes], ...]
    compiled_regexes: tuple[tuple[str, re.Pattern[str]], ...]


class LocalRuleEngine:
    """Loads local static pattern rules via resource_path and scans bounded byte slices offline."""

    def __init__(self, *, rules_path: Path | None = None):
        self.rules_path = Path(rules_path) if rules_path is not None else resource_path(
            "kalkan_ai", "data", "local_static_rules.json"
        )
        self._compiled: tuple[_CompiledRule, ...] = ()
        self._load_warning: str = ""
        self._load_rules()

    @property
    def rules_loaded(self) -> int:
        return len(self._compiled)

    @property
    def load_warning(self) -> str:
        return self._load_warning

    def _load_rules(self) -> None:
        try:
            st = self.rules_path.stat()
        except OSError:
            self._load_warning = f"Yerel kural dosyası bulunamadı: {self.rules_path.name}"
            self._compiled = ()
            return

        cache_key = (str(self.rules_path.resolve()), int(st.st_mtime_ns), int(st.st_size))
        cached = _RULE_CATALOG_CACHE.get(cache_key)
        if cached is not None:
            self._compiled, self._load_warning = cached
            return

        try:
            raw_obj = json.loads(self.rules_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self._load_warning = f"Yerel kural dosyası okunamadı: {exc}"
            self._compiled = ()
            _RULE_CATALOG_CACHE[cache_key] = (self._compiled, self._load_warning)
            return

        if not isinstance(raw_obj, dict) or not isinstance(raw_obj.get("rules"), list):
            self._load_warning = "Yerel kural dosyası şeması geçersiz."
            self._compiled = ()
            _RULE_CATALOG_CACHE[cache_key] = (self._compiled, self._load_warning)
            return

        compiled_list: list[_CompiledRule] = []
        for entry in raw_obj["rules"]:
            if not isinstance(entry, dict):
                continue
            rule_id = str(entry.get("rule_id") or "").strip()
            name = str(entry.get("name") or "").strip()
            if not rule_id or not name:
                continue
            sev = str(entry.get("severity") or "medium").strip().lower()
            if sev not in _SEVERITY_RANK:
                sev = "medium"
            category = str(entry.get("category") or "general").strip()
            tags = tuple(
                str(t).strip().lower()
                for t in (entry.get("tags") if isinstance(entry.get("tags"), list) else [])
                if str(t).strip()
            )
            mitre_id = str(entry.get("mitre_id") or "").strip().upper()
            desc_tr = str(entry.get("description_tr") or name).strip()
            desc_en = str(entry.get("description_en") or name).strip()

            raw_bytes_pats = entry.get("byte_patterns") if isinstance(entry.get("byte_patterns"), list) else []
            byte_pats = tuple(str(p) for p in raw_bytes_pats if isinstance(p, str) and p)
            raw_regex_pats = entry.get("regex_patterns") if isinstance(entry.get("regex_patterns"), list) else []
            regex_pats = tuple(str(p) for p in raw_regex_pats if isinstance(p, str) and p)

            ascii_needles = tuple((p, p.lower().encode("ascii", errors="ignore")) for p in byte_pats if p.isascii())
            utf16_needles = tuple((p, p.lower().encode("utf-16le", errors="ignore")) for p in byte_pats if p.isascii())
            compiled_regexes: list[tuple[str, re.Pattern[str]]] = []
            for pat in regex_pats:
                try:
                    compiled_regexes.append((pat, re.compile(pat)))
                except re.error:
                    continue

            rule = StaticRule(
                rule_id=rule_id,
                name=name,
                severity=sev,
                category=category,
                tags=tags,
                mitre_id=mitre_id,
                description_tr=desc_tr,
                description_en=desc_en,
                byte_patterns=byte_pats,
                regex_patterns=regex_pats,
            )
            compiled_list.append(
                _CompiledRule(
                    rule=rule,
                    ascii_needles=tuple((p, b) for p, b in ascii_needles if b),
                    utf16_needles=tuple((p, b) for p, b in utf16_needles if b),
                    compiled_regexes=tuple(compiled_regexes),
                )
            )
        self._compiled = tuple(compiled_list)
        _RULE_CATALOG_CACHE[cache_key] = (self._compiled, self._load_warning)

    def scan_bytes(self, data: bytes, *, max_bytes: int = MAX_RULE_SCAN_BYTES) -> RuleScanResult:
        """Scan up to `max_bytes` (default 2 MB) against all loaded static rules."""
        raw = bytes(data or b"")
        limit = max(1, min(MAX_RULE_SCAN_BYTES, int(max_bytes)))
        truncated = len(raw) > limit
        sample = raw[:limit]
        if not sample or not self._compiled:
            return RuleScanResult(
                matches=(),
                scanned_bytes=len(sample),
                truncated=truncated,
                rules_loaded=self.rules_loaded,
                load_warning=self._load_warning,
            )

        lowered_bytes = sample.lower()
        # Decode bounded latin-1 text only if at least one rule uses regex patterns
        sample_text: str | None = None
        if any(cr.compiled_regexes for cr in self._compiled):
            sample_text = sample.decode("latin-1", errors="ignore")

        matches: list[RuleMatch] = []
        for cr in self._compiled:
            hit_tokens: list[str] = []
            seen: set[str] = set()
            for label, needle in cr.ascii_needles:
                if needle in lowered_bytes and label not in seen:
                    seen.add(label)
                    hit_tokens.append(label)
            for label, needle_u16 in cr.utf16_needles:
                if label not in seen and needle_u16 in lowered_bytes:
                    seen.add(label)
                    hit_tokens.append(f"{label} (UTF-16)")
            if sample_text is not None:
                for _pat, rx in cr.compiled_regexes:
                    m = rx.search(sample_text)
                    if m is not None:
                        tok = m.group(0).strip()[:48] or _pat
                        if tok not in seen:
                            seen.add(tok)
                            hit_tokens.append(tok)
            if hit_tokens:
                r = cr.rule
                matches.append(
                    RuleMatch(
                        rule_id=r.rule_id,
                        name=r.name,
                        severity=r.severity,
                        category=r.category,
                        tags=r.tags,
                        mitre_id=r.mitre_id,
                        description_tr=r.description_tr,
                        description_en=r.description_en,
                        matched_patterns=tuple(hit_tokens[:8]),
                    )
                )

        matches.sort(key=lambda m: (-_SEVERITY_RANK.get(m.severity, 0), m.rule_id))
        return RuleScanResult(
            matches=tuple(matches),
            scanned_bytes=len(sample),
            truncated=truncated,
            rules_loaded=self.rules_loaded,
            load_warning=self._load_warning,
        )


__all__ = [
    "LocalRuleEngine",
    "MAX_RULE_SCAN_BYTES",
    "RuleMatch",
    "RuleScanResult",
    "StaticRule",
    "VALID_SEVERITIES",
]
