"""Offline deterministic MITRE ATT&CK technique mapper & SOC Playbook catalog engine (PAKET 3H).

Security & Reliability Invariants:
- 100% offline: loads static catalog via `resource_path("kalkan_ai", "data", "mitre_playbooks.json")`.
- Process-level catalog cache keyed by `(resolved_path, mtime_ns, size_bytes)` to avoid repeated JSON parsing.
- Strictly advisory (`Tespit != Engelleme`): maps detections to MITRE ATT&CK IDs and analyst checklists only.
- Zero false-positive MITRE tags on SAFE/benign records.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kalkan_ai.core.resources import resource_path

_CATALOG_CACHE: dict[tuple[str, int, int], tuple[dict[str, "MitreTechnique"], str]] = {}
BOD2604_PLAYBOOK_ID = "BOD-26-04"
_BOD2604_HINT_RE = re.compile(
    r"(?i)(?:\bbod[\s-]*26[\s-]*04\b|3\s*g[uü]nl[uü]k\s+(?:acil\s+)?pencere|3-day\s+(?:urgent\s+)?window"
    r"|\bforensic\s+triage\b|\badli\s+triyaj\b|\bcisa\s+kev\b[^\r\n]{0,80}(?:urgent|acil|triage|triyaj|compromise|s[iı]zma))"
)

_MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_URL_HINT_RE = re.compile(r"(?i)(?:hxxps?://|https?://|\bxn--|\bhomograph\b|\bpunycode\b|\blookalike\b|\btyposquat|marka taklidi|oltalama bağlant|doğrulama bağlant|yönlendiren bağlant|şüpheli (?:alan adı|bağlantı|harici)|kimlik avı|phishing link)")
_ATTACHMENT_HINT_RE = re.compile(r"(?i)(?:e-posta eki|\.eml\b|attachment|makro|macro|autoopen|document_open|workbook_open|pdf aksiyon|ek tespit)")
_CRED_OTP_HINT_RE = re.compile(r"(?i)(?:şifre|parola|otp|doğrulama kodu|sms kodu|kart bilg|banka hesab|ödeme yap|havale|iban|credential|password|verify your account|oturum açın|kimlik bilg)")
_POWERSHELL_HINT_RE = re.compile(r"(?i)(?:\b4104\b|powershell|-(?:enc|encodedcommand)\b|frombase64string|\binvoke-expression\b|\biex\b|downloadstring|net\.webclient)")
_SERVICE_7045_RE = re.compile(r"(?i)(?:\b7045\b|yeni (?:windows )?servis|service was installed|new service install)")
_LOG_CLEAR_RE = re.compile(r"(?i)(?:\b(?:104|1102)\b|günlüğü temizlen|log file was cleared|audit log was cleared|event log.*cleared)")
_BRUTE_FORCE_RE = re.compile(r"(?i)(?:\b4625\b|kaba kuvvet|başarısız oturum|brute[- ]?force|failed logon|password spray)")
_LOCAL_ACCT_RE = re.compile(r"(?i)(?:\b4720\b|yeni (?:yerel )?(?:kullanıcı )?hesab|user account was created|local account creat)")
_IOC_C2_RE = re.compile(r"(?i)(?:\bc2\b|komuta ve kontrol|zararlı ioc|malicious ioc|tehdit feed|threat feed|tehdit listesinde|çevrimdışı tehdit|harici itibar|virustotal|abuseipdb)")
_EXEC_FILE_RE = re.compile(r"(?i)(?:çift uzantı|double extension|masquerad|uzantı uyuşmaz|yüksek entropi|high entropy|virtualalloc|writeprocessmemory|createremotethread|wscript\.shell|\bmshta\b|\b\.pdf\.exe\b|\b\.docx\.js\b)")


@dataclass(frozen=True)
class PlaybookStep:
    """Single safe, advisory SOC triage/response checklist step."""

    id: str
    phase: str
    title_tr: str
    title_en: str
    detail_tr: str
    detail_en: str

    def title_for(self, lang: str = "tr") -> str:
        return self.title_en if str(lang).lower() == "en" else self.title_tr

    def detail_for(self, lang: str = "tr") -> str:
        return self.detail_en if str(lang).lower() == "en" else self.detail_tr


@dataclass(frozen=True)
class MitreTechnique:
    """MITRE ATT&CK technique entry with bilingual metadata and SOC playbook steps."""

    technique_id: str
    tactic_tr: str
    tactic_en: str
    name_tr: str
    name_en: str
    summary_tr: str
    summary_en: str
    playbook_steps: tuple[PlaybookStep, ...]

    def tactic_for(self, lang: str = "tr") -> str:
        return self.tactic_en if str(lang).lower() == "en" else self.tactic_tr

    def name_for(self, lang: str = "tr") -> str:
        return self.name_en if str(lang).lower() == "en" else self.name_tr

    def summary_for(self, lang: str = "tr") -> str:
        return self.summary_en if str(lang).lower() == "en" else self.summary_tr


@dataclass(frozen=True)
class MitreMatch:
    """Deterministic mapping between an incident/finding and a MITRE ATT&CK technique."""

    technique: MitreTechnique
    matched_by: tuple[str, ...]

    @property
    def technique_id(self) -> str:
        return self.technique.technique_id


def _load_catalog_cached(catalog_path: Path) -> tuple[dict[str, MitreTechnique], str]:
    try:
        st = catalog_path.stat()
    except OSError:
        return {}, f"MITRE/Playbook kataloğu bulunamadı: {catalog_path.name}"

    cache_key = (str(catalog_path.resolve()), int(st.st_mtime_ns), int(st.st_size))
    cached = _CATALOG_CACHE.get(cache_key)
    if cached is not None:
        return cached

    try:
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
        tech_list = raw.get("techniques") if isinstance(raw, dict) else None
        if not isinstance(tech_list, list):
            return {}, "MITRE/Playbook kataloğu geçersiz biçimde."
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {}, f"MITRE/Playbook kataloğu okunamadı: {exc}"

    catalog: dict[str, MitreTechnique] = {}
    for entry in tech_list:
        if not isinstance(entry, dict):
            continue
        tid = str(entry.get("technique_id") or "").strip().upper()
        if not tid:
            continue
        steps_raw = entry.get("playbook_steps") or []
        steps: list[PlaybookStep] = []
        for s in steps_raw:
            if not isinstance(s, dict):
                continue
            sid = str(s.get("id") or "").strip()
            if not sid:
                continue
            steps.append(
                PlaybookStep(
                    id=sid,
                    phase=str(s.get("phase") or "Triage").strip(),
                    title_tr=str(s.get("title_tr") or sid).strip(),
                    title_en=str(s.get("title_en") or sid).strip(),
                    detail_tr=str(s.get("detail_tr") or "").strip(),
                    detail_en=str(s.get("detail_en") or "").strip(),
                )
            )
        catalog[tid] = MitreTechnique(
            technique_id=tid,
            tactic_tr=str(entry.get("tactic_tr") or "").strip(),
            tactic_en=str(entry.get("tactic_en") or "").strip(),
            name_tr=str(entry.get("name_tr") or tid).strip(),
            name_en=str(entry.get("name_en") or tid).strip(),
            summary_tr=str(entry.get("summary_tr") or "").strip(),
            summary_en=str(entry.get("summary_en") or "").strip(),
            playbook_steps=tuple(steps),
        )

    result = (catalog, "")
    _CATALOG_CACHE[cache_key] = result
    return result


class MitrePlaybookMapper:
    """Deterministically maps incidents, static file findings, IOCs, and Event IDs to MITRE ATT&CK & Playbooks."""

    def __init__(self, *, catalog_path: Path | None = None):
        self.catalog_path = (
            Path(catalog_path)
            if catalog_path is not None
            else resource_path("kalkan_ai", "data", "mitre_playbooks.json")
        )
        self._catalog, self._load_warning = _load_catalog_cached(self.catalog_path)

    @property
    def catalog(self) -> dict[str, MitreTechnique]:
        return self._catalog

    @property
    def load_warning(self) -> str:
        return self._load_warning

    def get_technique(self, technique_id: str) -> MitreTechnique | None:
        tid = (technique_id or "").strip().upper()
        if tid in self._catalog:
            return self._catalog[tid]
        # Sub-technique fallback to parent technique (e.g. T1204.002 -> T1204)
        if "." in tid:
            parent = tid.split(".", 1)[0]
            return self._catalog.get(parent)
        return None

    def get_bod2604_playbook(self) -> MitreTechnique | None:
        """Return the 5-step non-destructive BOD 26-04 forensic triage playbook."""
        return self.get_technique(BOD2604_PLAYBOOK_ID)

    def _resolve_catalog_id(self, raw_id: str) -> str | None:
        tech = self.get_technique(raw_id)
        return tech.technique_id if tech is not None else None

    @staticmethod
    def _is_safe_benign_record(record: dict[str, Any], ioc_links: list[dict[str, Any]]) -> bool:
        risk_lvl = str(record.get("risk_level") or "").strip().upper()
        res = record.get("result") if isinstance(record.get("result"), dict) else {}
        durum = str(res.get("durum") or "").strip().upper()
        try:
            score = int(record.get("risk_score") if record.get("risk_score") is not None else res.get("risk_skoru") or 0)
        except (TypeError, ValueError):
            score = 0
        if res.get("beyaz_liste") is True:
            return True
        explicit_signals = bool(
            record.get("mitre_ids")
            or record.get("rule_matches")
            or record.get("event_id")
            or record.get("event_ids")
            or record.get("bod_26_04")
            or ioc_links
        )
        if explicit_signals:
            return False
        if risk_lvl in {"SAFE", "GUVENLI"} or durum in {"GUVENLI", "SAFE"}:
            return True
        if risk_lvl in {"LOW", ""} and score < 25 and not (res.get("tespit_edilen_taktikler") or []):
            return True
        return False

    def map_incident(
        self,
        record: dict[str, Any] | None,
        *,
        ioc_links: list[dict[str, Any]] | None = None,
    ) -> list[MitreMatch]:
        """Map an incident dict (plus optional IOC evidence links) to deterministic MITRE ATT&CK matches."""
        if not isinstance(record, dict) or not self._catalog:
            return []
        links = list(ioc_links or [])
        if self._is_safe_benign_record(record, links):
            return []

        reasons: dict[str, list[str]] = {}

        def add_match(tid: str, reason: str) -> None:
            resolved = self._resolve_catalog_id(tid)
            if resolved is None:
                return
            bucket = reasons.setdefault(resolved, [])
            if reason and reason not in bucket:
                bucket.append(reason)

        res = record.get("result") if isinstance(record.get("result"), dict) else {}
        prescan = res.get("on_tarama") if isinstance(res.get("on_tarama"), dict) else {}

        # 1. Explicit MITRE IDs from rule matches / structured metadata
        for raw_mid in list(record.get("mitre_ids") or []) + list(res.get("mitre_ids") or []):
            add_match(str(raw_mid), f"rule:{str(raw_mid).strip().upper()}")
        for rm in list(record.get("rule_matches") or []) + list(res.get("rule_matches") or []):
            if isinstance(rm, dict) and rm.get("mitre_id"):
                add_match(str(rm["mitre_id"]), f"rule:{rm.get('rule_id') or rm['mitre_id']}")

        # 2. Structured Windows Event IDs
        event_ids: set[int] = set()
        raw_eids = list(record.get("event_ids") or []) + list(res.get("event_ids") or [])
        if record.get("event_id") is not None:
            raw_eids.append(record.get("event_id"))
        if res.get("event_id") is not None:
            raw_eids.append(res.get("event_id"))
        for raw_eid in raw_eids:
            try:
                if raw_eid is not None and not isinstance(raw_eid, bool):
                    event_ids.add(int(raw_eid))
            except (TypeError, ValueError):
                pass

        if 4104 in event_ids:
            add_match("T1059.001", "event_id:4104")
        if 7045 in event_ids:
            add_match("T1543.003", "event_id:7045")
        if 104 in event_ids or 1102 in event_ids:
            add_match("T1070.001", "event_id:104/1102")
        if 4625 in event_ids:
            add_match("T1110", "event_id:4625")
        if 4720 in event_ids:
            add_match("T1136.001", "event_id:4720")

        # 3. Assemble searchable corpus from incident & analysis fields
        text_parts: list[str] = [
            str(record.get("source") or ""),
            str(record.get("summary") or ""),
            str(res.get("saldiri_kategorisi") or ""),
            str(res.get("teknik_analiz") or ""),
        ]
        for key in ("tespit_edilen_taktikler", "risk_breakdown"):
            vals = res.get(key)
            if isinstance(vals, list):
                text_parts.extend(str(v) for v in vals)
        for key in ("bayraklar", "bulgular", "ekler"):
            vals = prescan.get(key)
            if isinstance(vals, list):
                text_parts.extend(str(v) for v in vals)
        corpus = "\n".join(p for p in text_parts if p)

        # Inline Txxxx references in structured descriptions/tactics
        for m in _MITRE_ID_RE.findall(corpus):
            add_match(m, f"tag:{m}")

        # Pattern-based deterministic mappings
        has_url_ioc = False
        prescan_iocs = prescan.get("iocs")
        if isinstance(prescan_iocs, dict):
            has_url_ioc = bool(prescan_iocs.get("urls") or prescan_iocs.get("domains"))

        if _URL_HINT_RE.search(corpus) or (has_url_ioc and ("oltalama" in corpus.lower() or "phish" in corpus.lower())):
            add_match("T1566.002", "phishing_url")
        if _ATTACHMENT_HINT_RE.search(corpus):
            add_match("T1566.001", "suspicious_attachment")
        if _CRED_OTP_HINT_RE.search(corpus):
            add_match("T1598", "credential_or_otp_lure")
        if _POWERSHELL_HINT_RE.search(corpus):
            add_match("T1059.001", "powershell_pattern")
        if _SERVICE_7045_RE.search(corpus):
            add_match("T1543.003", "windows_service_7045")
        if _LOG_CLEAR_RE.search(corpus):
            add_match("T1070.001", "event_log_cleared")
        if _BRUTE_FORCE_RE.search(corpus):
            add_match("T1110", "brute_force_4625")
        if _LOCAL_ACCT_RE.search(corpus):
            add_match("T1136.001", "local_account_4720")
        if _EXEC_FILE_RE.search(corpus):
            add_match("T1204", "risky_file_execution")

        # 4. IOC / Threat Intel evidence links -> T1071 (and T1566.002 if URL link)
        has_ioc_threat_signal = bool(_IOC_C2_RE.search(corpus))
        for link in links:
            if not isinstance(link, dict):
                continue
            status = str(link.get("approval_status") or link.get("review_status") or "").strip().upper()
            if status == "REJECTED":
                continue
            ioc_type = str(link.get("ioc_type") or "").strip().lower()
            verdict = str(link.get("verdict") or link.get("max_risk_level") or "").strip().upper()
            if ioc_type in {"ip", "domain", "url"} or verdict in {"MALICIOUS", "SUSPICIOUS", "HIGH", "CRITICAL"}:
                has_ioc_threat_signal = True
            if ioc_type == "url":
                add_match("T1566.002", "linked_url_ioc")

        if has_ioc_threat_signal:
            add_match("T1071", "ioc_threat_match")

        # 5. BOD 26-04 Urgent KEV / Forensic Triage Playbook mapping
        bod_info = record.get("bod_26_04") if isinstance(record.get("bod_26_04"), dict) else (
            res.get("bod_26_04") if isinstance(res.get("bod_26_04"), dict) else None
        )
        if isinstance(bod_info, dict):
            if bod_info.get("is_urgent_3day"):
                add_match(BOD2604_PLAYBOOK_ID, "bod2604_3day_window")
            elif bod_info.get("forensic_triage_required"):
                add_match(BOD2604_PLAYBOOK_ID, "bod2604_forensic_hint")
            elif bod_info.get("critical_cwes"):
                add_match(BOD2604_PLAYBOOK_ID, "bod2604_critical_cwe")
        if _BOD2604_HINT_RE.search(corpus):
            add_match(BOD2604_PLAYBOOK_ID, "bod2604_text_signal")

        # Preserve catalog ordering for clean deterministic presentation
        ordered: list[MitreMatch] = []
        for tid, tech in self._catalog.items():
            if tid in reasons:
                ordered.append(MitreMatch(technique=tech, matched_by=tuple(reasons[tid])))
        return ordered


__all__ = [
    "BOD2604_PLAYBOOK_ID",
    "MitreMatch",
    "MitrePlaybookMapper",
    "MitreTechnique",
    "PlaybookStep",
]
