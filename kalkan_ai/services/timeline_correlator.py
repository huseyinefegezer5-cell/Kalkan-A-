"""Strictly read-only Cross-Module Event Timeline Correlator (PAKET 4D).

Security & Isolation Invariants:
- 100% read-only: NEVER writes, updates, or deletes any SQLite record.
- Demo Mode safe: operates strictly on the repository instances bound to the active database.
- Bounded memory/CPU: hard cap of `MAX_TIMELINE_ENTRIES = 200`, deduplicated, chronologically sorted (oldest -> newest).
- Pure Python standard library + existing `kalkan_ai` repositories only.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

from kalkan_ai.core.logging import get_logger
from kalkan_ai.incidents.correlation_engine import (
    MAX_CORRELATION_COMPARISONS,
    MAX_CORRELATION_INDICATORS,
    classify_cve_link_evidence,
    compute_signal_strength,
    is_excluded_correlation_indicator,
)

_logger = get_logger("kalkan_ai.services.timeline_correlator")

MAX_TIMELINE_ENTRIES = 200
MAX_SCAN_RECORDS = 400

_CVE_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"(?i)\b[0-9a-f]{64}\b")


@dataclass(frozen=True)
class TimelineEntry:
    """Single chronological, deduplicated cross-module event in a correlated timeline."""

    timestamp: str
    source_module: str  # "incident" | "phishing" | "email" | "ioc" | "cve" | "endpoint" | "event_log" | "audit"
    event_type: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "BILGI"
    title: str
    summary: str
    matched_indicators: tuple[str, ...]
    record_id: str
    correlation_reason: str
    evidence_tier: str = "verified"  # "verified" | "text_mention"

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "source_module": self.source_module,
            "event_type": self.event_type,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "matched_indicators": list(self.matched_indicators),
            "record_id": self.record_id,
            "correlation_reason": self.correlation_reason,
            "evidence_tier": self.evidence_tier,
        }


@dataclass(frozen=True)
class CorrelatedTimeline:
    """Chronologically ordered (oldest -> newest) cross-module event timeline."""

    anchor_incident_id: str
    query_indicators: tuple[str, ...]
    entries: tuple[TimelineEntry, ...]
    truncated: bool = False
    total_matched: int = 0
    signal_strength: str = "NONE"  # "NONE" | "LOW_MENTION_ONLY" | "MEDIUM" | "HIGH"
    excluded_indicators: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor_incident_id": self.anchor_incident_id,
            "query_indicators": list(self.query_indicators),
            "entries": [e.to_dict() for e in self.entries],
            "truncated": self.truncated,
            "total_matched": self.total_matched,
            "signal_strength": self.signal_strength,
            "excluded_indicators": list(self.excluded_indicators),
        }


def _norm_indicator(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    # Normalize defanged variants (hxxp -> http, [.] -> .) for matching only
    cleaned = text.replace("[.]", ".").replace("(.)", ".")
    cleaned = re.sub(r"(?i)^hxxps://", "https://", cleaned)
    cleaned = re.sub(r"(?i)^hxxp://", "http://", cleaned)
    if _CVE_RE.fullmatch(cleaned):
        return cleaned.upper()
    return cleaned.lower()


def _normalize_severity(raw: Any) -> str:
    up = str(raw or "BILGI").strip().upper()
    mapping = {
        "CRITICAL": "CRITICAL",
        "KRITIK": "CRITICAL",
        "KRİTİK": "CRITICAL",
        "HIGH": "HIGH",
        "YUKSEK": "HIGH",
        "YÜKSEK": "HIGH",
        "TEHLIKELI": "HIGH",
        "TEHLİKELİ": "HIGH",
        "MEDIUM": "MEDIUM",
        "SUPHELI": "MEDIUM",
        "ŞÜPHELİ": "MEDIUM",
        "LOW": "LOW",
        "DUSUK": "LOW",
        "DÜŞÜK": "LOW",
        "SAFE": "LOW",
        "GUVENLI": "LOW",
        "GÜVENLİ": "LOW",
    }
    return mapping.get(up, "BILGI")


def _classify_analysis_module(module_name: str) -> str:
    low = (module_name or "").strip().lower()
    if "mail" in low or "imap" in low or "e-posta" in low or "eposta" in low:
        return "email"
    if "dosya" in low or "file" in low or "endpoint" in low or "sistem" in low:
        return "endpoint"
    if "event" in low or "olay günlüğü" in low:
        return "event_log"
    if "cve" in low:
        return "cve"
    return "phishing"


def _find_matching_indicators(haystack: str, norm_indicators: list[str]) -> list[str]:
    if not haystack or not norm_indicators:
        return []
    hay_norm = _norm_indicator(haystack)
    matched: list[str] = []
    for ind in norm_indicators:
        if len(ind) < 3:
            continue
        if ind.lower() in hay_norm:
            matched.append(ind)
    return matched


class TimelineCorrelator:
    """Correlates local SOC records across modules using shared indicators (strictly read-only)."""

    def __init__(
        self,
        *,
        incident_repo: Any | None = None,
        analysis_repo: Any | None = None,
        ioc_repo: Any | None = None,
        cve_repo: Any | None = None,
        inventory_repo: Any | None = None,
    ):
        self.incident_repo = incident_repo
        self.analysis_repo = analysis_repo
        self.ioc_repo = ioc_repo
        self.cve_repo = cve_repo
        self.inventory_repo = inventory_repo

    def correlate_incident(
        self,
        incident_id: str,
        *,
        extra_events: Iterable[dict[str, Any]] | None = None,
        max_entries: int = MAX_TIMELINE_ENTRIES,
    ) -> CorrelatedTimeline:
        """Build a cross-module correlated timeline anchored on `incident_id`."""
        inc_id = str(incident_id or "").strip()
        if not inc_id or self.incident_repo is None:
            return CorrelatedTimeline(anchor_incident_id=inc_id, query_indicators=(), entries=())

        anchor = None
        try:
            many = self.incident_repo.get_many_by_ids([inc_id], limit=1)
            anchor = many[0] if many else None
        except Exception:
            anchor = None
        if anchor is None:
            return CorrelatedTimeline(anchor_incident_id=inc_id, query_indicators=(), entries=())

        seed_indicators: list[str] = []
        excluded_indicators: list[str] = []
        mention_only_indicators: set[str] = set()
        indicator_ids: list[int] = []

        # Collect linked IOCs from anchor incident (skip REJECTED and loopback/localhost)
        try:
            for link in self.incident_repo.list_indicator_links_detailed(inc_id, limit=100):
                if str(link.get("approval_status") or "").strip().upper() == "REJECTED":
                    continue
                val = _norm_indicator(link.get("value_norm") or link.get("indicator_value") or "")
                if not val:
                    continue
                if is_excluded_correlation_indicator(val):
                    if val not in excluded_indicators:
                        excluded_indicators.append(val)
                    continue
                if val not in seed_indicators and len(seed_indicators) < MAX_CORRELATION_INDICATORS:
                    seed_indicators.append(val)
                ind_id = link.get("indicator_id")
                if isinstance(ind_id, int) and ind_id > 0:
                    indicator_ids.append(ind_id)
        except Exception as exc:
            _logger.warning("Korelasyon IOC bağlantıları okunamadı (%s): %s", inc_id, type(exc).__name__)

        # Collect linked CVEs from anchor incident (track CVE_TEXT_MENTION separately from verified evidence)
        try:
            for cl in self.incident_repo.list_cve_links_detailed(inc_id, limit=100):
                tier = classify_cve_link_evidence(cl)
                if tier == "rejected":
                    continue
                cve_id = _norm_indicator(cl.get("cve_id") or "")
                if cve_id and cve_id not in seed_indicators and len(seed_indicators) < MAX_CORRELATION_INDICATORS:
                    seed_indicators.append(cve_id)
                    if tier == "text_mention":
                        mention_only_indicators.add(cve_id)
                elif cve_id and tier == "verified":
                    mention_only_indicators.discard(cve_id)
        except Exception as exc:
            _logger.warning("Korelasyon CVE bağlantıları okunamadı (%s): %s", inc_id, type(exc).__name__)

        # Extract any inline CVEs/IPs/hashes from anchor summary (excluding loopback/localhost)
        anchor_text = f"{getattr(anchor, 'summary', '')} {getattr(anchor, 'source', '')}"
        for rx in (_CVE_RE, _IPV4_RE, _SHA256_RE):
            for m in rx.findall(anchor_text):
                norm = _norm_indicator(m)
                if not norm:
                    continue
                if is_excluded_correlation_indicator(norm):
                    if norm not in excluded_indicators:
                        excluded_indicators.append(norm)
                    continue
                if norm not in seed_indicators and len(seed_indicators) < MAX_CORRELATION_INDICATORS:
                    seed_indicators.append(norm)
                    if rx is _CVE_RE:
                        mention_only_indicators.add(norm)

        if not seed_indicators:
            return CorrelatedTimeline(
                anchor_incident_id=inc_id,
                query_indicators=(),
                entries=(),
                excluded_indicators=tuple(excluded_indicators),
            )

        anchor_entry = TimelineEntry(
            timestamp=str(getattr(anchor, "created_at", "") or ""),
            source_module="incident",
            event_type="anchor_incident",
            severity=_normalize_severity(getattr(anchor, "risk_level", None) or getattr(anchor, "severity", "MEDIUM")),
            title=f"Olay {inc_id}",
            summary=str(getattr(anchor, "summary", "") or getattr(anchor, "source", "") or inc_id)[:240],
            matched_indicators=tuple(seed_indicators[:6]),
            record_id=inc_id,
            correlation_reason="Seçili ana olay",
        )

        return self.correlate_indicators(
            seed_indicators,
            anchor_incident_id=inc_id,
            anchor_entry=anchor_entry,
            seed_indicator_ids=indicator_ids,
            extra_events=extra_events,
            max_entries=max_entries,
            mention_only_indicators=mention_only_indicators,
            pre_excluded_indicators=excluded_indicators,
        )

    def correlate_indicators(
        self,
        indicators: Iterable[str],
        *,
        anchor_incident_id: str = "",
        anchor_entry: TimelineEntry | None = None,
        seed_indicator_ids: Iterable[int] = (),
        extra_events: Iterable[dict[str, Any]] | None = None,
        max_entries: int = MAX_TIMELINE_ENTRIES,
        mention_only_indicators: set[str] | frozenset[str] = frozenset(),
        pre_excluded_indicators: Iterable[str] = (),
    ) -> CorrelatedTimeline:
        """Correlate all local DB records matching any indicator in `indicators` with O(N^2) bounds."""
        cap = max(1, min(MAX_TIMELINE_ENTRIES, int(max_entries)))
        norm_indicators: list[str] = []
        excluded_indicators: list[str] = list(dict.fromkeys(str(x) for x in pre_excluded_indicators if x))
        budget_truncated = False

        for raw in indicators:
            norm = _norm_indicator(raw)
            if not norm:
                continue
            if is_excluded_correlation_indicator(norm):
                if norm not in excluded_indicators:
                    excluded_indicators.append(norm)
                continue
            if norm not in norm_indicators:
                if len(norm_indicators) >= MAX_CORRELATION_INDICATORS:
                    budget_truncated = True
                    break
                norm_indicators.append(norm)

        if not norm_indicators:
            return CorrelatedTimeline(
                anchor_incident_id=anchor_incident_id,
                query_indicators=(),
                entries=(),
                truncated=budget_truncated,
                excluded_indicators=tuple(excluded_indicators),
            )

        collected: list[TimelineEntry] = []
        comparisons_used = 0
        mention_set = {_norm_indicator(m) for m in mention_only_indicators if m}

        def _bounded_match(haystack: str) -> list[str]:
            nonlocal comparisons_used, budget_truncated
            if comparisons_used >= MAX_CORRELATION_COMPARISONS:
                budget_truncated = True
                return []
            comparisons_used += len(norm_indicators)
            return _find_matching_indicators(haystack, norm_indicators)

        def _tier_for_hits(hits: list[str]) -> str:
            if hits and all(h in mention_set for h in hits):
                return "text_mention"
            return "verified"

        # 1. Correlated Incidents
        if self.incident_repo is not None:
            try:
                all_incidents = self.incident_repo.list_incidents(limit=MAX_SCAN_RECORDS)
            except Exception:
                all_incidents = []
            for inc in all_incidents:
                rid = str(getattr(inc, "id", "") or "")
                if not rid or rid == anchor_incident_id:
                    continue
                hay_parts = [
                    str(getattr(inc, "summary", "") or ""),
                    str(getattr(inc, "source", "") or ""),
                    str(getattr(inc, "content_sha256", "") or ""),
                ]
                try:
                    for lk in self.incident_repo.list_indicator_links_detailed(rid, limit=50):
                        hay_parts.append(str(lk.get("value_norm") or lk.get("indicator_value") or ""))
                except Exception as exc:
                    _logger.warning("İlişkili olay IOC okuma hatası (%s): %s", rid, type(exc).__name__)
                try:
                    for cl in self.incident_repo.list_cve_links_detailed(rid, limit=50):
                        hay_parts.append(str(cl.get("cve_id") or ""))
                except Exception as exc:
                    _logger.warning("İlişkili olay CVE okuma hatası (%s): %s", rid, type(exc).__name__)
                hits = _bounded_match(" ".join(hay_parts))
                if hits:
                    tier = _tier_for_hits(hits)
                    reason_prefix = (
                        "Yalnızca metinsel CVE referansı (doğrulanmış sistem etkisi değildir)"
                        if tier == "text_mention"
                        else "Ortak gösterge"
                    )
                    collected.append(
                        TimelineEntry(
                            timestamp=str(getattr(inc, "created_at", "") or ""),
                            source_module="incident",
                            event_type="related_incident",
                            severity=_normalize_severity(getattr(inc, "risk_level", None) or getattr(inc, "severity", "MEDIUM")),
                            title=f"İlişkili Olay {rid}",
                            summary=str(getattr(inc, "summary", "") or getattr(inc, "source", ""))[:240],
                            matched_indicators=tuple(hits),
                            record_id=rid,
                            correlation_reason=f"{reason_prefix}: {', '.join(hits[:3])}",
                            evidence_tier=tier,
                        )
                    )

        # 2. IOC Observations
        if self.ioc_repo is not None:
            ind_ids = list(seed_indicator_ids)
            for ind_id in ind_ids[:30]:
                try:
                    obs_list = self.ioc_repo.list_observations_for_indicator(ind_id, limit=50)
                except Exception:
                    obs_list = []
                for obs in obs_list:
                    val = _norm_indicator(obs.get("value_norm") or obs.get("raw_value") or "")
                    if val and is_excluded_correlation_indicator(val):
                        if val not in excluded_indicators:
                            excluded_indicators.append(val)
                        continue
                    hits = [val] if val else norm_indicators[:1]
                    obs_id = str(obs.get("id") or obs.get("analysis_id") or f"ioc-{ind_id}")
                    collected.append(
                        TimelineEntry(
                            timestamp=str(obs.get("observed_at") or obs.get("created_at") or ""),
                            source_module="ioc",
                            event_type="ioc_observation",
                            severity=_normalize_severity(obs.get("risk_level") or "MEDIUM"),
                            title=f"IOC Gözlemi ({str(obs.get('ioc_type') or 'ioc').upper()})",
                            summary=str(obs.get("context") or obs.get("raw_value") or val)[:240],
                            matched_indicators=tuple(hits),
                            record_id=obs_id,
                            correlation_reason=f"IOC korelasyonu: {', '.join(hits[:2])}",
                        )
                    )

        # 3. Analyses (Phishing / Email / File scans)
        if self.analysis_repo is not None:
            try:
                analyses = self.analysis_repo.list_recent(limit=MAX_SCAN_RECORDS)
            except Exception:
                analyses = []
            for rec in analyses:
                rid = str(getattr(rec, "id", "") or "")
                mod_name = str(
                    getattr(rec, "source_label", "")
                    or getattr(rec, "source_type", "")
                    or getattr(rec, "module", "")
                    or ""
                )
                summary_txt = str(
                    getattr(rec, "redacted_preview", "")
                    or getattr(rec, "summary", "")
                    or ""
                )
                raw_details = (
                    getattr(rec, "findings", None)
                    or getattr(rec, "findings_json", "")
                    or getattr(rec, "result_json", "")
                    or getattr(rec, "details_json", "")
                    or getattr(rec, "details", "")
                    or ""
                )
                if isinstance(raw_details, dict):
                    details_str = json.dumps(raw_details, ensure_ascii=False)
                else:
                    details_str = str(raw_details)
                hits = _bounded_match(f"{summary_txt} {details_str}")
                if hits:
                    src_mod = _classify_analysis_module(mod_name)
                    collected.append(
                        TimelineEntry(
                            timestamp=str(getattr(rec, "timestamp", "") or getattr(rec, "created_at", "") or ""),
                            source_module=src_mod,
                            event_type="analysis_record",
                            severity=_normalize_severity(getattr(rec, "risk_level", None) or getattr(rec, "status", "BILGI")),
                            title=mod_name or "Analiz Kaydı",
                            summary=summary_txt[:240],
                            matched_indicators=tuple(hits),
                            record_id=rid or f"ana-{len(collected)}",
                            correlation_reason=f"Analiz eşleşmesi: {', '.join(hits[:3])}",
                            evidence_tier=_tier_for_hits(hits),
                        )
                    )

        # 4. Endpoint Inventory Snapshot (processes / installed software)
        if self.inventory_repo is not None:
            try:
                items = self.inventory_repo.get_latest_snapshot()
            except Exception:
                items = []
            for idx, item in enumerate(items[:MAX_SCAN_RECORDS]):
                item_name = str(getattr(item, "name", "") or "")
                item_ver = str(getattr(item, "version", "") or "")
                item_cat = str(getattr(item, "category", "") or "endpoint")
                item_meta = str(getattr(item, "metadata_json", "") or "")
                hits = _bounded_match(f"{item_name} {item_ver} {item_meta}")
                if hits:
                    collected.append(
                        TimelineEntry(
                            timestamp=str(getattr(item, "collected_at", "") or ""),
                            source_module="endpoint",
                            event_type=f"inventory_{item_cat}",
                            severity="MEDIUM",
                            title=f"Envanter: {item_name or item_cat}",
                            summary=f"{item_name} {item_ver}".strip()[:240],
                            matched_indicators=tuple(hits),
                            record_id=f"inv-{getattr(item, 'id', idx)}",
                            correlation_reason=f"Endpoint eşleşmesi: {', '.join(hits[:3])}",
                            evidence_tier=_tier_for_hits(hits),
                        )
                    )

        # 5. Optional Event Log / Runtime telemetry entries (hard-bounded to prevent O(N^2) DoS)
        if extra_events is not None:
            for idx, ev in enumerate(extra_events):
                if idx >= MAX_SCAN_RECORDS:
                    budget_truncated = True
                    break
                ev_dict = ev.to_dict() if hasattr(ev, "to_dict") else (dict(ev) if isinstance(ev, dict) else {})
                hay = " ".join(
                    str(ev_dict.get(k) or "")
                    for k in ("message_preview", "decoded_preview", "risk_reason", "provider", "summary", "title")
                )
                hits = _bounded_match(hay)
                if hits:
                    ch = str(ev_dict.get("channel") or "EventLog")
                    eid = ev_dict.get("event_id") or ""
                    collected.append(
                        TimelineEntry(
                            timestamp=str(ev_dict.get("timestamp") or ""),
                            source_module="event_log",
                            event_type=f"event_id_{eid}" if eid else "event_log",
                            severity=_normalize_severity(ev_dict.get("severity") or "MEDIUM"),
                            title=f"{ch} Event {eid}".strip(),
                            summary=str(ev_dict.get("risk_reason") or ev_dict.get("message_preview") or "")[:240],
                            matched_indicators=tuple(hits),
                            record_id=str(ev_dict.get("record_id") or f"ev-{ch}-{eid}-{idx}"),
                            correlation_reason=f"Olay günlüğü eşleşmesi: {', '.join(hits[:3])}",
                            evidence_tier=_tier_for_hits(hits),
                        )
                    )

        # If anchored on an incident and NO other cross-module records matched, return clean empty timeline
        if anchor_entry is not None and not collected:
            return CorrelatedTimeline(
                anchor_incident_id=anchor_incident_id,
                query_indicators=tuple(norm_indicators),
                entries=(),
                truncated=budget_truncated,
                total_matched=0,
                signal_strength="NONE",
                excluded_indicators=tuple(excluded_indicators),
            )

        if anchor_entry is not None:
            collected.append(anchor_entry)

        # Deduplicate by (source_module, record_id, event_type, timestamp) while merging matched_indicators
        dedup_map: dict[tuple[str, str, str, str], TimelineEntry] = {}
        for entry in collected:
            key = (entry.source_module, entry.record_id, entry.event_type, entry.timestamp)
            existing = dedup_map.get(key)
            if existing is None:
                dedup_map[key] = entry
            else:
                merged_inds = tuple(dict.fromkeys((*existing.matched_indicators, *entry.matched_indicators)))
                merged_tier = "verified" if "verified" in (existing.evidence_tier, entry.evidence_tier) else "text_mention"
                dedup_map[key] = TimelineEntry(
                    timestamp=existing.timestamp,
                    source_module=existing.source_module,
                    event_type=existing.event_type,
                    severity=existing.severity,
                    title=existing.title,
                    summary=existing.summary,
                    matched_indicators=merged_inds,
                    record_id=existing.record_id,
                    correlation_reason=existing.correlation_reason,
                    evidence_tier=merged_tier,
                )

        # Chronological sort: oldest -> newest
        sorted_entries = sorted(
            dedup_map.values(),
            key=lambda e: (e.timestamp or "9999-99-99", e.source_module, e.record_id),
        )
        total_matched = len(sorted_entries)
        truncated = budget_truncated or (total_matched > cap)
        final_entries = tuple(sorted_entries[:cap])

        non_anchor = [e for e in final_entries if e.event_type != "anchor_incident"]
        verified_inds = {
            ind for e in non_anchor if e.evidence_tier == "verified" for ind in e.matched_indicators
        }
        mention_inds = {
            ind for e in non_anchor if e.evidence_tier == "text_mention" for ind in e.matched_indicators
        } - verified_inds
        strength = compute_signal_strength(
            verified_signal_count=len(verified_inds),
            mention_only_count=len(mention_inds),
        )

        return CorrelatedTimeline(
            anchor_incident_id=anchor_incident_id,
            query_indicators=tuple(norm_indicators),
            entries=final_entries,
            truncated=truncated,
            total_matched=total_matched,
            signal_strength=strength,
            excluded_indicators=tuple(excluded_indicators),
        )

    @staticmethod
    def build_from_evidence(
        incident: dict[str, Any],
        *,
        ioc_links: list[dict[str, Any]] | None = None,
        cve_links: list[dict[str, Any]] | None = None,
        audit_logs: list[dict[str, Any]] | None = None,
        max_entries: int = MAX_TIMELINE_ENTRIES,
    ) -> CorrelatedTimeline:
        """Build a lightweight chronological timeline directly from already-loaded incident evidence."""
        inc_id = str(incident.get("id") or "")
        cap = max(1, min(MAX_TIMELINE_ENTRIES, int(max_entries)))
        indicators: list[str] = []
        excluded: list[str] = []
        entries: list[TimelineEntry] = []
        verified_inds: set[str] = set()
        mention_inds: set[str] = set()

        for lk in (ioc_links or [])[:MAX_CORRELATION_INDICATORS]:
            if str(lk.get("approval_status") or "").strip().upper() == "REJECTED":
                continue
            val = _norm_indicator(lk.get("value_norm") or lk.get("indicator_value") or "")
            if not val:
                continue
            if is_excluded_correlation_indicator(val):
                if val not in excluded:
                    excluded.append(val)
                continue
            if val not in indicators:
                indicators.append(val)
            verified_inds.add(val)
            entries.append(
                TimelineEntry(
                    timestamp=str(lk.get("linked_at") or lk.get("created_at") or incident.get("created_at") or ""),
                    source_module="ioc",
                    event_type="ioc_evidence",
                    severity=_normalize_severity(incident.get("severity") or "MEDIUM"),
                    title=f"IOC ({str(lk.get('ioc_type') or 'ioc').upper()})",
                    summary=str(lk.get("evidence_summary") or val)[:240],
                    matched_indicators=(val,),
                    record_id=f"ioc-{lk.get('indicator_id', val)}",
                    correlation_reason=str(lk.get("relation") or "IOC kanıtı"),
                    evidence_tier="verified",
                )
            )

        for cl in (cve_links or [])[:MAX_CORRELATION_INDICATORS]:
            tier = classify_cve_link_evidence(cl)
            if tier == "rejected":
                continue
            cve_id = _norm_indicator(cl.get("cve_id") or "")
            if cve_id and cve_id not in indicators:
                indicators.append(cve_id)
            if cve_id:
                if tier == "verified":
                    verified_inds.add(cve_id)
                else:
                    mention_inds.add(cve_id)
                entries.append(
                    TimelineEntry(
                        timestamp=str(cl.get("linked_at") or cl.get("created_at") or incident.get("created_at") or ""),
                        source_module="cve",
                        event_type="cve_evidence" if tier == "verified" else "cve_text_mention",
                        severity="HIGH" if (tier == "verified" and cl.get("kev_listed")) else "MEDIUM",
                        title=cve_id,
                        summary=str(cl.get("evidence_summary") or cve_id)[:240],
                        matched_indicators=(cve_id,),
                        record_id=f"cve-{cve_id}",
                        correlation_reason=(
                            str(cl.get("relation") or "CVE kanıtı")
                            if tier == "verified"
                            else "Yalnızca metinsel CVE referansı (doğrulanmış sistem etkisi değildir)"
                        ),
                        evidence_tier=tier,
                    )
                )

        if not entries:
            return CorrelatedTimeline(
                anchor_incident_id=inc_id,
                query_indicators=(),
                entries=(),
                excluded_indicators=tuple(excluded),
            )

        for idx, au in enumerate((audit_logs or [])[:MAX_TIMELINE_ENTRIES]):
            entries.append(
                TimelineEntry(
                    timestamp=str(au.get("created_at") or ""),
                    source_module="audit",
                    event_type=str(au.get("action") or "audit"),
                    severity="BILGI",
                    title=str(au.get("action") or "Denetim"),
                    summary=str(au.get("details") or au.get("actor") or "")[:240],
                    matched_indicators=tuple(indicators[:3]),
                    record_id=f"audit-{au.get('id', idx)}",
                    correlation_reason="Olay denetim geçmişi",
                )
            )

        entries.append(
            TimelineEntry(
                timestamp=str(incident.get("created_at") or ""),
                source_module="incident",
                event_type="anchor_incident",
                severity=_normalize_severity(incident.get("severity") or "MEDIUM"),
                title=f"Olay {inc_id}",
                summary=str(incident.get("summary") or incident.get("source") or inc_id)[:240],
                matched_indicators=tuple(indicators[:4]),
                record_id=inc_id,
                correlation_reason="Ana olay",
            )
        )

        sorted_entries = sorted(entries, key=lambda e: (e.timestamp or "9999-99-99", e.source_module, e.record_id))
        strength = compute_signal_strength(
            verified_signal_count=len(verified_inds),
            mention_only_count=len(mention_inds - verified_inds),
        )
        return CorrelatedTimeline(
            anchor_incident_id=inc_id,
            query_indicators=tuple(indicators),
            entries=tuple(sorted_entries[:cap]),
            truncated=len(sorted_entries) > cap,
            total_matched=len(sorted_entries),
            signal_strength=strength,
            excluded_indicators=tuple(excluded),
        )


__all__ = [
    "CorrelatedTimeline",
    "MAX_TIMELINE_ENTRIES",
    "TimelineCorrelator",
    "TimelineEntry",
]
