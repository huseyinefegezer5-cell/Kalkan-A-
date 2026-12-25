"""Contextual SOC incident correlation engine (shared content hash & recurring IOCs).

Security & analytical invariant:
- IOC correlation is strictly contextual enrichment and NEVER acts as standalone proof of a threat.
- CorrelationEngine never modifies risk scores, never overrides RiskScoringEngine floors, and
  never turns a SAFE message into a threat on its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    IncidentCveLink,
    IncidentIocLink,
    IncidentRecord,
    IndicatorRecord,
)
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository

_CVE_MENTION_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


@dataclass(frozen=True)
class CorrelationSummary:
    """Explainable correlation context linking an incident to prior observations."""

    matched_incident_ids: tuple[str, ...] = ()
    shared_content_incident_ids: tuple[str, ...] = ()
    shared_ioc_incident_ids: tuple[str, ...] = ()
    recurring_iocs: tuple[dict[str, Any], ...] = ()
    notes_tr: tuple[str, ...] = ()
    standalone_proof: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched_incident_ids": list(self.matched_incident_ids),
            "shared_content_incident_ids": list(self.shared_content_incident_ids),
            "shared_ioc_incident_ids": list(self.shared_ioc_incident_ids),
            "recurring_iocs": list(self.recurring_iocs),
            "notes_tr": list(self.notes_tr),
            "standalone_proof": False,
        }


class CorrelationEngine:
    """Correlates incidents by shared content SHA-256 and recurring IOC observations."""

    def __init__(self, incident_repo: IncidentRepository):
        self.incident_repo = incident_repo

    def find_related(
        self,
        *,
        incident_id: str | None = None,
        content_sha256: str = "",
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        limit: int = 50,
    ) -> CorrelationSummary:
        """Find related historical incidents and recurring IOCs without altering any risk scores."""
        content_matches: list[IncidentRecord] = []
        if content_sha256:
            content_matches = self.incident_repo.find_by_content_sha256(
                content_sha256,
                exclude_incident_id=incident_id,
                limit=limit,
            )

        recurring_records = [rec for rec in persisted_iocs if rec.seen_count >= 2 and rec.id is not None]
        indicator_ids = [int(rec.id) for rec in recurring_records if rec.id is not None]
        ioc_matches: list[IncidentRecord] = []
        if indicator_ids:
            ioc_matches = self.incident_repo.find_by_indicator_ids(
                indicator_ids,
                exclude_incident_id=incident_id,
                limit=limit,
            )

        shared_content_ids = sorted({inc.id for inc in content_matches if inc.id != incident_id})
        shared_ioc_ids = sorted({inc.id for inc in ioc_matches if inc.id != incident_id})
        all_matched = sorted(set(shared_content_ids) | set(shared_ioc_ids))

        recurring_meta = tuple(
            {
                "ioc_type": rec.ioc_type.value,
                "value_norm": rec.value_norm,
                "seen_count": rec.seen_count,
                "max_risk_level": rec.max_risk_level.value,
            }
            for rec in recurring_records
        )

        notes: list[str] = []
        if shared_content_ids:
            notes.append(
                f"Aynı içerik özetine (SHA-256) sahip {len(shared_content_ids)} önceki olay ile ilişkilendirildi."
            )
        if recurring_meta:
            notes.append(
                f"{len(recurring_meta)} tekrarlayan IOC kaydı bulundu (yalnızca bağlamsal korelasyon; tek başına kesin tehdit kanıtı değildir)."
            )
        if shared_ioc_ids:
            notes.append(
                f"Ortak IOC gözlemi paylaşan {len(shared_ioc_ids)} ilişkili olay bağlantısı kuruldu."
            )

        return CorrelationSummary(
            matched_incident_ids=tuple(all_matched),
            shared_content_incident_ids=tuple(shared_content_ids),
            shared_ioc_incident_ids=tuple(shared_ioc_ids),
            recurring_iocs=recurring_meta,
            notes_tr=tuple(notes),
        )

    def record_evidence_associations(
        self,
        *,
        incident: IncidentRecord,
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        content_sha256: str = "",
        text_for_cve_mentions: str = "",
        cve_repo: CveRepository | None = None,
        evidence_source: str = "correlation_engine",
    ) -> tuple[list[IncidentIocLink], list[IncidentCveLink]]:
        """Persist deterministic, evidence-only IOC <-> Incident and local CVE <-> Incident links.

        Never alters risk scores, never performs network calls, and never marks textual CVE
        mentions as confirmed system vulnerability.
        """
        ioc_links: list[IncidentIocLink] = []
        cve_links: list[IncidentCveLink] = []
        with self.incident_repo.db.transaction():
            for rec in persisted_iocs:
                if rec.id is None:
                    continue
                link, _ = self.incident_repo.link_indicator(
                    incident_id=incident.id,
                    indicator_id=int(rec.id),
                    relation_type="IOC_OBSERVED",
                    origin=AssociationOrigin.AUTO_DETECTED,
                    approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
                    evidence_summary=f"Deterministik IOC gözlemi ({rec.ioc_type.value}): {rec.value_norm}",
                    evidence_source=evidence_source,
                    evidence_sha256=content_sha256,
                    confidence=0.85,
                )
                ioc_links.append(link)

            if text_for_cve_mentions and cve_repo is not None:
                mentioned_ids = sorted(
                    {m.group(0).upper() for m in _CVE_MENTION_RE.finditer(text_for_cve_mentions[:50_000])}
                )
                for cve_id in mentioned_ids:
                    if cve_repo.get(cve_id) is None:
                        continue
                    link, _ = self.incident_repo.link_cve(
                        incident_id=incident.id,
                        cve_id=cve_id,
                        relation_type="CVE_TEXT_MENTION",
                        origin=AssociationOrigin.AUTO_DETECTED,
                        approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
                        evidence_summary=f"İçerikte açık metinsel {cve_id} referansı tespit edildi (etkilenen sistem kanıtı değildir).",
                        evidence_source=evidence_source,
                        evidence_sha256=content_sha256,
                        confidence=0.5,
                    )
                    cve_links.append(link)

        return ioc_links, cve_links

    def correlate_and_link(
        self,
        *,
        incident: IncidentRecord,
        content_sha256: str = "",
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        text_for_cve_mentions: str = "",
        cve_repo: CveRepository | None = None,
        limit: int = 50,
    ) -> tuple[IncidentRecord, CorrelationSummary]:
        """Compute correlation for an incident, record IOC/CVE evidence links, and update bidirectional links."""
        if persisted_iocs or (text_for_cve_mentions and cve_repo is not None):
            self.record_evidence_associations(
                incident=incident,
                persisted_iocs=persisted_iocs,
                content_sha256=content_sha256,
                text_for_cve_mentions=text_for_cve_mentions,
                cve_repo=cve_repo,
            )

        summary = self.find_related(
            incident_id=incident.id,
            content_sha256=content_sha256,
            persisted_iocs=persisted_iocs,
            limit=limit,
        )
        if not summary.matched_incident_ids:
            return incident, summary

        merged_for_current = sorted(
            (set(incident.related_ids) | set(summary.matched_incident_ids)) - {incident.id}
        )
        self.incident_repo.update_related_ids(incident.id, merged_for_current)

        for other_id in summary.matched_incident_ids:
            other = self.incident_repo.get(other_id)
            if other is None:
                continue
            merged_other = sorted((set(other.related_ids) | {incident.id}) - {other.id})
            if merged_other != sorted(set(other.related_ids)):
                self.incident_repo.update_related_ids(other.id, merged_other)

        refreshed = self.incident_repo.get(incident.id) or incident
        return refreshed, summary

    def build_incident_cluster_summary(self, incident_id: str, *, limit: int = 50) -> dict[str, Any]:
        """Read-only contextual cross-incident cluster summary sharing IOCs or local CVEs.

        Strictly contextual enrichment — never alters risk scores or creates/approves links.
        """
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return {
                "incident_id": "",
                "shared_ioc_incidents": [],
                "shared_cve_incidents": [],
                "all_related_incidents": [],
                "standalone_proof": False,
            }
        bounded = max(1, min(200, int(limit)))
        ioc_links = self.incident_repo.list_indicator_links_detailed(inc_id, limit=bounded)
        cve_links = self.incident_repo.list_cve_links_detailed(inc_id, limit=bounded)

        ioc_neighbors: set[str] = set()
        for lnk in ioc_links:
            ioc_neighbors.update(str(x) for x in (lnk.get("other_incident_ids") or []) if x and x != inc_id)

        cve_neighbors: set[str] = set()
        for lnk in cve_links:
            cve_neighbors.update(str(x) for x in (lnk.get("other_incident_ids") or []) if x and x != inc_id)

        all_related = sorted(ioc_neighbors | cve_neighbors)[:bounded]
        return {
            "incident_id": inc_id,
            "shared_ioc_incidents": sorted(ioc_neighbors)[:bounded],
            "shared_cve_incidents": sorted(cve_neighbors)[:bounded],
            "all_related_incidents": all_related,
            "standalone_proof": False,
        }


__all__ = ["CorrelationSummary", "CorrelationEngine"]
