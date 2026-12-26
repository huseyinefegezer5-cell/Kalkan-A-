"""SOC Incident lifecycle manager with deduplication, transition rules, and audit logging."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CONFIRMED_SYSTEM_IMPACT_RELATIONS,
    IncidentCveLink,
    IncidentIocLink,
    IncidentRecord,
    IncidentStatus,
    IndicatorRecord,
    RiskLevel,
    score_to_risk_level,
)
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.email_repo import EmailRepository
from kalkan_ai.database.repositories.incident_repo import (
    IncidentRepository,
    normalize_case_tags,
    sanitize_note_body,
    validate_case_priority,
    validate_case_status,
)
from kalkan_ai.incidents.correlation_engine import CorrelationEngine, CorrelationSummary

ALLOWED_INCIDENT_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.NEW: frozenset({
        IncidentStatus.INVESTIGATING,
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    }),
    IncidentStatus.INVESTIGATING: frozenset({
        IncidentStatus.NEW,
        IncidentStatus.RESOLVED,
        IncidentStatus.FALSE_POSITIVE,
    }),
    IncidentStatus.RESOLVED: frozenset({
        IncidentStatus.INVESTIGATING,
    }),
    IncidentStatus.FALSE_POSITIVE: frozenset({
        IncidentStatus.INVESTIGATING,
    }),
}

CONFIRMED_IMPACT_SOURCE_CATEGORIES: frozenset[str] = frozenset({
    "MANUAL_INVENTORY_REVIEW",
    "PATCH_VERIFICATION",
    "ENDPOINT_SECURITY_REVIEW",
    "OTHER_ANALYST_EVIDENCE",
})

_FORBIDDEN_AUTOMATED_ACTORS: frozenset[str] = frozenset({
    "",
    "system",
    "auto",
    "llm",
    "lm_studio",
    "soc_assistant",
    "correlation_engine",
    "imap_scanner",
    "analysis_service",
})


def _validate_manual_analyst_actor(actor: str) -> str:
    """Reject empty, LLM, or automated pipeline actors for manual analyst-only actions.

    Note: In this local single-user desktop application, `actor` + `analyst_confirmed=True`
    record explicit analyst confirmation and provenance — not multi-user authentication.
    """
    cleaned = (actor or "").strip()
    lower = cleaned.lower()
    if (
        lower in _FORBIDDEN_AUTOMATED_ACTORS
        or lower.startswith("llm")
        or lower.startswith("lm_studio")
        or lower.startswith("auto")
        or lower.startswith("system")
    ):
        raise PermissionError(
            f"Otomatik veya LLM aktörü manuel sistem etkisi onayı veremez: {actor!r}"
        )
    safe = redact_sensitive_preview(cleaned, max_len=80)
    if not safe:
        raise PermissionError("Geçerli bir analist aktörü belirtilmelidir.")
    return safe


def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


@dataclass(frozen=True)
class IncidentDecision:
    """Outcome of attempting to open or deduplicate a SOC incident."""

    incident: IncidentRecord
    created: bool
    deduplicated: bool
    correlation: CorrelationSummary


class IncidentManager:
    """Manages incident creation, deduplication, status lifecycle, analyst notes, and audit trail."""

    def __init__(
        self,
        incident_repo: IncidentRepository,
        analysis_repo: AnalysisRepository | None = None,
        correlation_engine: CorrelationEngine | None = None,
        *,
        dedup_window_hours: int = 24,
    ):
        self.incident_repo = incident_repo
        self.analysis_repo = analysis_repo
        self.correlation_engine = correlation_engine or CorrelationEngine(incident_repo)
        self.dedup_window_hours = max(1, int(dedup_window_hours))

    def _audit(self, action: str, target_id: str, details: dict, *, actor: str = "system") -> None:
        if self.analysis_repo is not None:
            self.analysis_repo.log_audit(
                action=action,
                actor=actor,
                target_type="incident",
                target_id=target_id,
                details=details,
            )

    def create_or_deduplicate(
        self,
        *,
        source: str,
        risk_score: int,
        summary: str,
        risk_level: RiskLevel | None = None,
        analysis_id: str | None = None,
        content_sha256: str = "",
        persisted_iocs: Iterable[IndicatorRecord] = (),
        actor: str = "system",
    ) -> IncidentDecision:
        """Create a new incident or deduplicate against an open identical-content incident."""
        clamped = max(0, min(100, int(risk_score)))
        level = risk_level or score_to_risk_level(clamped)
        iocs_list = list(persisted_iocs)

        if content_sha256:
            existing_open = self.incident_repo.find_open_by_content_sha256(
                content_sha256,
                window_hours=self.dedup_window_hours,
            )
            if existing_open is not None:
                repeat_note = (
                    f"[{_now_stamp()}] Tekrarlanan gözlem tekilleştirildi "
                    f"(kaynak: {source[:80]}, analiz: {analysis_id or '—'}, skor: {clamped}/100)"
                )
                refreshed = self.incident_repo.refresh_deduplicated(
                    existing_open.id,
                    risk_score=clamped,
                    risk_level=level,
                    note_append=repeat_note,
                ) or existing_open
                linked, correlation = self.correlation_engine.correlate_and_link(
                    incident=refreshed,
                    content_sha256=content_sha256,
                    persisted_iocs=iocs_list,
                )
                self._audit(
                    "incident_deduplicated",
                    linked.id,
                    {
                        "analysis_id": analysis_id,
                        "source": source[:120],
                        "risk_score": linked.risk_score,
                        "risk_level": linked.risk_level.value,
                    },
                    actor=actor,
                )
                return IncidentDecision(
                    incident=linked,
                    created=False,
                    deduplicated=True,
                    correlation=correlation,
                )

        created = self.incident_repo.create(
            source=source,
            risk_score=clamped,
            summary=summary,
            risk_level=level,
            analysis_id=analysis_id,
            status=IncidentStatus.NEW,
        )
        linked, correlation = self.correlation_engine.correlate_and_link(
            incident=created,
            content_sha256=content_sha256,
            persisted_iocs=iocs_list,
        )
        self._audit(
            "incident_created",
            linked.id,
            {
                "analysis_id": analysis_id,
                "source": source[:120],
                "risk_score": linked.risk_score,
                "risk_level": linked.risk_level.value,
                "related_count": len(linked.related_ids),
            },
            actor=actor,
        )
        return IncidentDecision(
            incident=linked,
            created=True,
            deduplicated=False,
            correlation=correlation,
        )

    def link_iocs_to_incident(
        self,
        *,
        incident: IncidentRecord,
        content_sha256: str = "",
        persisted_iocs: Iterable[IndicatorRecord] = (),
        text_for_cve_mentions: str = "",
        cve_repo: CveRepository | None = None,
    ) -> tuple[IncidentRecord, CorrelationSummary]:
        """Run contextual IOC and local CVE mention correlation after IOC persistence and update bidirectional links."""
        return self.correlation_engine.correlate_and_link(
            incident=incident,
            content_sha256=content_sha256,
            persisted_iocs=list(persisted_iocs),
            text_for_cve_mentions=text_for_cve_mentions,
            cve_repo=cve_repo,
        )

    def transition_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        *,
        analyst_notes: str | None = None,
        actor: str = "analyst",
    ) -> IncidentRecord:
        """Enforce valid incident status transitions and log the audit trail."""
        existing = self.incident_repo.get(incident_id)
        if existing is None:
            raise KeyError(f"Olay bulunamadı: {incident_id}")

        if new_status != existing.status:
            allowed = ALLOWED_INCIDENT_TRANSITIONS.get(existing.status, frozenset())
            if new_status not in allowed:
                raise ValueError(
                    f"Geçersiz olay durum geçişi: {existing.status.value} -> {new_status.value}. "
                    f"İzin verilen durumlar: {', '.join(sorted(s.value for s in allowed))}"
                )

        merged_notes: str | None = None
        if analyst_notes is not None and analyst_notes.strip():
            stamp_note = f"[{_now_stamp()}] ({actor}) {analyst_notes.strip()}"
            merged_notes = f"{existing.analyst_notes}\n{stamp_note}".strip() if existing.analyst_notes else stamp_note

        with self.incident_repo.db.transaction():
            self.incident_repo.update_status(incident_id, new_status, analyst_notes=merged_notes)
            updated = self.incident_repo.get(incident_id)
            if updated is None:
                raise RuntimeError(f"Olay güncellendikten sonra okunamadı: {incident_id}")

            self._audit(
                "incident_status_changed",
                incident_id,
                {"from": existing.status.value, "to": new_status.value},
                actor=actor,
            )
            return updated

    def add_note(self, incident_id: str, note: str, *, actor: str = "analyst") -> IncidentRecord:
        """Append a timestamped analyst note without changing incident status (also persists into incident_notes)."""
        cleaned = sanitize_note_body(note)
        if not cleaned:
            raise ValueError("Analist notu boş olamaz.")
        existing = self.incident_repo.get(incident_id)
        if existing is None:
            raise KeyError(f"Olay bulunamadı: {incident_id}")
        with self.incident_repo.db.transaction():
            updated = self.transition_status(incident_id, existing.status, analyst_notes=cleaned, actor=actor)
            with self.incident_repo.db.connection() as conn:
                has_notes_tbl = self.incident_repo._has_table(conn, "incident_notes")
            if has_notes_tbl:
                self.incident_repo.add_incident_note(incident_id, cleaned, author=actor)
            return updated

    def mark_false_positive(
        self,
        incident_id: str,
        *,
        reason: str = "",
        allowlist_entry: str | None = None,
        email_repo: EmailRepository | None = None,
        actor: str = "analyst",
    ) -> tuple[IncidentRecord, str | None]:
        """Mark an incident as FALSE_POSITIVE and optionally register a normalized allowlist entry."""
        added_entry: str | None = None
        if allowlist_entry and email_repo is not None:
            _, added_entry = email_repo.add_allowlist_entry(allowlist_entry)
        note_parts = ["Yanlış alarm (FALSE_POSITIVE) olarak işaretlendi."]
        if reason.strip():
            note_parts.append(f"Gerekçe: {reason.strip()}")
        if added_entry:
            note_parts.append(f"Beyaz listeye eklendi: {added_entry}")
        updated = self.transition_status(
            incident_id,
            IncidentStatus.FALSE_POSITIVE,
            analyst_notes=" ".join(note_parts),
            actor=actor,
        )
        return updated, added_entry

    def acknowledge_all_new(self, *, actor: str = "analyst") -> int:
        """Move all NEW incidents into INVESTIGATING and log an audit record."""
        new_incidents = self.incident_repo.list_incidents(status=IncidentStatus.NEW, limit=1000)
        count = 0
        for inc in new_incidents:
            if self.incident_repo.update_status(inc.id, IncidentStatus.INVESTIGATING):
                count += 1
        if count > 0:
            self._audit("incidents_bulk_acknowledged", "bulk", {"count": count}, actor=actor)
        return count

    def review_indicator_link(
        self,
        link_id: int,
        *,
        approve: bool,
        actor: str = "analyst",
        note: str = "",
    ) -> IncidentIocLink:
        """Atomically approve or reject an Incident <-> IOC link together with an audit_logs entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        safe_note = redact_sensitive_preview(note, max_len=140)
        with self.incident_repo.db.transaction():
            updated = self.incident_repo.review_indicator_link(link_id, approve=approve, analyst=safe_actor)
            if updated is None:
                raise KeyError(f"IOC ilişkisi bulunamadı: {link_id}")
            self._audit(
                "incident_ioc_link_reviewed",
                updated.incident_id,
                {
                    "link_id": updated.id,
                    "indicator_id": updated.indicator_id,
                    "relation_type": updated.relation_type,
                    "initial_origin": updated.initial_origin.value,
                    "origin": updated.origin.value,
                    "approval_status": updated.approval_status.value,
                    "note": safe_note,
                },
                actor=safe_actor,
            )
            return updated

    def review_cve_link(
        self,
        link_id: int,
        *,
        approve: bool,
        actor: str = "analyst",
        note: str = "",
    ) -> IncidentCveLink:
        """Atomically approve or reject an Incident <-> CVE link together with an audit_logs entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        safe_note = redact_sensitive_preview(note, max_len=140)
        with self.incident_repo.db.transaction():
            updated = self.incident_repo.review_cve_link(link_id, approve=approve, analyst=safe_actor)
            if updated is None:
                raise KeyError(f"CVE ilişkisi bulunamadı: {link_id}")
            self._audit(
                "incident_cve_link_reviewed",
                updated.incident_id,
                {
                    "link_id": updated.id,
                    "cve_id": updated.cve_id,
                    "relation_type": updated.relation_type,
                    "initial_origin": updated.initial_origin.value,
                    "origin": updated.origin.value,
                    "approval_status": updated.approval_status.value,
                    "note": safe_note,
                },
                actor=safe_actor,
            )
            return updated

    # ------------------------------------------------------------------
    # PAKET 1 — Manual Confirmed System Impact & Incident Workflow CRUD
    # ------------------------------------------------------------------
    def record_confirmed_system_impact(
        self,
        *,
        incident_id: str,
        cve_id: str,
        evidence_summary: str,
        evidence_source_category: str,
        evidence_source_detail: str = "",
        relation_type: str = "AFFECTED_SYSTEM",
        actor: str = "",
        analyst_confirmed: bool = False,
    ) -> IncidentCveLink:
        """Record an explicit analyst-verified system impact CVE link atomically with audit_logs.

        Enforces:
        - Explicit `analyst_confirmed=True` flag (provenance + UI intent; not multi-user auth).
        - Rejection of automated/LLM actors (`system`, `llm`, `lm_studio`, `soc_assistant`, etc.).
        - Controlled `evidence_source_category` (detail mandatory for `OTHER_ANALYST_EVIDENCE`).
        - Mandatory non-empty evidence summary (>= 10 visible chars), redacted and bounded.
        - Atomic DB transaction covering both `incident_cve_links` and `audit_logs`.
        """
        if analyst_confirmed is not True:
            raise PermissionError("Manuel sistem etkisi kaydı için açık analist onayı (analyst_confirmed=True) zorunludur.")
        safe_actor = _validate_manual_analyst_actor(actor)
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")

        inc_id = (incident_id or "").strip()
        clean_cve = (cve_id or "").strip().upper()
        if not inc_id or not clean_cve:
            raise ValueError("incident_id ve cve_id boş olamaz.")

        rel = (relation_type or "AFFECTED_SYSTEM").strip().upper()
        if rel not in CONFIRMED_SYSTEM_IMPACT_RELATIONS:
            raise ValueError(
                f"Sistem etkisi ilişkisi yalnızca {sorted(CONFIRMED_SYSTEM_IMPACT_RELATIONS)} olabilir: {relation_type!r}"
            )

        cat = (evidence_source_category or "").strip().upper()
        if cat not in CONFIRMED_IMPACT_SOURCE_CATEGORIES:
            raise ValueError(
                f"Geçersiz kanıt kaynak kategorisi: {evidence_source_category!r}. "
                f"İzin verilenler: {sorted(CONFIRMED_IMPACT_SOURCE_CATEGORIES)}"
            )
        raw_detail = (evidence_source_detail or "").strip()
        if cat == "OTHER_ANALYST_EVIDENCE" and not raw_detail:
            raise ValueError("OTHER_ANALYST_EVIDENCE seçildiğinde kaynak açıklaması zorunludur.")
        raw_source = f"{cat}: {raw_detail}" if raw_detail else cat
        safe_source = redact_sensitive_preview(raw_source, max_len=120)

        raw_summary = (evidence_summary or "").strip()
        if len(raw_summary) < 10:
            raise ValueError("Kanıt açıklaması en az 10 karakter olmalıdır.")
        safe_summary = redact_sensitive_preview(raw_summary, max_len=140)

        with self.incident_repo.db.transaction():
            if self.incident_repo.get(inc_id) is None:
                raise KeyError(f"Olay bulunamadı: {inc_id}")
            link, _ = self.incident_repo.link_cve(
                incident_id=inc_id,
                cve_id=clean_cve,
                relation_type=rel,
                origin=AssociationOrigin.ANALYST_APPROVED,
                approval_status=AssociationApprovalStatus.APPROVED,
                evidence_summary=safe_summary,
                evidence_source=safe_source,
                confidence=1.0,
                approved_by=safe_actor,
            )
            if not link.is_confirmed_system_impact:
                raise ValueError(
                    f"Bu olay ({inc_id}) ve {clean_cve} ({rel}) için daha önce reddedilmiş bir kayıt mevcut; "
                    "onaylamak için mevcut kaydı kanıt tablosundan açıkça onaylayın."
                )
            self._audit(
                "incident_cve_impact_confirmed",
                inc_id,
                {
                    "link_id": link.id,
                    "cve_id": link.cve_id,
                    "relation_type": link.relation_type,
                    "initial_origin": link.initial_origin.value,
                    "origin": link.origin.value,
                    "approval_status": link.approval_status.value,
                    "evidence_source": link.evidence_source,
                    "evidence_summary": link.evidence_summary,
                },
                actor=safe_actor,
            )
            return link

    def add_tag(self, incident_id: str, tag: str, *, actor: str = "analyst") -> tuple[dict[str, Any], bool]:
        """Atomically add a normalized tag to an incident and record an audit entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            if self.incident_repo.get(incident_id) is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            rec, created = self.incident_repo.add_tag(incident_id, tag, actor=safe_actor)
            if created:
                self._audit(
                    "incident_tag_added",
                    incident_id,
                    {"tag": rec["tag"]},
                    actor=safe_actor,
                )
            return rec, created

    def remove_tag(self, incident_id: str, tag: str, *, actor: str = "analyst") -> bool:
        """Atomically remove a tag from an incident and record an audit entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        clean_tag = redact_sensitive_preview((tag or "").strip().lower(), max_len=40)
        with self.incident_repo.db.transaction():
            removed = self.incident_repo.remove_tag(incident_id, clean_tag)
            if removed:
                self._audit(
                    "incident_tag_removed",
                    incident_id,
                    {"tag": clean_tag},
                    actor=safe_actor,
                )
            return removed

    def add_task(self, incident_id: str, title: str, *, actor: str = "analyst") -> dict[str, Any]:
        """Atomically add a triage checklist task to an incident and record an audit entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            if self.incident_repo.get(incident_id) is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            task = self.incident_repo.add_task(incident_id, title, actor=safe_actor)
            self._audit(
                "incident_task_added",
                incident_id,
                {"task_id": task["id"], "title": task["title"]},
                actor=safe_actor,
            )
            return task

    def toggle_task(self, task_id: int, completed: bool, *, actor: str = "analyst") -> dict[str, Any]:
        """Atomically toggle a triage checklist task's completion status and record an audit entry."""
        if self.analysis_repo is None:
            raise RuntimeError("Denetim kaydı için analysis_repo yapılandırılmamış.")
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            updated = self.incident_repo.toggle_task(int(task_id), bool(completed), actor=safe_actor)
            if updated is None:
                raise KeyError(f"Olay görevi bulunamadı: {task_id}")
            self._audit(
                "incident_task_toggled",
                updated["incident_id"],
                {"task_id": updated["id"], "title": updated["title"], "completed": updated["completed"]},
                actor=safe_actor,
            )
            return updated

    # ------------------------------------------------------------------
    # PAKET 4F — Case Management Service Layer (Status, Priority, Tags, Notes, Audit)
    # ------------------------------------------------------------------
    def update_case_status(
        self,
        incident_id: str,
        case_status: str,
        *,
        actor: str = "analyst",
    ) -> IncidentRecord:
        """Validate and transition case_status atomically with both case_audit_log and audit_logs."""
        norm = validate_case_status(case_status)
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            existing = self.incident_repo.get(incident_id)
            if existing is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            updated = self.incident_repo.update_case_status(incident_id, norm, actor=safe_actor)
            if updated is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            if existing.case_status != updated.case_status:
                self._audit(
                    "case_status_changed",
                    incident_id,
                    {"from": existing.case_status, "to": updated.case_status},
                    actor=safe_actor,
                )
            return updated

    def update_case_priority(
        self,
        incident_id: str,
        case_priority: str,
        *,
        actor: str = "analyst",
    ) -> IncidentRecord:
        """Validate and update case_priority atomically with audit trail."""
        norm = validate_case_priority(case_priority)
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            existing = self.incident_repo.get(incident_id)
            if existing is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            updated = self.incident_repo.update_case_priority(incident_id, norm, actor=safe_actor)
            if updated is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            if existing.case_priority != updated.case_priority:
                self._audit(
                    "case_priority_changed",
                    incident_id,
                    {"from": existing.case_priority, "to": updated.case_priority},
                    actor=safe_actor,
                )
            return updated

    def update_case_tags(
        self,
        incident_id: str,
        tags: str | list[str] | tuple[str, ...] | set[str],
        *,
        actor: str = "analyst",
    ) -> IncidentRecord:
        """Normalize and persist case_tags atomically with audit trail."""
        norm_tags = normalize_case_tags(tags)
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            existing = self.incident_repo.get(incident_id)
            if existing is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            updated = self.incident_repo.update_case_tags(incident_id, norm_tags, actor=safe_actor)
            if updated is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            if existing.case_tags != updated.case_tags:
                self._audit(
                    "case_tags_updated",
                    incident_id,
                    {"tags": updated.case_tags},
                    actor=safe_actor,
                )
            return updated

    def update_case_metadata(
        self,
        incident_id: str,
        *,
        case_status: str | None = None,
        case_priority: str | None = None,
        case_tags: str | list[str] | tuple[str, ...] | set[str] | None = None,
        actor: str = "analyst",
    ) -> IncidentRecord:
        """Atomically update case status, priority, and tags together with audit entries."""
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            existing = self.incident_repo.get(incident_id)
            if existing is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            updated = self.incident_repo.update_case_metadata(
                incident_id,
                case_status=case_status,
                case_priority=case_priority,
                case_tags=case_tags,
                actor=safe_actor,
            )
            if updated is None:
                raise KeyError(f"Olay bulunamadı: {incident_id}")
            if existing.case_status != updated.case_status:
                self._audit(
                    "case_status_changed",
                    incident_id,
                    {"from": existing.case_status, "to": updated.case_status},
                    actor=safe_actor,
                )
            if existing.case_priority != updated.case_priority:
                self._audit(
                    "case_priority_changed",
                    incident_id,
                    {"from": existing.case_priority, "to": updated.case_priority},
                    actor=safe_actor,
                )
            if existing.case_tags != updated.case_tags:
                self._audit(
                    "case_tags_updated",
                    incident_id,
                    {"tags": updated.case_tags},
                    actor=safe_actor,
                )
            return updated

    def filter_incidents(
        self,
        *,
        case_status: str | None = None,
        case_priority: str | None = None,
        tag: str | None = None,
        limit: int = 200,
    ) -> list[IncidentRecord]:
        return self.incident_repo.filter_incidents(
            case_status=case_status,
            case_priority=case_priority,
            tag=tag,
            limit=limit,
        )

    def add_case_note(
        self,
        incident_id: str,
        body: str,
        *,
        author: str = "analyst",
    ) -> dict[str, Any]:
        """Add a sanitized structured note to incident_notes and log audit trail."""
        safe_actor = redact_sensitive_preview(author or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            note = self.incident_repo.add_incident_note(incident_id, body, author=safe_actor)
            self._audit(
                "incident_note_added",
                incident_id,
                {"note_id": note["id"], "note": redact_sensitive_preview(note["body"], max_len=100)},
                actor=safe_actor,
            )
            return note

    def delete_case_note(self, note_id: int, *, actor: str = "analyst") -> bool:
        """Delete a structured analyst note by ID and log audit trail."""
        safe_actor = redact_sensitive_preview(actor or "analyst", max_len=80) or "analyst"
        with self.incident_repo.db.transaction():
            deleted = self.incident_repo.delete_incident_note(int(note_id), actor=safe_actor)
            if deleted is None:
                return False
            self._audit(
                "incident_note_deleted",
                deleted["incident_id"],
                {"note_id": deleted["id"]},
                actor=safe_actor,
            )
            return True

    def list_case_notes(self, incident_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        return self.incident_repo.list_incident_notes(incident_id, limit=limit)

    def list_case_audit_log(self, incident_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.incident_repo.list_case_audit_log(incident_id, limit=limit)


__all__ = [
    "ALLOWED_INCIDENT_TRANSITIONS",
    "CONFIRMED_IMPACT_SOURCE_CATEGORIES",
    "IncidentDecision",
    "IncidentManager",
]
