"""Repository for SOC Incident Management records."""
from __future__ import annotations

import json
import math
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    IncidentCveLink,
    IncidentIocLink,
    IncidentRecord,
    IncidentStatus,
    RiskLevel,
    score_to_risk_level,
)
from kalkan_ai.database.connection import DatabaseManager


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_RELATION_TYPE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")


def _validate_confidence(confidence: float) -> float:
    try:
        val = float(confidence)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"confidence geçerli bir sayı olmalıdır: {confidence!r}") from exc
    if not math.isfinite(val):
        raise ValueError(f"confidence sonlu bir sayı olmalıdır (NaN/inf kabul edilmez): {confidence!r}")
    return max(0.0, min(1.0, val))


def _validate_sha256(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return ""
    if not _SHA256_HEX_RE.fullmatch(cleaned):
        raise ValueError("evidence_sha256 boş olmalı veya 64 karakter hexadecimal SHA-256 olmalıdır.")
    return cleaned


def _validate_relation_type(raw: str, default: str) -> str:
    candidate = (raw or default).strip().upper()
    if not candidate or not _RELATION_TYPE_RE.fullmatch(candidate):
        raise ValueError(
            f"relation_type yalnızca A-Z, 0-9 ve '_' karakterlerinden (1-64) oluşmalıdır: {raw!r}"
        )
    return candidate


def _sanitize_short_field(raw: str, max_len: int) -> str:
    return redact_sensitive_preview(raw or "", max_len=max_len)


def _validate_association_state(
    origin: AssociationOrigin,
    approval_status: AssociationApprovalStatus | None,
) -> AssociationApprovalStatus:
    """Enforce strict separation between AUTO_DETECTED, ANALYST_APPROVED, and LLM_SUGGESTED links."""
    if approval_status is None:
        if origin == AssociationOrigin.LLM_SUGGESTED:
            return AssociationApprovalStatus.PENDING_REVIEW
        if origin == AssociationOrigin.ANALYST_APPROVED:
            return AssociationApprovalStatus.APPROVED
        return AssociationApprovalStatus.EVIDENCE_ONLY

    if origin == AssociationOrigin.LLM_SUGGESTED and approval_status not in {
        AssociationApprovalStatus.PENDING_REVIEW,
        AssociationApprovalStatus.REJECTED,
    }:
        raise ValueError(
            "LLM önerileri otomatik olarak onaylanamaz veya doğrulanmış kanıt olarak kaydedilemez "
            f"(izin verilen durumlar: PENDING_REVIEW, REJECTED; gelen: {approval_status.value})."
        )
    if origin == AssociationOrigin.ANALYST_APPROVED and approval_status not in {
        AssociationApprovalStatus.APPROVED,
        AssociationApprovalStatus.REJECTED,
    }:
        raise ValueError(
            f"Analist kararları yalnızca APPROVED veya REJECTED olabilir (gelen: {approval_status.value})."
        )
    if origin == AssociationOrigin.AUTO_DETECTED and approval_status == AssociationApprovalStatus.PENDING_REVIEW:
        raise ValueError("AUTO_DETECTED ilişkiler EVIDENCE_ONLY, APPROVED veya REJECTED olmalıdır.")
    return approval_status


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class IncidentRepository:
    """Parameterized CRUD and status transitions for SOC incidents."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def create(
        self,
        *,
        source: str,
        risk_score: int,
        summary: str,
        risk_level: RiskLevel | None = None,
        analysis_id: str | None = None,
        status: IncidentStatus = IncidentStatus.NEW,
        analyst_notes: str = "",
        related_ids: list[str] | None = None,
        incident_id: str | None = None,
    ) -> IncidentRecord:
        now = _now_iso()
        local_date = datetime.now().astimezone().strftime("%Y%m%d")
        iid = incident_id or f"INC-{local_date}-{uuid.uuid4().hex[:6].upper()}"
        clamped = max(0, min(100, int(risk_score)))
        level = risk_level or score_to_risk_level(clamped)
        record = IncidentRecord(
            id=iid,
            created_at=now,
            updated_at=now,
            analysis_id=analysis_id,
            source=source[:160],
            risk_level=level,
            risk_score=clamped,
            status=status,
            summary=redact_sensitive_preview(summary, max_len=140),
            analyst_notes=analyst_notes,
            related_ids=list(related_ids or []),
        )
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO incidents (
                    id, created_at, updated_at, analysis_id, source, risk_level, risk_score,
                    status, summary, analyst_notes, related_ids_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.id,
                    record.created_at,
                    record.updated_at,
                    record.analysis_id,
                    record.source,
                    record.risk_level.value,
                    record.risk_score,
                    record.status.value,
                    record.summary,
                    record.analyst_notes,
                    json.dumps(record.related_ids, ensure_ascii=False),
                ),
            )
        return record

    def get(self, incident_id: str) -> IncidentRecord | None:
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def get_many_by_ids(self, incident_ids: list[str], *, limit: int = 100) -> list[IncidentRecord]:
        """Parameterized batch lookup of incidents by ID (empty-safe, deduplicated, SQLite-param bounded)."""
        if not incident_ids:
            return []
        clean_ids = list(
            dict.fromkeys(
                str(x).strip()
                for x in incident_ids
                if x is not None and str(x).strip()
            )
        )
        if not clean_ids:
            return []
        clamped_limit = max(1, min(200, int(limit)))
        bounded_ids = clean_ids[:clamped_limit]
        placeholders = ",".join("?" for _ in bounded_ids)
        sql = (
            f"SELECT * FROM incidents WHERE id IN ({placeholders}) "
            "ORDER BY created_at DESC, id DESC LIMIT ?"
        )
        with self.db.connection() as conn:
            rows = conn.execute(sql, (*bounded_ids, clamped_limit)).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get_status_counts(self) -> dict[str, int]:
        """Return exact SQLite incident counts grouped by status (single source of truth for UI & SOC overview)."""
        counts: dict[str, int] = {
            "new": 0,
            "investigating": 0,
            "open": 0,
            "resolved": 0,
            "false_positive": 0,
            "total": 0,
        }
        key_map = {
            IncidentStatus.NEW.value: "new",
            IncidentStatus.INVESTIGATING.value: "investigating",
            IncidentStatus.RESOLVED.value: "resolved",
            IncidentStatus.FALSE_POSITIVE.value: "false_positive",
        }
        with self.db.connection() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM incidents GROUP BY status").fetchall()
        for row in rows:
            st = str(row["status"]).upper()
            cnt = int(row["cnt"])
            counts["total"] += cnt
            mapped = key_map.get(st)
            if mapped:
                counts[mapped] = cnt
        counts["open"] = counts["new"] + counts["investigating"]
        return counts

    def list_incidents(self, *, status: IncidentStatus | None = None, limit: int = 200) -> list[IncidentRecord]:
        bounded = max(1, min(1000, int(limit)))
        with self.db.connection() as conn:
            if status is not None:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                    (status.value, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC, id DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def update_status(self, incident_id: str, status: IncidentStatus, analyst_notes: str | None = None) -> bool:
        now = _now_iso()
        with self.db.connection() as conn:
            if analyst_notes is not None:
                cur = conn.execute(
                    "UPDATE incidents SET status = ?, analyst_notes = ?, updated_at = ? WHERE id = ?",
                    (status.value, analyst_notes, now, incident_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                    (status.value, now, incident_id),
                )
            return cur.rowcount > 0

    def update_related_ids(self, incident_id: str, related_ids: list[str]) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE incidents SET related_ids_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(sorted(set(related_ids)), ensure_ascii=False), _now_iso(), incident_id),
            )
            return cur.rowcount > 0

    def find_open_by_content_sha256(
        self,
        content_sha256: str,
        *,
        window_hours: int = 24,
    ) -> IncidentRecord | None:
        """Find the most recent open (NEW/INVESTIGATING) incident sharing the same content SHA-256."""
        sha = (content_sha256 or "").strip().lower()
        if not sha:
            return None
        hours = max(1, int(window_hours))
        with self.db.connection() as conn:
            row = conn.execute(
                """SELECT i.*
                   FROM incidents i
                   JOIN analyses a ON a.id = i.analysis_id
                   WHERE a.content_sha256 = ?
                     AND i.status IN ('NEW', 'INVESTIGATING')
                     AND (julianday('now') - julianday(i.updated_at)) * 24.0 <= ?
                   ORDER BY i.updated_at DESC, i.id DESC
                   LIMIT 1""",
                (sha, float(hours)),
            ).fetchone()
        return self._row_to_record(row) if row else None

    def find_by_content_sha256(
        self,
        content_sha256: str,
        *,
        exclude_incident_id: str | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        """Find historical incidents linked to analyses with the same content SHA-256."""
        sha = (content_sha256 or "").strip().lower()
        if not sha:
            return []
        bounded = max(1, min(200, int(limit)))
        with self.db.connection() as conn:
            if exclude_incident_id:
                rows = conn.execute(
                    """SELECT i.*
                       FROM incidents i
                       JOIN analyses a ON a.id = i.analysis_id
                       WHERE a.content_sha256 = ? AND i.id != ?
                       ORDER BY i.created_at DESC, i.id DESC
                       LIMIT ?""",
                    (sha, exclude_incident_id, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT i.*
                       FROM incidents i
                       JOIN analyses a ON a.id = i.analysis_id
                       WHERE a.content_sha256 = ?
                       ORDER BY i.created_at DESC, i.id DESC
                       LIMIT ?""",
                    (sha, bounded),
                ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def find_by_indicator_ids(
        self,
        indicator_ids: list[int],
        *,
        exclude_incident_id: str | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        """Find incidents sharing one or more normalized IOC indicator IDs (parameterized SQL)."""
        clean_ids = sorted({int(x) for x in indicator_ids if x is not None})
        if not clean_ids:
            return []
        bounded = max(1, min(200, int(limit)))
        placeholders = ",".join("?" for _ in clean_ids)
        params: list[object] = list(clean_ids)
        exclude_clause = ""
        if exclude_incident_id:
            exclude_clause = "AND i.id != ?"
            params.append(exclude_incident_id)
        params.append(bounded)
        query = (
            f"SELECT DISTINCT i.* "
            f"FROM incidents i "
            f"JOIN indicator_observations o "
            f"  ON (o.incident_id = i.id OR (o.analysis_id = i.analysis_id AND i.analysis_id IS NOT NULL)) "
            f"WHERE o.indicator_id IN ({placeholders}) {exclude_clause} "
            f"ORDER BY i.created_at DESC, i.id DESC LIMIT ?"
        )
        with self.db.connection() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [self._row_to_record(r) for r in rows]

    def refresh_deduplicated(
        self,
        incident_id: str,
        *,
        risk_score: int,
        risk_level: RiskLevel,
        note_append: str | None = None,
    ) -> IncidentRecord | None:
        """Update an existing open incident on repeat detection without ever lowering its risk score/level."""
        risk_order = {
            RiskLevel.SAFE: 0,
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.HIGH: 3,
            RiskLevel.CRITICAL: 4,
        }
        now = _now_iso()
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            existing = self._row_to_record(row)
            clamped = max(0, min(100, int(risk_score)))
            best_score = max(existing.risk_score, clamped)
            best_level = (
                risk_level
                if risk_order[risk_level] > risk_order[existing.risk_level]
                else existing.risk_level
            )
            notes = existing.analyst_notes
            if note_append:
                notes = f"{notes}\n{note_append}".strip() if notes else note_append.strip()
            conn.execute(
                """UPDATE incidents
                   SET risk_score = ?, risk_level = ?, analyst_notes = ?, updated_at = ?
                   WHERE id = ?""",
                (best_score, best_level.value, notes, now, incident_id),
            )
            updated_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_record(updated_row) if updated_row else None

    @staticmethod
    def _row_to_record(row) -> IncidentRecord:
        try:
            related = json.loads(row["related_ids_json"])
            if not isinstance(related, list):
                related = []
        except (json.JSONDecodeError, TypeError, ValueError):
            related = []
        return IncidentRecord(
            id=str(row["id"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            analysis_id=str(row["analysis_id"]) if row["analysis_id"] is not None else None,
            source=str(row["source"]),
            risk_level=RiskLevel(str(row["risk_level"])),
            risk_score=int(row["risk_score"]),
            status=IncidentStatus(str(row["status"])),
            summary=str(row["summary"]),
            analyst_notes=str(row["analyst_notes"]),
            related_ids=[str(x) for x in related],
            legacy_alert_id=int(row["legacy_alert_id"]) if row["legacy_alert_id"] is not None else None,
        )

    # ------------------------------------------------------------------
    # PHASE 14.1 — Evidence-backed IOC <-> Incident & Incident <-> CVE links
    # ------------------------------------------------------------------
    def link_indicator(
        self,
        *,
        incident_id: str,
        indicator_id: int,
        relation_type: str = "IOC_OBSERVED",
        origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED,
        approval_status: AssociationApprovalStatus | None = None,
        evidence_summary: str = "",
        evidence_source: str = "",
        evidence_sha256: str = "",
        confidence: float = 0.0,
        approved_by: str = "",
    ) -> tuple[IncidentIocLink, bool]:
        """Create or safely enrich an evidence-backed Incident <-> IOC link atomically (ON CONFLICT + FK + CHECK)."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            raise ValueError("incident_id boş olamaz.")
        rel = _validate_relation_type(relation_type, "IOC_OBSERVED")
        status = _validate_association_state(origin, approval_status)
        clamped_conf = _validate_confidence(confidence)
        safe_evidence = redact_sensitive_preview(evidence_summary, max_len=140)
        safe_source = _sanitize_short_field(evidence_source, max_len=120)
        safe_sha = _validate_sha256(evidence_sha256)
        now = _now_iso()
        approver = _sanitize_short_field(approved_by, max_len=80) if status == AssociationApprovalStatus.APPROVED else ""
        approved_at = now if status == AssociationApprovalStatus.APPROVED else ""

        with self.db.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO incident_ioc_links (
                    incident_id, indicator_id, relation_type, origin, initial_origin, approval_status,
                    evidence_summary, evidence_source, evidence_sha256, confidence,
                    created_at, updated_at, approved_by, approved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id, indicator_id, relation_type) DO NOTHING""",
                (
                    inc_id,
                    int(indicator_id),
                    rel,
                    origin.value,
                    origin.value,
                    status.value,
                    safe_evidence,
                    safe_source,
                    safe_sha,
                    clamped_conf,
                    now,
                    now,
                    approver,
                    approved_at,
                ),
            )
            if cur.rowcount == 1:
                row = conn.execute("SELECT * FROM incident_ioc_links WHERE id = ?", (int(cur.lastrowid),)).fetchone()
                return self._row_to_ioc_link(row), True

            existing_row = conn.execute(
                "SELECT * FROM incident_ioc_links WHERE incident_id = ? AND indicator_id = ? AND relation_type = ?",
                (inc_id, int(indicator_id), rel),
            ).fetchone()
            existing = self._row_to_ioc_link(existing_row)

            # Never overwrite an explicit analyst decision (APPROVED or REJECTED)
            if existing.origin == AssociationOrigin.ANALYST_APPROVED or existing.approval_status in {
                AssociationApprovalStatus.APPROVED,
                AssociationApprovalStatus.REJECTED,
            }:
                return existing, False

            # Preserve deterministic evidence over an earlier unverified LLM suggestion (keep initial_origin!)
            if existing.origin == AssociationOrigin.LLM_SUGGESTED and origin == AssociationOrigin.AUTO_DETECTED:
                new_summary = safe_evidence or existing.evidence_summary
                new_source = safe_source or existing.evidence_source
                new_sha = safe_sha or existing.evidence_sha256
                new_conf = max(existing.confidence, clamped_conf)
                conn.execute(
                    """UPDATE incident_ioc_links
                       SET origin = ?, approval_status = ?, evidence_summary = ?, evidence_source = ?,
                           evidence_sha256 = ?, confidence = ?, updated_at = ?
                       WHERE id = ?""",
                    (
                        AssociationOrigin.AUTO_DETECTED.value,
                        AssociationApprovalStatus.EVIDENCE_ONLY.value,
                        new_summary,
                        new_source,
                        new_sha,
                        new_conf,
                        now,
                        int(existing.id),
                    ),
                )
                refreshed = conn.execute("SELECT * FROM incident_ioc_links WHERE id = ?", (int(existing.id),)).fetchone()
                return self._row_to_ioc_link(refreshed), False

            # Never downgrade AUTO_DETECTED to LLM_SUGGESTED
            if existing.origin == AssociationOrigin.AUTO_DETECTED and origin == AssociationOrigin.LLM_SUGGESTED:
                return existing, False

            # Same-origin refresh: preserve earlier provenance, fill blanks, keep highest confidence
            new_summary = existing.evidence_summary or safe_evidence
            new_source = existing.evidence_source or safe_source
            new_sha = existing.evidence_sha256 or safe_sha
            new_conf = max(existing.confidence, clamped_conf)
            conn.execute(
                """UPDATE incident_ioc_links
                   SET evidence_summary = ?, evidence_source = ?, evidence_sha256 = ?, confidence = ?, updated_at = ?
                   WHERE id = ?""",
                (new_summary, new_source, new_sha, new_conf, now, int(existing.id)),
            )
            refreshed = conn.execute("SELECT * FROM incident_ioc_links WHERE id = ?", (int(existing.id),)).fetchone()
            return self._row_to_ioc_link(refreshed), False

    def link_cve(
        self,
        *,
        incident_id: str,
        cve_id: str,
        relation_type: str = "CVE_TEXT_MENTION",
        origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED,
        approval_status: AssociationApprovalStatus | None = None,
        evidence_summary: str = "",
        evidence_source: str = "",
        evidence_sha256: str = "",
        confidence: float = 0.0,
        approved_by: str = "",
    ) -> tuple[IncidentCveLink, bool]:
        """Create or safely enrich an evidence-backed Incident <-> CVE link atomically (ON CONFLICT + FK + CHECK)."""
        inc_id = (incident_id or "").strip()
        clean_cve = (cve_id or "").strip().upper()
        if not inc_id or not clean_cve:
            raise ValueError("incident_id ve cve_id boş olamaz.")
        rel = _validate_relation_type(relation_type, "CVE_TEXT_MENTION")
        status = _validate_association_state(origin, approval_status)
        clamped_conf = _validate_confidence(confidence)
        safe_evidence = redact_sensitive_preview(evidence_summary, max_len=140)
        safe_source = _sanitize_short_field(evidence_source, max_len=120)
        safe_sha = _validate_sha256(evidence_sha256)
        now = _now_iso()
        approver = _sanitize_short_field(approved_by, max_len=80) if status == AssociationApprovalStatus.APPROVED else ""
        approved_at = now if status == AssociationApprovalStatus.APPROVED else ""

        with self.db.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO incident_cve_links (
                    incident_id, cve_id, relation_type, origin, initial_origin, approval_status,
                    evidence_summary, evidence_source, evidence_sha256, confidence,
                    created_at, updated_at, approved_by, approved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id, cve_id, relation_type) DO NOTHING""",
                (
                    inc_id,
                    clean_cve,
                    rel,
                    origin.value,
                    origin.value,
                    status.value,
                    safe_evidence,
                    safe_source,
                    safe_sha,
                    clamped_conf,
                    now,
                    now,
                    approver,
                    approved_at,
                ),
            )
            if cur.rowcount == 1:
                row = conn.execute("SELECT * FROM incident_cve_links WHERE id = ?", (int(cur.lastrowid),)).fetchone()
                return self._row_to_cve_link(row), True

            existing_row = conn.execute(
                "SELECT * FROM incident_cve_links WHERE incident_id = ? AND cve_id = ? AND relation_type = ?",
                (inc_id, clean_cve, rel),
            ).fetchone()
            existing = self._row_to_cve_link(existing_row)

            # Never overwrite an explicit analyst decision (APPROVED or REJECTED)
            if existing.origin == AssociationOrigin.ANALYST_APPROVED or existing.approval_status in {
                AssociationApprovalStatus.APPROVED,
                AssociationApprovalStatus.REJECTED,
            }:
                return existing, False

            # Preserve deterministic evidence over an earlier unverified LLM suggestion (keep initial_origin!)
            if existing.origin == AssociationOrigin.LLM_SUGGESTED and origin == AssociationOrigin.AUTO_DETECTED:
                new_summary = safe_evidence or existing.evidence_summary
                new_source = safe_source or existing.evidence_source
                new_sha = safe_sha or existing.evidence_sha256
                new_conf = max(existing.confidence, clamped_conf)
                conn.execute(
                    """UPDATE incident_cve_links
                       SET origin = ?, approval_status = ?, evidence_summary = ?, evidence_source = ?,
                           evidence_sha256 = ?, confidence = ?, updated_at = ?
                       WHERE id = ?""",
                    (
                        AssociationOrigin.AUTO_DETECTED.value,
                        AssociationApprovalStatus.EVIDENCE_ONLY.value,
                        new_summary,
                        new_source,
                        new_sha,
                        new_conf,
                        now,
                        int(existing.id),
                    ),
                )
                refreshed = conn.execute("SELECT * FROM incident_cve_links WHERE id = ?", (int(existing.id),)).fetchone()
                return self._row_to_cve_link(refreshed), False

            # Never downgrade AUTO_DETECTED to LLM_SUGGESTED
            if existing.origin == AssociationOrigin.AUTO_DETECTED and origin == AssociationOrigin.LLM_SUGGESTED:
                return existing, False

            new_summary = existing.evidence_summary or safe_evidence
            new_source = existing.evidence_source or safe_source
            new_sha = existing.evidence_sha256 or safe_sha
            new_conf = max(existing.confidence, clamped_conf)
            conn.execute(
                """UPDATE incident_cve_links
                   SET evidence_summary = ?, evidence_source = ?, evidence_sha256 = ?, confidence = ?, updated_at = ?
                   WHERE id = ?""",
                (new_summary, new_source, new_sha, new_conf, now, int(existing.id)),
            )
            refreshed = conn.execute("SELECT * FROM incident_cve_links WHERE id = ?", (int(existing.id),)).fetchone()
            return self._row_to_cve_link(refreshed), False

    def list_indicator_links(self, incident_id: str) -> list[IncidentIocLink]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_ioc_links WHERE incident_id = ? ORDER BY created_at DESC, id DESC",
                (incident_id,),
            ).fetchall()
        return [self._row_to_ioc_link(r) for r in rows]

    def list_cve_links(self, incident_id: str) -> list[IncidentCveLink]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_cve_links WHERE incident_id = ? ORDER BY created_at DESC, id DESC",
                (incident_id,),
            ).fetchall()
        return [self._row_to_cve_link(r) for r in rows]

    def list_incidents_for_cve(self, cve_id: str) -> list[IncidentCveLink]:
        clean_cve = (cve_id or "").strip().upper()
        if not clean_cve:
            return []
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_cve_links WHERE cve_id = ? ORDER BY created_at DESC, id DESC",
                (clean_cve,),
            ).fetchall()
        return [self._row_to_cve_link(r) for r in rows]

    def list_incidents_for_indicator(self, indicator_id: int, *, limit: int = 200) -> list[IncidentIocLink]:
        """List incident links associated with a given normalized IOC indicator ID (bounded)."""
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_ioc_links WHERE indicator_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                (int(indicator_id), bounded),
            ).fetchall()
        return [self._row_to_ioc_link(r) for r in rows]

    def list_indicator_links_detailed(self, incident_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        """Read-only joined view of IOC evidence links for an incident, including multi-incident counts."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return []
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT l.*, i.ioc_type, i.value_norm, i.seen_count, i.max_risk_level
                   FROM incident_ioc_links l
                   JOIN indicators i ON i.id = l.indicator_id
                   WHERE l.incident_id = ?
                   ORDER BY l.created_at DESC, l.id DESC
                   LIMIT ?""",
                (inc_id, bounded),
            ).fetchall()
            if not rows:
                return []
            ind_ids = sorted({int(r["indicator_id"]) for r in rows})
            placeholders = ",".join("?" for _ in ind_ids)
            rel_rows = conn.execute(
                f"SELECT DISTINCT indicator_id, incident_id FROM incident_ioc_links "
                f"WHERE indicator_id IN ({placeholders}) ORDER BY incident_id ASC",
                tuple(ind_ids),
            ).fetchall()

        incidents_by_ind: dict[int, list[str]] = {}
        for rr in rel_rows:
            incidents_by_ind.setdefault(int(rr["indicator_id"]), []).append(str(rr["incident_id"]))

        detailed: list[dict[str, Any]] = []
        for r in rows:
            link = self._row_to_ioc_link(r)
            all_incs = incidents_by_ind.get(link.indicator_id, [inc_id])
            others = [iid for iid in all_incs if iid != inc_id]
            detailed.append({
                "id": link.id,
                "incident_id": link.incident_id,
                "indicator_id": link.indicator_id,
                "ioc_type": str(r["ioc_type"]),
                "value_norm": str(r["value_norm"]),
                "seen_count": int(r["seen_count"]),
                "max_risk_level": str(r["max_risk_level"]),
                "relation_type": link.relation_type,
                "origin": link.origin.value,
                "initial_origin": link.initial_origin.value,
                "approval_status": link.approval_status.value,
                "evidence_summary": link.evidence_summary,
                "evidence_source": link.evidence_source,
                "evidence_sha256": link.evidence_sha256,
                "confidence": link.confidence,
                "created_at": link.created_at,
                "updated_at": link.updated_at,
                "approved_by": link.approved_by,
                "approved_at": link.approved_at,
                "linked_incident_count": len(all_incs),
                "other_incident_ids": others,
            })
        return detailed

    def list_cve_links_detailed(self, incident_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        """Read-only joined view of local CVE evidence links for an incident, including multi-incident counts."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return []
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT l.*, c.cvss_score, c.cvss_severity, c.cvss_version, c.kev_listed
                   FROM incident_cve_links l
                   JOIN cve_records c ON c.cve_id = l.cve_id
                   WHERE l.incident_id = ?
                   ORDER BY l.created_at DESC, l.id DESC
                   LIMIT ?""",
                (inc_id, bounded),
            ).fetchall()
            if not rows:
                return []
            cve_ids = sorted({str(r["cve_id"]) for r in rows})
            placeholders = ",".join("?" for _ in cve_ids)
            rel_rows = conn.execute(
                f"SELECT DISTINCT cve_id, incident_id FROM incident_cve_links "
                f"WHERE cve_id IN ({placeholders}) ORDER BY incident_id ASC",
                tuple(cve_ids),
            ).fetchall()

        incidents_by_cve: dict[str, list[str]] = {}
        for rr in rel_rows:
            incidents_by_cve.setdefault(str(rr["cve_id"]), []).append(str(rr["incident_id"]))

        detailed: list[dict[str, Any]] = []
        for r in rows:
            link = self._row_to_cve_link(r)
            all_incs = incidents_by_cve.get(link.cve_id, [inc_id])
            others = [iid for iid in all_incs if iid != inc_id]
            detailed.append({
                "id": link.id,
                "incident_id": link.incident_id,
                "cve_id": link.cve_id,
                "cvss_score": float(r["cvss_score"]) if r["cvss_score"] is not None else None,
                "cvss_severity": str(r["cvss_severity"] or ""),
                "cvss_version": str(r["cvss_version"] or ""),
                "kev_listed": bool(r["kev_listed"]),
                "relation_type": link.relation_type,
                "origin": link.origin.value,
                "initial_origin": link.initial_origin.value,
                "approval_status": link.approval_status.value,
                "is_confirmed_system_impact": link.is_confirmed_system_impact,
                "evidence_summary": link.evidence_summary,
                "evidence_source": link.evidence_source,
                "evidence_sha256": link.evidence_sha256,
                "confidence": link.confidence,
                "created_at": link.created_at,
                "updated_at": link.updated_at,
                "approved_by": link.approved_by,
                "approved_at": link.approved_at,
                "linked_incident_count": len(all_incs),
                "other_incident_ids": others,
            })
        return detailed

    def review_indicator_link(
        self,
        link_id: int,
        *,
        approve: bool,
        analyst: str = "analyst",
    ) -> IncidentIocLink | None:
        """Record an explicit analyst approval or rejection while preserving immutable `initial_origin`."""
        now = _now_iso()
        new_status = AssociationApprovalStatus.APPROVED if approve else AssociationApprovalStatus.REJECTED
        actor = _sanitize_short_field(analyst or "analyst", max_len=80) or "analyst"
        with self.db.connection() as conn:
            cur = conn.execute(
                """UPDATE incident_ioc_links
                   SET origin = ?, approval_status = ?, approved_by = ?, approved_at = ?, updated_at = ?
                   WHERE id = ?""",
                (AssociationOrigin.ANALYST_APPROVED.value, new_status.value, actor, now, now, int(link_id)),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM incident_ioc_links WHERE id = ?", (int(link_id),)).fetchone()
        return self._row_to_ioc_link(row) if row else None

    def review_cve_link(
        self,
        link_id: int,
        *,
        approve: bool,
        analyst: str = "analyst",
    ) -> IncidentCveLink | None:
        """Record an explicit analyst approval or rejection while preserving immutable `initial_origin`."""
        now = _now_iso()
        new_status = AssociationApprovalStatus.APPROVED if approve else AssociationApprovalStatus.REJECTED
        actor = _sanitize_short_field(analyst or "analyst", max_len=80) or "analyst"
        with self.db.connection() as conn:
            cur = conn.execute(
                """UPDATE incident_cve_links
                   SET origin = ?, approval_status = ?, approved_by = ?, approved_at = ?, updated_at = ?
                   WHERE id = ?""",
                (AssociationOrigin.ANALYST_APPROVED.value, new_status.value, actor, now, now, int(link_id)),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM incident_cve_links WHERE id = ?", (int(link_id),)).fetchone()
        return self._row_to_cve_link(row) if row else None

    @staticmethod
    def _row_to_ioc_link(row) -> IncidentIocLink:
        origin = AssociationOrigin(str(row["origin"]))
        raw_init = str(row["initial_origin"]).strip() if "initial_origin" in row.keys() and row["initial_origin"] else ""
        initial_origin = AssociationOrigin(raw_init) if raw_init else origin
        return IncidentIocLink(
            id=int(row["id"]),
            incident_id=str(row["incident_id"]),
            indicator_id=int(row["indicator_id"]),
            relation_type=str(row["relation_type"]),
            origin=origin,
            initial_origin=initial_origin,
            approval_status=AssociationApprovalStatus(str(row["approval_status"])),
            evidence_summary=str(row["evidence_summary"]),
            evidence_source=str(row["evidence_source"]),
            evidence_sha256=str(row["evidence_sha256"]),
            confidence=float(row["confidence"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            approved_by=str(row["approved_by"]),
            approved_at=str(row["approved_at"]),
        )

    @staticmethod
    def _row_to_cve_link(row) -> IncidentCveLink:
        origin = AssociationOrigin(str(row["origin"]))
        raw_init = str(row["initial_origin"]).strip() if "initial_origin" in row.keys() and row["initial_origin"] else ""
        initial_origin = AssociationOrigin(raw_init) if raw_init else origin
        return IncidentCveLink(
            id=int(row["id"]),
            incident_id=str(row["incident_id"]),
            cve_id=str(row["cve_id"]),
            relation_type=str(row["relation_type"]),
            origin=origin,
            initial_origin=initial_origin,
            approval_status=AssociationApprovalStatus(str(row["approval_status"])),
            evidence_summary=str(row["evidence_summary"]),
            evidence_source=str(row["evidence_source"]),
            evidence_sha256=str(row["evidence_sha256"]),
            confidence=float(row["confidence"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            approved_by=str(row["approved_by"]),
            approved_at=str(row["approved_at"]),
        )

    # ------------------------------------------------------------------
    # PAKET 1 — Incident Workflow Tags & Triage Checklist Tasks (m005)
    # ------------------------------------------------------------------
    def add_tag(self, incident_id: str, tag: str, *, actor: str = "analyst") -> tuple[dict[str, Any], bool]:
        """Attach a normalized, redacted tag to an incident (idempotent via UNIQUE constraint)."""
        inc_id = (incident_id or "").strip()
        clean_tag = _sanitize_short_field((tag or "").strip().lower(), max_len=40)
        if not inc_id or not clean_tag:
            raise ValueError("Olay kimliği ve etiket boş olamaz.")
        safe_actor = _sanitize_short_field(actor or "analyst", max_len=80) or "analyst"
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                "INSERT INTO incident_tags (incident_id, tag, created_by, created_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(incident_id, tag) DO NOTHING",
                (inc_id, clean_tag, safe_actor, now),
            )
            created = cur.rowcount == 1
            row = conn.execute(
                "SELECT id, incident_id, tag, created_by, created_at FROM incident_tags "
                "WHERE incident_id = ? AND tag = ?",
                (inc_id, clean_tag),
            ).fetchone()
        return {
            "id": int(row["id"]),
            "incident_id": str(row["incident_id"]),
            "tag": str(row["tag"]),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
        }, created

    def remove_tag(self, incident_id: str, tag: str) -> bool:
        """Remove a tag from an incident."""
        inc_id = (incident_id or "").strip()
        clean_tag = _sanitize_short_field((tag or "").strip().lower(), max_len=40)
        if not inc_id or not clean_tag:
            return False
        with self.db.connection() as conn:
            cur = conn.execute(
                "DELETE FROM incident_tags WHERE incident_id = ? AND tag = ?",
                (inc_id, clean_tag),
            )
            return cur.rowcount > 0

    def list_tags(self, incident_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """List tags attached to an incident (bounded)."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return []
        bounded = max(1, min(200, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT id, incident_id, tag, created_by, created_at FROM incident_tags "
                "WHERE incident_id = ? ORDER BY tag ASC LIMIT ?",
                (inc_id, bounded),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "incident_id": str(r["incident_id"]),
                "tag": str(r["tag"]),
                "created_by": str(r["created_by"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def add_task(self, incident_id: str, title: str, *, actor: str = "analyst") -> dict[str, Any]:
        """Add a triage checklist task to an incident with redaction and length limit."""
        inc_id = (incident_id or "").strip()
        safe_title = _sanitize_short_field((title or "").strip(), max_len=120)
        if not inc_id or not safe_title:
            raise ValueError("Olay kimliği ve görev başlığı boş olamaz.")
        safe_actor = _sanitize_short_field(actor or "analyst", max_len=80) or "analyst"
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """INSERT INTO incident_tasks (
                    incident_id, title, completed, created_by, updated_by, created_at, updated_at
                ) VALUES (?, ?, 0, ?, ?, ?, ?)""",
                (inc_id, safe_title, safe_actor, safe_actor, now, now),
            )
            row = conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return self._row_to_task(row)

    def toggle_task(self, task_id: int, completed: bool, *, actor: str = "analyst") -> dict[str, Any] | None:
        """Update a triage checklist task's completion status."""
        safe_actor = _sanitize_short_field(actor or "analyst", max_len=80) or "analyst"
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE incident_tasks SET completed = ?, updated_by = ?, updated_at = ? WHERE id = ?",
                (1 if completed else 0, safe_actor, now, int(task_id)),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (int(task_id),)).fetchone()
        return self._row_to_task(row) if row else None

    def list_tasks(self, incident_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """List triage checklist tasks for an incident (bounded)."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return []
        bounded = max(1, min(200, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_tasks WHERE incident_id = ? ORDER BY completed ASC, id ASC LIMIT ?",
                (inc_id, bounded),
            ).fetchall()
        return [self._row_to_task(r) for r in rows]

    @staticmethod
    def _row_to_task(row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "incident_id": str(row["incident_id"]),
            "title": str(row["title"]),
            "completed": bool(row["completed"]),
            "created_by": str(row["created_by"]),
            "updated_by": str(row["updated_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    # ------------------------------------------------------------------
    # PAKET 3H: Persistent SOC Playbook Checklist Progress
    # ------------------------------------------------------------------
    def get_playbook_progress(self, incident_id: str) -> dict[tuple[str, str], bool]:
        """Return persisted `(technique_id, step_id) -> completed` progress map for an incident."""
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return {}
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT technique_id, step_id, completed
                   FROM incident_playbook_progress
                   WHERE incident_id = ?""",
                (inc_id,),
            ).fetchall()
        return {
            (str(r["technique_id"]).strip().upper(), str(r["step_id"]).strip()): bool(r["completed"])
            for r in rows
        }

    def set_playbook_step(
        self,
        incident_id: str,
        technique_id: str,
        step_id: str,
        completed: bool,
    ) -> bool:
        """Upsert completion state for a single SOC Playbook checklist step (strictly parameterized)."""
        inc_id = (incident_id or "").strip()
        tech_id = _sanitize_short_field((technique_id or "").strip().upper(), max_len=32)
        clean_step = _sanitize_short_field((step_id or "").strip(), max_len=64)
        if not inc_id or not tech_id or not clean_step:
            raise ValueError("Olay, MITRE tekniği ve playbook adım kimliği boş olamaz.")
        now = _now_iso()
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO incident_playbook_progress (
                    incident_id, technique_id, step_id, completed, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(incident_id, technique_id, step_id) DO UPDATE SET
                    completed = excluded.completed,
                    updated_at = excluded.updated_at""",
                (inc_id, tech_id, clean_step, 1 if completed else 0, now),
            )
        return bool(completed)

    def get_completed_counts(self, incident_ids: list[str], *, limit: int = 200) -> dict[str, int]:
        """Batch-fetch completed SOC Playbook step counts per incident ID (SQLite parameter-safe)."""
        clamped = max(1, min(200, int(limit)))
        clean_ids: list[str] = []
        seen: set[str] = set()
        for raw in incident_ids or []:
            cid = str(raw or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                clean_ids.append(cid)
            if len(clean_ids) >= clamped:
                break
        if not clean_ids:
            return {}
        placeholders = ",".join("?" for _ in clean_ids)
        with self.db.connection() as conn:
            rows = conn.execute(
                f"""SELECT incident_id, COUNT(*) AS cnt
                    FROM incident_playbook_progress
                    WHERE incident_id IN ({placeholders}) AND completed = 1
                    GROUP BY incident_id""",
                tuple(clean_ids),
            ).fetchall()
        return {str(r["incident_id"]): int(r["cnt"]) for r in rows}
