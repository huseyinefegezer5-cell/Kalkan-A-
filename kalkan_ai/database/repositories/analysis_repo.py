"""Repository for analyses, audit_logs, and unified retention/anonymization/deletion."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.sanitization import content_sha256, redact_sensitive_preview
from kalkan_ai.core.schemas import AnalysisRecord, LegacyStatus, RiskLevel, risk_level_to_legacy_status, score_to_risk_level
from kalkan_ai.database.connection import DatabaseManager


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_json(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {"value": val}
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}


class AnalysisRepository:
    """Parameterized persistence for analyses, audit_logs, and data privacy controls."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def create(
        self,
        *,
        source_type: str,
        source_label: str,
        raw_text_for_hash: str,
        risk_score: int,
        risk_level: RiskLevel | None = None,
        analysis_method: str = "",
        findings: dict[str, Any] | None = None,
        analysis_id: str | None = None,
        created_at: str | None = None,
    ) -> AnalysisRecord:
        """Persist an analysis record using SHA-256 + PII-redacted preview (no raw full body)."""
        aid = analysis_id or f"ANL-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
        ts = created_at or _now_iso()
        clamped = max(0, min(100, int(risk_score)))
        level = risk_level or score_to_risk_level(clamped)
        legacy_status = risk_level_to_legacy_status(level)
        record = AnalysisRecord(
            id=aid,
            created_at=ts,
            source_type=source_type,
            source_label=source_label[:120],
            content_sha256=content_sha256(raw_text_for_hash),
            redacted_preview=redact_sensitive_preview(raw_text_for_hash, max_len=140),
            risk_score=clamped,
            risk_level=level,
            legacy_status=legacy_status,
            analysis_method=analysis_method[:160],
            findings=findings or {},
        )
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO analyses (
                    id, created_at, source_type, source_label, content_sha256, redacted_preview,
                    risk_score, risk_level, legacy_status, analysis_method, findings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.id,
                    record.created_at,
                    record.source_type,
                    record.source_label,
                    record.content_sha256,
                    record.redacted_preview,
                    record.risk_score,
                    record.risk_level.value,
                    record.legacy_status.value,
                    record.analysis_method,
                    json.dumps(record.findings, ensure_ascii=False),
                ),
            )
        return record

    def get(self, analysis_id: str) -> AnalysisRecord | None:
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def count_total(self) -> int:
        with self.db.connection() as conn:
            row = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()
        return int(row[0]) if row else 0

    def count_by_risk_levels(self, levels: tuple[RiskLevel, ...]) -> int:
        if not levels:
            return 0
        placeholders = ",".join("?" for _ in levels)
        with self.db.connection() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) FROM analyses WHERE risk_level IN ({placeholders})",
                tuple(lvl.value for lvl in levels),
            ).fetchone()
        return int(row[0]) if row else 0

    def list_recent(self, limit: int = 100) -> list[AnalysisRecord]:
        bounded = max(1, min(1000, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM analyses ORDER BY created_at DESC, id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def log_audit(
        self,
        *,
        action: str,
        actor: str = "system",
        target_type: str = "",
        target_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> int:
        with self.db.connection() as conn:
            cursor = conn.execute(
                """INSERT INTO audit_logs (created_at, actor, action, target_type, target_id, details_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    _now_iso(),
                    actor[:80],
                    action[:120],
                    target_type[:80],
                    target_id[:120],
                    json.dumps(details or {}, ensure_ascii=False),
                ),
            )
            return int(cursor.lastrowid)

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(1000, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT id, created_at, actor, action, target_type, target_id, details_json "
                "FROM audit_logs ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "created_at": str(r["created_at"]),
                "actor": str(r["actor"]),
                "action": str(r["action"]),
                "target_type": str(r["target_type"]),
                "target_id": str(r["target_id"]),
                "details": _safe_json(r["details_json"]),
            }
            for r in rows
        ]

    def list_audit_logs_for_target(
        self,
        target_type: str,
        target_id: str,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Read-only parameterized audit log query scoped to a specific target (e.g. incident)."""
        t_type = (target_type or "").strip()
        t_id = (target_id or "").strip()
        if not t_type or not t_id:
            return []
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT id, created_at, actor, action, target_type, target_id, details_json "
                "FROM audit_logs WHERE target_type = ? AND target_id = ? "
                "ORDER BY id DESC LIMIT ?",
                (t_type, t_id, bounded),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "created_at": str(r["created_at"]),
                "actor": str(r["actor"]),
                "action": str(r["action"]),
                "target_type": str(r["target_type"]),
                "target_id": str(r["target_id"]),
                "details": _safe_json(r["details_json"]),
            }
            for r in rows
        ]

    def purge_older_than(self, retention_days: int) -> dict[str, int]:
        """Apply unified retention policy across analyses, incidents, observations, scans, and legacy tables."""
        days = max(1, int(retention_days))
        deleted: dict[str, int] = {}
        with self.db.connection() as conn:
            for table, col in (
                ("indicator_observations", "observed_at"),
                ("email_scans", "scanned_at"),
                ("incidents", "created_at"),
                ("analyses", "created_at"),
                ("audit_logs", "created_at"),
            ):
                cur = conn.execute(
                    f"DELETE FROM {table} WHERE julianday('now') - julianday({col}) > ?",
                    (days,),
                )
                deleted[table] = int(cur.rowcount)
            # Also clean legacy v1 tables if present so old alerts/logs are never orphaned.
            for legacy_table in ("analysis_logs", "message_alerts"):
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (legacy_table,),
                ).fetchone()
                if exists:
                    cur = conn.execute(
                        f"DELETE FROM {legacy_table} WHERE julianday('now') - julianday(created_at) > ?",
                        (days,),
                    )
                    deleted[legacy_table] = int(cur.rowcount)
        return deleted

    def anonymize_sensitive_fields(self) -> dict[str, int]:
        """Atomically scrub free-form preview/summary/note/tag/task/evidence fields while preserving FKs and IDs."""
        updated: dict[str, int] = {}
        with self.db.transaction() as conn:
            updated["analyses"] = int(
                conn.execute("UPDATE analyses SET redacted_preview = '[ANONYMIZED]', source_label = '[ANONYMIZED]'").rowcount
            )
            updated["incidents"] = int(
                conn.execute("UPDATE incidents SET summary = '[ANONYMIZED]', analyst_notes = ''").rowcount
            )
            inc_cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
            if "case_tags" in inc_cols:
                conn.execute("UPDATE incidents SET case_tags = '[]'")
            updated["email_scans"] = int(
                conn.execute("UPDATE email_scans SET subject_preview = '[ANONYMIZED]', sender_domain = '[ANONYMIZED]'").rowcount
            )
            # Additive v3/v5/v6/v8 evidence, workflow, case notes & threat intel tables: preserve FKs, IOC/CVE IDs, verdicts & statuses.
            for table, sql in (
                ("incident_tags", "UPDATE incident_tags SET tag = '[ANONYMIZED-' || id || ']'"),
                ("incident_tasks", "UPDATE incident_tasks SET title = '[ANONYMIZED]'"),
                ("incident_notes", "UPDATE incident_notes SET body = '[ANONYMIZED]', author = '[ANONYMIZED]'"),
                ("case_audit_log", "UPDATE case_audit_log SET old_value = '[ANONYMIZED]', new_value = '[ANONYMIZED]'"),
                ("incident_ioc_links", "UPDATE incident_ioc_links SET evidence_summary = '[ANONYMIZED]'"),
                ("incident_cve_links", "UPDATE incident_cve_links SET evidence_summary = '[ANONYMIZED]'"),
                ("ioc_enrichments", "UPDATE ioc_enrichments SET summary = '[ANONYMIZED]', details_json = '{}'"),
                ("threat_sources", "UPDATE threat_sources SET last_error_summary = ''"),
                (
                    "threat_feed_imports",
                    "UPDATE threat_feed_imports SET feed_name = '[ANONYMIZED-FEED-' || id || ']', imported_by = '[ANONYMIZED]'",
                ),
                ("threat_feed_entries", "UPDATE threat_feed_entries SET summary = '[ANONYMIZED]', tags_json = '[]'"),
            ):
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (table,),
                ).fetchone()
                if exists:
                    updated[table] = int(conn.execute(sql).rowcount)
            for legacy_table in ("analysis_logs", "message_alerts"):
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (legacy_table,),
                ).fetchone()
                if exists:
                    updated[legacy_table] = int(
                        conn.execute(f"UPDATE {legacy_table} SET summary = '[ANONYMIZED]'").rowcount
                    )
            conn.execute(
                "INSERT INTO audit_logs (created_at, actor, action, target_type, target_id, details_json) "
                "VALUES (?, 'user', 'anonymize_sensitive_fields', 'database', 'all', ?)",
                (_now_iso(), json.dumps(updated, ensure_ascii=False)),
            )
        return updated

    def delete_all_operational_data(self) -> dict[str, int]:
        """Delete analyses, incidents, IOCs, email_scans, and legacy logs/alerts (preserving allowlist/settings)."""
        deleted: dict[str, int] = {}
        with self.db.connection() as conn:
            for table in ("indicator_observations", "indicators", "email_scans", "incidents", "analyses"):
                deleted[table] = int(conn.execute(f"DELETE FROM {table}").rowcount)
            for optional_table in ("analysis_logs", "message_alerts", "rag_documents", "rag_documents_fts"):
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (optional_table,),
                ).fetchone()
                if exists:
                    deleted[optional_table] = int(conn.execute(f"DELETE FROM {optional_table}").rowcount)
            conn.execute(
                "INSERT INTO audit_logs (created_at, actor, action, target_type, target_id, details_json) "
                "VALUES (?, 'user', 'delete_all_operational_data', 'database', 'all', ?)",
                (_now_iso(), json.dumps(deleted, ensure_ascii=False)),
            )
        return deleted

    @staticmethod
    def _row_to_record(row) -> AnalysisRecord:
        return AnalysisRecord(
            id=str(row["id"]),
            created_at=str(row["created_at"]),
            source_type=str(row["source_type"]),
            source_label=str(row["source_label"]),
            content_sha256=str(row["content_sha256"]),
            redacted_preview=str(row["redacted_preview"]),
            risk_score=int(row["risk_score"]),
            risk_level=RiskLevel(str(row["risk_level"])),
            legacy_status=LegacyStatus(str(row["legacy_status"])),
            analysis_method=str(row["analysis_method"]),
            findings=_safe_json(row["findings_json"]),
            legacy_id=int(row["legacy_id"]) if row["legacy_id"] is not None else None,
        )
