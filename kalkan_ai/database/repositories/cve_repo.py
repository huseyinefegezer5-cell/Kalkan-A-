"""Repository for local NVD CVE 2.0 and CISA KEV cache records."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from kalkan_ai.core.schemas import CveRecord
from kalkan_ai.database.connection import DatabaseManager

_CVE_ID_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CveRepository:
    """Parameterized local cache for NVD/KEV records and Turkish AI summaries."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def upsert(self, record: CveRecord, *, preserve_existing_kev: bool = False) -> None:
        cached_at = record.cached_at or _now_iso()
        kev_update_sql = (
            "kev_listed = MAX(cve_records.kev_listed, excluded.kev_listed), "
            "kev_due_date = CASE WHEN excluded.kev_due_date != '' THEN excluded.kev_due_date ELSE cve_records.kev_due_date END,"
            if preserve_existing_kev
            else "kev_listed = excluded.kev_listed, kev_due_date = excluded.kev_due_date,"
        )
        with self.db.connection() as conn:
            conn.execute(
                f"""INSERT INTO cve_records (
                    cve_id, published, modified, cvss_score, cvss_severity, cvss_version,
                    kev_listed, kev_due_date, description, affected_cpes_json, turkish_summary_json, cached_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    published = CASE WHEN excluded.published != '' THEN excluded.published ELSE cve_records.published END,
                    modified = CASE WHEN excluded.modified != '' THEN excluded.modified ELSE cve_records.modified END,
                    cvss_score = COALESCE(excluded.cvss_score, cve_records.cvss_score),
                    cvss_severity = CASE WHEN excluded.cvss_severity != '' THEN excluded.cvss_severity ELSE cve_records.cvss_severity END,
                    cvss_version = CASE WHEN excluded.cvss_version != '' THEN excluded.cvss_version ELSE cve_records.cvss_version END,
                    {kev_update_sql}
                    description = CASE WHEN excluded.description != '' THEN excluded.description ELSE cve_records.description END,
                    affected_cpes_json = CASE WHEN excluded.affected_cpes_json != '[]' THEN excluded.affected_cpes_json ELSE cve_records.affected_cpes_json END,
                    turkish_summary_json = COALESCE(excluded.turkish_summary_json, cve_records.turkish_summary_json),
                    cached_at = excluded.cached_at""",
                (
                    record.cve_id,
                    record.published,
                    record.modified,
                    record.cvss_score,
                    record.cvss_severity,
                    record.cvss_version,
                    1 if record.kev_listed else 0,
                    record.kev_due_date,
                    record.description,
                    json.dumps(record.affected_cpes, ensure_ascii=False),
                    json.dumps(record.turkish_summary, ensure_ascii=False) if record.turkish_summary is not None else None,
                    cached_at,
                ),
            )

    def upsert_many(self, records: list[CveRecord], *, preserve_existing_kev: bool = False) -> int:
        """Persist multiple CVE records (participates cleanly in enclosing UnitOfWork)."""
        for rec in records:
            self.upsert(rec, preserve_existing_kev=preserve_existing_kev)
        return len(records)

    def update_turkish_summary(self, cve_id: str, summary: dict) -> bool:
        """Store a local LLM Turkish vulnerability summary on an existing cached CVE record."""
        clean_id = (cve_id or "").strip().upper()
        if not clean_id:
            return False
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE cve_records SET turkish_summary_json = ? WHERE cve_id = ?",
                (json.dumps(summary, ensure_ascii=False), clean_id),
            )
            return cur.rowcount > 0

    def get(self, cve_id: str) -> CveRecord | None:
        clean_id = (cve_id or "").strip().upper()
        if not clean_id:
            return None
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM cve_records WHERE UPPER(cve_id) = ?", (clean_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def search_cached(self, keyword: str = "", limit: int = 50) -> list[CveRecord]:
        return self.search_cached_filtered(keyword=keyword, limit=limit)

    def search_cached_filtered(
        self,
        keyword: str = "",
        *,
        kev_only: bool = False,
        latest_days: int | None = None,
        limit: int = 50,
    ) -> list[CveRecord]:
        """Parameterized offline search across cached CVE records.

        For valid full CVE IDs (^CVE-\\d{4}-\\d{4,}$), strictly enforces exact `=` equality
        so prefix collisions (e.g. CVE-2024-3094 vs CVE-2024-30949) never match.
        """
        bounded = max(1, min(500, int(limit)))
        clauses: list[str] = []
        params: list[object] = []
        clean_kw = (keyword or "").strip()
        upper_kw = clean_kw.upper()
        is_exact_cve = bool(upper_kw and _CVE_ID_EXACT_RE.fullmatch(upper_kw))

        if is_exact_cve:
            clauses.append("UPPER(cve_id) = ?")
            params.append(upper_kw)
        elif clean_kw:
            pattern = f"%{clean_kw}%"
            clauses.append("(cve_id LIKE ? OR description LIKE ? OR affected_cpes_json LIKE ?)")
            params.extend([pattern, pattern, pattern])
        if kev_only:
            clauses.append("kev_listed = 1")
        if latest_days is not None and int(latest_days) > 0 and not is_exact_cve:
            clauses.append("published != '' AND (julianday('now') - julianday(published)) <= ?")
            params.append(float(int(latest_days)))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(bounded)
        with self.db.connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM cve_records {where_sql} "
                "ORDER BY kev_listed DESC, published DESC, COALESCE(cvss_score, -1) DESC, cve_id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def list_kev_cached(self, limit: int = 500) -> list[CveRecord]:
        return self.search_cached_filtered(kev_only=True, limit=limit)

    def count_cached(self) -> int:
        with self.db.connection() as conn:
            row = conn.execute("SELECT COUNT(*) FROM cve_records").fetchone()
        return int(row[0]) if row else 0

    def latest_cached_at(self) -> str:
        with self.db.connection() as conn:
            row = conn.execute("SELECT MAX(cached_at) FROM cve_records").fetchone()
        return str(row[0]) if (row and row[0]) else ""

    @staticmethod
    def _row_to_record(row) -> CveRecord:
        try:
            cpes = json.loads(row["affected_cpes_json"])
            if not isinstance(cpes, list):
                cpes = []
        except (json.JSONDecodeError, TypeError, ValueError):
            cpes = []
        summary = None
        if row["turkish_summary_json"]:
            try:
                parsed = json.loads(row["turkish_summary_json"])
                if isinstance(parsed, dict):
                    summary = parsed
            except (json.JSONDecodeError, TypeError, ValueError):
                summary = None
        return CveRecord(
            cve_id=str(row["cve_id"]),
            published=str(row["published"]),
            modified=str(row["modified"]),
            cvss_score=float(row["cvss_score"]) if row["cvss_score"] is not None else None,
            cvss_severity=str(row["cvss_severity"]),
            cvss_version=str(row["cvss_version"]),
            kev_listed=bool(row["kev_listed"]),
            kev_due_date=str(row["kev_due_date"]),
            description=str(row["description"]),
            affected_cpes=cpes,
            turkish_summary=summary,
            cached_at=str(row["cached_at"]),
        )
