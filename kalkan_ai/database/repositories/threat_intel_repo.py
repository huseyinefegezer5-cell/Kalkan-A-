"""Repository for Threat Intelligence sources, offline feed imports/entries, and IOC enrichment cache."""
from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.database.connection import DatabaseManager

VALID_VERDICTS: frozenset[str] = frozenset({"MALICIOUS", "SUSPICIOUS", "BENIGN", "UNKNOWN"})
VALID_FEED_FORMATS: frozenset[str] = frozenset({"CSV", "STIX_2_1"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_json_list(raw: object) -> list[Any]:
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except (json.JSONDecodeError, TypeError, ValueError):
        return []


def _safe_json_dict(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}


def _validate_verdict(raw: str) -> str:
    verdict = (raw or "UNKNOWN").strip().upper()
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"Geçersiz itibar kararı (verdict): {raw!r}. İzin verilenler: {sorted(VALID_VERDICTS)}")
    return verdict


def _validate_confidence(raw: float) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"confidence geçerli bir sayı olmalıdır: {raw!r}") from exc
    if not math.isfinite(val):
        raise ValueError(f"confidence sonlu bir sayı olmalıdır: {raw!r}")
    return max(0.0, min(1.0, val))


class ThreatIntelRepository:
    """Parameterized persistence for threat sources, offline feed provenance, and IOC enrichment cache."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    # ------------------------------------------------------------------
    # Threat Source Management
    # ------------------------------------------------------------------
    def list_sources(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM threat_sources ORDER BY source_type ASC, display_name ASC"
            ).fetchall()
        return [self._row_to_source(r) for r in rows]

    def get_source(self, source_key: str) -> dict[str, Any] | None:
        key = (source_key or "").strip().lower()
        if not key:
            return None
        with self.db.connection() as conn:
            row = conn.execute("SELECT * FROM threat_sources WHERE source_key = ?", (key,)).fetchone()
        return self._row_to_source(row) if row else None

    def set_source_enabled(self, source_key: str, enabled: bool) -> dict[str, Any] | None:
        """Toggle source enabled state WITHOUT deleting any cached enrichments or feed history."""
        key = (source_key or "").strip().lower()
        if not key:
            return None
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE threat_sources SET enabled = ?, updated_at = ? WHERE source_key = ?",
                (1 if enabled else 0, now, key),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM threat_sources WHERE source_key = ?", (key,)).fetchone()
        return self._row_to_source(row) if row else None

    def record_source_success(self, source_key: str) -> bool:
        key = (source_key or "").strip().lower()
        if not key:
            return False
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE threat_sources SET last_success_at = ?, last_error_summary = '', updated_at = ? "
                "WHERE source_key = ?",
                (now, now, key),
            )
            return cur.rowcount > 0

    def record_source_error(self, source_key: str, error_summary: str) -> bool:
        key = (source_key or "").strip().lower()
        if not key:
            return False
        now = _now_iso()
        safe_err = redact_sensitive_preview(error_summary or "Bilinmeyen kaynak hatası", max_len=140)
        with self.db.connection() as conn:
            cur = conn.execute(
                "UPDATE threat_sources SET last_error_at = ?, last_error_summary = ?, updated_at = ? "
                "WHERE source_key = ?",
                (now, safe_err, now, key),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Offline Feed Imports & Per-Feed Entries (Provenance-Preserving)
    # ------------------------------------------------------------------
    def create_feed_import(
        self,
        *,
        feed_name: str,
        feed_format: str,
        file_sha256: str,
        record_count: int,
        skipped_count: int = 0,
        imported_by: str = "desktop_user",
    ) -> dict[str, Any]:
        fmt = (feed_format or "").strip().upper()
        if fmt not in VALID_FEED_FORMATS:
            raise ValueError(f"Desteklenmeyen feed formatı: {feed_format!r}")
        safe_name = redact_sensitive_preview((feed_name or "").strip(), max_len=80) or "offline_feed"
        safe_actor = redact_sensitive_preview(imported_by or "desktop_user", max_len=80) or "desktop_user"
        sha = (file_sha256 or "").strip().lower()
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """INSERT INTO threat_feed_imports (
                    feed_name, feed_format, file_sha256, record_count, skipped_count, imported_by, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (safe_name, fmt, sha, max(0, int(record_count)), max(0, int(skipped_count)), safe_actor, now),
            )
            row = conn.execute("SELECT * FROM threat_feed_imports WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return self._row_to_feed_import(row)

    def list_feed_imports(self, *, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM threat_feed_imports ORDER BY imported_at DESC, id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [self._row_to_feed_import(r) for r in rows]

    def add_feed_entry(
        self,
        *,
        feed_import_id: int,
        indicator_id: int,
        verdict: str = "MALICIOUS",
        confidence: float = 0.7,
        summary: str = "",
        tags: list[str] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Insert a per-feed IOC entry (UNIQUE(feed_import_id, indicator_id); never overwrites other feeds)."""
        clean_verdict = _validate_verdict(verdict)
        clean_conf = _validate_confidence(confidence)
        safe_summary = redact_sensitive_preview(summary or "", max_len=140)
        safe_tags = [
            redact_sensitive_preview(str(t).strip().lower(), max_len=32)
            for t in (tags or [])[:10]
            if str(t).strip()
        ]
        safe_tags = [t for t in dict.fromkeys(safe_tags) if t]
        now = _now_iso()
        with self.db.connection() as conn:
            cur = conn.execute(
                """INSERT INTO threat_feed_entries (
                    feed_import_id, indicator_id, verdict, confidence, summary, tags_json, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(feed_import_id, indicator_id) DO NOTHING""",
                (
                    int(feed_import_id),
                    int(indicator_id),
                    clean_verdict,
                    clean_conf,
                    safe_summary,
                    json.dumps(safe_tags, ensure_ascii=False),
                    now,
                ),
            )
            created = cur.rowcount == 1
            row = conn.execute(
                """SELECT e.*, i.ioc_type, i.value_norm, f.feed_name, f.feed_format
                   FROM threat_feed_entries e
                   JOIN indicators i ON i.id = e.indicator_id
                   JOIN threat_feed_imports f ON f.id = e.feed_import_id
                   WHERE e.feed_import_id = ? AND e.indicator_id = ?""",
                (int(feed_import_id), int(indicator_id)),
            ).fetchone()
        return self._row_to_feed_entry(row), created

    def list_feed_entries(self, feed_import_id: int, *, limit: int = 200) -> list[dict[str, Any]]:
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT e.*, i.ioc_type, i.value_norm, f.feed_name, f.feed_format
                   FROM threat_feed_entries e
                   JOIN indicators i ON i.id = e.indicator_id
                   JOIN threat_feed_imports f ON f.id = e.feed_import_id
                   WHERE e.feed_import_id = ?
                   ORDER BY e.id ASC LIMIT ?""",
                (int(feed_import_id), bounded),
            ).fetchall()
        return [self._row_to_feed_entry(r) for r in rows]

    def list_feed_entries_for_indicator(self, indicator_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
        bounded = max(1, min(500, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT e.*, i.ioc_type, i.value_norm, f.feed_name, f.feed_format
                   FROM threat_feed_entries e
                   JOIN indicators i ON i.id = e.indicator_id
                   JOIN threat_feed_imports f ON f.id = e.feed_import_id
                   WHERE e.indicator_id = ?
                   ORDER BY e.imported_at DESC, e.id DESC LIMIT ?""",
                (int(indicator_id), bounded),
            ).fetchall()
        return [self._row_to_feed_entry(r) for r in rows]

    # ------------------------------------------------------------------
    # External Provider Enrichment Cache (Per-Source Current View)
    # ------------------------------------------------------------------
    def upsert_enrichment(
        self,
        *,
        indicator_id: int,
        source_key: str,
        verdict: str,
        confidence: float = 0.0,
        summary: str = "",
        details: dict[str, Any] | None = None,
        expires_at: str = "",
    ) -> dict[str, Any]:
        key = (source_key or "").strip().lower()
        if not key:
            raise ValueError("source_key boş olamaz.")
        clean_verdict = _validate_verdict(verdict)
        clean_conf = _validate_confidence(confidence)
        safe_summary = redact_sensitive_preview(summary or "", max_len=140)
        now = _now_iso()
        exp = (expires_at or now).strip()
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO ioc_enrichments (
                    indicator_id, source_key, verdict, confidence, summary, details_json,
                    queried_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator_id, source_key) DO UPDATE SET
                    verdict = excluded.verdict,
                    confidence = excluded.confidence,
                    summary = excluded.summary,
                    details_json = excluded.details_json,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at""",
                (
                    int(indicator_id),
                    key,
                    clean_verdict,
                    clean_conf,
                    safe_summary,
                    json.dumps(details or {}, ensure_ascii=False),
                    now,
                    now,
                    exp,
                ),
            )
            row = conn.execute(
                """SELECT e.*, s.display_name, s.source_type
                   FROM ioc_enrichments e
                   JOIN threat_sources s ON s.source_key = e.source_key
                   WHERE e.indicator_id = ? AND e.source_key = ?""",
                (int(indicator_id), key),
            ).fetchone()
        return self._row_to_enrichment(row)

    def get_enrichment(self, indicator_id: int, source_key: str) -> dict[str, Any] | None:
        """Read-only lookup of the current cached enrichment for a specific (indicator_id, source_key)."""
        key = (source_key or "").strip().lower()
        if not key:
            return None
        with self.db.connection() as conn:
            row = conn.execute(
                """SELECT e.*, s.display_name, s.source_type
                   FROM ioc_enrichments e
                   JOIN threat_sources s ON s.source_key = e.source_key
                   WHERE e.indicator_id = ? AND e.source_key = ?""",
                (int(indicator_id), key),
            ).fetchone()
        return self._row_to_enrichment(row) if row else None

    def list_enrichments_for_indicator(self, indicator_id: int, *, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(200, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT e.*, s.display_name, s.source_type
                   FROM ioc_enrichments e
                   JOIN threat_sources s ON s.source_key = e.source_key
                   WHERE e.indicator_id = ?
                   ORDER BY e.updated_at DESC, e.id DESC LIMIT ?""",
                (int(indicator_id), bounded),
            ).fetchall()
        return [self._row_to_enrichment(r) for r in rows]

    def purge_stale_external_reputation(self, *, max_age_days: int = 90) -> int:
        """Delete expired external reputation cache rows older than max_age_days (clamped 1..3650)."""
        raw_days = 90 if isinstance(max_age_days, bool) else int(max_age_days)
        clamped_days = max(1, min(3650, raw_days))
        cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=clamped_days)).isoformat(timespec="seconds")
        with self.db.connection() as conn:
            cur = conn.execute(
                "DELETE FROM ioc_enrichments WHERE expires_at != '' AND expires_at < ?",
                (cutoff_iso,),
            )
            return int(cur.rowcount or 0)

    @staticmethod
    def _row_to_source(row: Any) -> dict[str, Any]:
        return {
            "source_key": str(row["source_key"]),
            "display_name": str(row["display_name"]),
            "source_type": str(row["source_type"]),
            "enabled": bool(row["enabled"]),
            "requires_api_key": bool(row["requires_api_key"]),
            "supported_ioc_types": [str(x) for x in _safe_json_list(row["supported_ioc_types_json"])],
            "cache_ttl_hours": int(row["cache_ttl_hours"]),
            "last_success_at": str(row["last_success_at"]),
            "last_error_at": str(row["last_error_at"]),
            "last_error_summary": str(row["last_error_summary"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_feed_import(row: Any) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "feed_name": str(row["feed_name"]),
            "feed_format": str(row["feed_format"]),
            "file_sha256": str(row["file_sha256"]),
            "record_count": int(row["record_count"]),
            "skipped_count": int(row["skipped_count"]),
            "imported_by": str(row["imported_by"]),
            "imported_at": str(row["imported_at"]),
        }

    @staticmethod
    def _row_to_feed_entry(row: Any) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "feed_import_id": int(row["feed_import_id"]),
            "indicator_id": int(row["indicator_id"]),
            "ioc_type": str(row["ioc_type"]),
            "value_norm": str(row["value_norm"]),
            "feed_name": str(row["feed_name"]),
            "feed_format": str(row["feed_format"]),
            "verdict": str(row["verdict"]),
            "confidence": float(row["confidence"]),
            "summary": str(row["summary"]),
            "tags": [str(x) for x in _safe_json_list(row["tags_json"])],
            "imported_at": str(row["imported_at"]),
        }

    @staticmethod
    def _row_to_enrichment(row: Any) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "indicator_id": int(row["indicator_id"]),
            "source_key": str(row["source_key"]),
            "display_name": str(row["display_name"]),
            "source_type": str(row["source_type"]),
            "verdict": str(row["verdict"]),
            "confidence": float(row["confidence"]),
            "summary": str(row["summary"]),
            "details": _safe_json_dict(row["details_json"]),
            "queried_at": str(row["queried_at"]),
            "updated_at": str(row["updated_at"]),
            "expires_at": str(row["expires_at"]),
        }


__all__ = ["ThreatIntelRepository", "VALID_FEED_FORMATS", "VALID_VERDICTS"]
