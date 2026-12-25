"""Repository for email scan history and sender/domain allowlist."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.sanitization import normalize_allowlist_entry, redact_sensitive_preview
from kalkan_ai.database.connection import DatabaseManager


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class EmailRepository:
    """Parameterized persistence for email_scans and allowlist tables."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def add_allowlist_entry(self, raw_entry: str) -> tuple[bool, str]:
        normalized = normalize_allowlist_entry(raw_entry)
        with self.db.connection() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO allowlist (entry, created_at) VALUES (?, ?)",
                (normalized, _now_iso()),
            )
            return cur.rowcount > 0, normalized

    def remove_allowlist_entry(self, entry_id: int) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute("DELETE FROM allowlist WHERE id = ?", (int(entry_id),))
            return cur.rowcount > 0

    def list_allowlist(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute("SELECT id, entry, created_at FROM allowlist ORDER BY id DESC").fetchall()
        return [{"id": int(r["id"]), "entry": str(r["entry"]), "created_at": str(r["created_at"])} for r in rows]

    def record_email_scan(
        self,
        *,
        folder: str,
        uid_key: str,
        sender_domain: str,
        subject: str,
        analysis_id: str | None = None,
        allowlisted: bool = False,
    ) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute(
                """INSERT OR IGNORE INTO email_scans (
                    scanned_at, folder, uid_key, sender_domain, subject_preview, analysis_id, allowlisted
                ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    _now_iso(),
                    folder[:100],
                    uid_key[:160],
                    sender_domain.strip().lower()[:120],
                    redact_sensitive_preview(subject, max_len=120),
                    analysis_id,
                    1 if allowlisted else 0,
                ),
            )
            return cur.rowcount > 0

    def get_scanned_uid_keys(self) -> set[str]:
        with self.db.connection() as conn:
            rows = conn.execute("SELECT uid_key FROM email_scans").fetchall()
        return {str(r["uid_key"]) for r in rows}
