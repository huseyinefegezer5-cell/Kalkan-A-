"""Parameterized SQLite repository for Live IOC Watchlist entries (PAKET 5C)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.m010_ioc_watchlist import apply_010


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class WatchlistRepository:
    """Strictly parameterized CRUD and match tracking for `ioc_watchlist`."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def _table_exists(self, conn) -> bool:
        return (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ioc_watchlist'"
            ).fetchone()
            is not None
        )

    def _ensure_table(self, conn) -> None:
        if not self._table_exists(conn):
            apply_010(conn)

    def add_or_update(
        self,
        *,
        ioc_type: str,
        value_norm: str,
        label: str = "",
        note: str = "",
        severity: str = "HIGH",
        enabled: bool = True,
    ) -> dict[str, Any]:
        now = _now_iso()
        with self.db.transaction() as conn:
            self._ensure_table(conn)
            existing = conn.execute(
                "SELECT id FROM ioc_watchlist WHERE ioc_type = ? AND value_norm = ?",
                (ioc_type, value_norm),
            ).fetchone()
            if existing is not None:
                eid = int(existing["id"])
                conn.execute(
                    """UPDATE ioc_watchlist
                       SET label = ?, note = ?, severity = ?, enabled = ?, updated_at = ?
                       WHERE id = ?""",
                    (label, note, severity, 1 if enabled else 0, now, eid),
                )
            else:
                cur = conn.execute(
                    """INSERT INTO ioc_watchlist (
                           ioc_type, value_norm, label, note, severity, enabled,
                           match_count, last_matched_at, created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, 0, '', ?, ?)""",
                    (ioc_type, value_norm, label, note, severity, 1 if enabled else 0, now, now),
                )
                eid = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM ioc_watchlist WHERE id = ?", (eid,)).fetchone()
        return self._row_to_dict(row)

    def get(self, entry_id: int) -> dict[str, Any] | None:
        with self.db.connection() as conn:
            if not self._table_exists(conn):
                return None
            row = conn.execute("SELECT * FROM ioc_watchlist WHERE id = ?", (int(entry_id),)).fetchone()
        return self._row_to_dict(row) if row else None

    def list_entries(self, *, enabled_only: bool = False, limit: int = 500) -> list[dict[str, Any]]:
        bounded = max(1, min(2000, int(limit)))
        with self.db.connection() as conn:
            if not self._table_exists(conn):
                return []
            if enabled_only:
                rows = conn.execute(
                    "SELECT * FROM ioc_watchlist WHERE enabled = 1 ORDER BY updated_at DESC, id DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ioc_watchlist ORDER BY updated_at DESC, id DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def set_enabled(self, entry_id: int, enabled: bool) -> dict[str, Any] | None:
        now = _now_iso()
        with self.db.transaction() as conn:
            self._ensure_table(conn)
            cur = conn.execute(
                "UPDATE ioc_watchlist SET enabled = ?, updated_at = ? WHERE id = ?",
                (1 if enabled else 0, now, int(entry_id)),
            )
            if cur.rowcount <= 0:
                return None
            row = conn.execute("SELECT * FROM ioc_watchlist WHERE id = ?", (int(entry_id),)).fetchone()
        return self._row_to_dict(row) if row else None

    def delete_entry(self, entry_id: int) -> bool:
        with self.db.transaction() as conn:
            self._ensure_table(conn)
            cur = conn.execute("DELETE FROM ioc_watchlist WHERE id = ?", (int(entry_id),))
            return cur.rowcount > 0

    def find_active_by_values(self, pairs: list[tuple[str, str]]) -> list[dict[str, Any]]:
        """Look up enabled watchlist entries matching any normalized `(ioc_type, value_norm)` pair."""
        if not pairs:
            return []
        clean_pairs = list(dict.fromkeys((str(t).strip().lower(), str(v).strip()) for t, v in pairs if t and v))
        if not clean_pairs:
            return []
        matched: list[dict[str, Any]] = []
        with self.db.connection() as conn:
            if not self._table_exists(conn):
                return []
            for ioc_type, value_norm in clean_pairs[:200]:
                row = conn.execute(
                    "SELECT * FROM ioc_watchlist WHERE enabled = 1 AND ioc_type = ? AND value_norm = ?",
                    (ioc_type, value_norm),
                ).fetchone()
                if row is not None:
                    matched.append(self._row_to_dict(row))
        return matched

    def record_match(self, entry_id: int) -> dict[str, Any] | None:
        now = _now_iso()
        with self.db.transaction() as conn:
            self._ensure_table(conn)
            cur = conn.execute(
                """UPDATE ioc_watchlist
                   SET match_count = match_count + 1, last_matched_at = ?, updated_at = ?
                   WHERE id = ?""",
                (now, now, int(entry_id)),
            )
            if cur.rowcount <= 0:
                return None
            row = conn.execute("SELECT * FROM ioc_watchlist WHERE id = ?", (int(entry_id),)).fetchone()
        return self._row_to_dict(row) if row else None

    @staticmethod
    def _row_to_dict(row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "ioc_type": str(row["ioc_type"]),
            "value_norm": str(row["value_norm"]),
            "label": str(row["label"]),
            "note": str(row["note"]),
            "severity": str(row["severity"]),
            "enabled": bool(row["enabled"]),
            "match_count": int(row["match_count"]),
            "last_matched_at": str(row["last_matched_at"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }


__all__ = ["WatchlistRepository"]
