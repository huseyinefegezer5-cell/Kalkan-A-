"""Repository for persistent application settings."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.database.connection import DatabaseManager


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SettingsRepository:
    """Parameterized key-value JSON settings store."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def set(self, key: str, value: Any) -> None:
        clean_key = key.strip()
        if not clean_key:
            raise ValueError("Ayar anahtarı boş olamaz.")
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at""",
                (clean_key, json.dumps(value, ensure_ascii=False), _now_iso()),
            )

    def get(self, key: str, default: Any = None) -> Any:
        with self.db.connection() as conn:
            row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except (json.JSONDecodeError, TypeError, ValueError):
            return default

    def delete(self, key: str) -> bool:
        with self.db.connection() as conn:
            cur = conn.execute("DELETE FROM settings WHERE key = ?", (key,))
            return cur.rowcount > 0
