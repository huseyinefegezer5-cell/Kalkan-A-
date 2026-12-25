"""Repository for read-only Windows software inventory snapshots."""
from __future__ import annotations

from kalkan_ai.core.schemas import InventoryItem
from kalkan_ai.database.connection import DatabaseManager


class InventoryRepository:
    """Parameterized persistence for system_inventory snapshots."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def save_snapshot(self, items: list[InventoryItem]) -> int:
        if not items:
            return 0
        with self.db.connection() as conn:
            conn.executemany(
                """INSERT INTO system_inventory (snapshot_id, captured_at, software_name, version, publisher, source)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                [
                    (it.snapshot_id, it.captured_at, it.software_name, it.version, it.publisher, it.source)
                    for it in items
                ],
            )
        return len(items)

    def get_latest_snapshot(self) -> list[InventoryItem]:
        with self.db.connection() as conn:
            latest = conn.execute(
                "SELECT snapshot_id FROM system_inventory ORDER BY captured_at DESC, id DESC LIMIT 1"
            ).fetchone()
            if not latest:
                return []
            rows = conn.execute(
                "SELECT * FROM system_inventory WHERE snapshot_id = ? ORDER BY software_name ASC",
                (str(latest["snapshot_id"]),),
            ).fetchall()
        return [
            InventoryItem(
                id=int(r["id"]),
                snapshot_id=str(r["snapshot_id"]),
                captured_at=str(r["captured_at"]),
                software_name=str(r["software_name"]),
                version=str(r["version"]),
                publisher=str(r["publisher"]),
                source=str(r["source"]),
            )
            for r in rows
        ]
