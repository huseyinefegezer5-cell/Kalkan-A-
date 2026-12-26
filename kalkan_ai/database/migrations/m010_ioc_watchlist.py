"""Migration 010: Live IOC Watchlist table and indexes (PAKET 5C).

Security & data integrity invariants:
- Strictly additive DDL (zero destructive changes to m001–m009 tables).
- 100% idempotent (`CREATE TABLE/INDEX IF NOT EXISTS`).
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_010: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS ioc_watchlist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc_type TEXT NOT NULL,
        value_norm TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'HIGH',
        enabled INTEGER NOT NULL DEFAULT 1,
        match_count INTEGER NOT NULL DEFAULT 0,
        last_matched_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(ioc_type, value_norm)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_watchlist_enabled ON ioc_watchlist(enabled)",
    "CREATE INDEX IF NOT EXISTS idx_watchlist_type_val ON ioc_watchlist(ioc_type, value_norm)",
)


def apply_010(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create ioc_watchlist table and indexes idempotently."""
    for stmt in DDL_STATEMENTS_010:
        conn.execute(stmt)
    return {"watchlist_tables_ensured": 1}


_CHECKSUM_010 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS_010) + "\npkg5c_ioc_watchlist_v1").encode("utf-8")
).hexdigest()

MIGRATION_010 = Migration(
    version=10,
    name="m010_ioc_watchlist",
    checksum=_CHECKSUM_010,
    apply=apply_010,
)

__all__ = ["DDL_STATEMENTS_010", "MIGRATION_010", "apply_010"]
