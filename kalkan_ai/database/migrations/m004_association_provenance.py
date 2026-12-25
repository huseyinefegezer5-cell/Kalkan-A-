"""Migration 004: Preserve immutable `initial_origin` provenance on association tables.

Purely additive upgrade over Migration 003 (never modifies `m003_evidence_associations.py`):
- Adds `initial_origin TEXT NOT NULL DEFAULT ''` to `incident_ioc_links` and `incident_cve_links`.
- Backfills existing rows with their current `origin` value without altering any existing link state.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

_TABLES_004: tuple[str, ...] = ("incident_ioc_links", "incident_cve_links")


def _ensure_initial_origin(conn: sqlite3.Connection, table_name: str) -> int:
    columns = {
        str(row[1]).lower()
        for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    if "initial_origin" not in columns:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN initial_origin TEXT NOT NULL DEFAULT ''")
    cur = conn.execute(
        f"UPDATE {table_name} SET initial_origin = origin WHERE initial_origin = ''"
    )
    return int(cur.rowcount)


def apply_004(conn: sqlite3.Connection) -> dict[str, Any]:
    """Add `initial_origin` column and backfill existing rows idempotently."""
    backfilled: dict[str, int] = {}
    for table in _TABLES_004:
        backfilled[table] = _ensure_initial_origin(conn, table)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_inc_ioc_initial_origin ON incident_ioc_links(initial_origin)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_inc_cve_initial_origin ON incident_cve_links(initial_origin)")
    return {"backfilled_rows": backfilled}


_CHECKSUM_004 = hashlib.sha256(
    b"m004_association_provenance:incident_ioc_links:incident_cve_links:initial_origin_v1"
).hexdigest()

MIGRATION_004 = Migration(
    version=4,
    name="m004_association_provenance",
    checksum=_CHECKSUM_004,
    apply=apply_004,
)

__all__ = ["MIGRATION_004", "apply_004"]
