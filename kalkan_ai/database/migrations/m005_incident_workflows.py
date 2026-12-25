"""Migration 005: Incident workflow tags and triage checklist tasks.

Security & data integrity invariants enforced at the SQLite schema level:
- Strictly additive DDL (zero changes to m001–m004 tables or existing user data).
- FOREIGN KEY references with ON DELETE CASCADE to incidents(id).
- UNIQUE(incident_id, tag) prevents duplicate tags per incident.
- CHECK(completed IN (0, 1)) enforces boolean integrity for triage checklist tasks.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_005: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS incident_tags (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        tag TEXT NOT NULL,
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        UNIQUE(incident_id, tag)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_tags_incident ON incident_tags(incident_id)",
    """CREATE TABLE IF NOT EXISTS incident_tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
        created_by TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_tasks_incident ON incident_tasks(incident_id)",
)


def apply_005(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create incident_tags and incident_tasks tables inside the caller's transaction."""
    for stmt in DDL_STATEMENTS_005:
        conn.execute(stmt)
    return {"workflow_tables_ensured": 2}


_CHECKSUM_005 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS_005) + "\npkg1_incident_workflows").encode("utf-8")
).hexdigest()

MIGRATION_005 = Migration(
    version=5,
    name="m005_incident_workflows",
    checksum=_CHECKSUM_005,
    apply=apply_005,
)

__all__ = ["DDL_STATEMENTS_005", "MIGRATION_005", "apply_005"]
