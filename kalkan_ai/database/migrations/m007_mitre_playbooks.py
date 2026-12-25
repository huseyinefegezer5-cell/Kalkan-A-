"""Migration 007: Persistent SOC Playbook checklist progress per incident and MITRE technique (PAKET 3H).

Security & data integrity invariants enforced at the SQLite schema level:
- Strictly additive DDL (zero modifications to m001–m006 tables or existing user data).
- 100% idempotent (`CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`).
- FOREIGN KEY references with `ON DELETE CASCADE` to `incidents(id)`.
- Composite `PRIMARY KEY (incident_id, technique_id, step_id)` prevents duplicate step entries.
- `CHECK (completed IN (0, 1))` enforces boolean integrity.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_007: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS incident_playbook_progress (
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        technique_id TEXT NOT NULL,
        step_id TEXT NOT NULL,
        completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
        updated_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, technique_id, step_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_playbook_prog_incident ON incident_playbook_progress(incident_id)",
)


def apply_007(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create incident_playbook_progress table inside the caller's transaction."""
    for stmt in DDL_STATEMENTS_007:
        conn.execute(stmt)
    return {"playbook_tables_ensured": 1}


_CHECKSUM_007 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS_007) + "\npkg3h_mitre_playbooks_v1").encode("utf-8")
).hexdigest()

MIGRATION_007 = Migration(
    version=7,
    name="m007_mitre_playbooks",
    checksum=_CHECKSUM_007,
    apply=apply_007,
)

__all__ = ["DDL_STATEMENTS_007", "MIGRATION_007", "apply_007"]
