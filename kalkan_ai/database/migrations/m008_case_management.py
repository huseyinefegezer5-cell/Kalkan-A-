"""Migration 008: SOC Case Management metadata, structured incident notes, and case audit log (PAKET 4F).

Security & data integrity invariants enforced at the SQLite schema level:
- Strictly additive DDL (zero destructive changes to m001–m007 tables or existing user data).
- 100% idempotent (`PRAGMA table_info` check before `ALTER TABLE`, `CREATE TABLE/INDEX IF NOT EXISTS`).
- FOREIGN KEY references with `ON DELETE CASCADE` to `incidents(id)`.
- Existing incidents are safely backfilled with normalized `case_status` and `case_priority`.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

_INCIDENT_CASE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("case_status", "TEXT NOT NULL DEFAULT 'open'"),
    ("case_priority", "TEXT NOT NULL DEFAULT 'medium'"),
    ("case_tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("case_updated_at", "TEXT NOT NULL DEFAULT ''"),
)

DDL_STATEMENTS_008: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_incidents_case_status ON incidents(case_status)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_case_priority ON incidents(case_priority)",
    """CREATE TABLE IF NOT EXISTS incident_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        author TEXT NOT NULL DEFAULT 'analyst',
        body TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_incident_notes_incident ON incident_notes(incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_incident_notes_created ON incident_notes(created_at)",
    """CREATE TABLE IF NOT EXISTS case_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        actor TEXT NOT NULL DEFAULT 'analyst',
        field_name TEXT NOT NULL,
        old_value TEXT NOT NULL DEFAULT '',
        new_value TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_case_audit_incident ON case_audit_log(incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_case_audit_created ON case_audit_log(created_at)",
)


def apply_008(conn: sqlite3.Connection) -> dict[str, Any]:
    """Add case management columns to incidents and create incident_notes & case_audit_log tables."""
    existing_cols = {
        str(row[1]).lower()
        for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
    }
    added_cols = 0
    for col_name, col_def in _INCIDENT_CASE_COLUMNS:
        if col_name.lower() not in existing_cols:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}")
            added_cols += 1

    # Backfill existing incidents safely only where case_updated_at is empty.
    conn.execute(
        """UPDATE incidents
           SET case_status = CASE UPPER(status)
                   WHEN 'NEW' THEN 'open'
                   WHEN 'INVESTIGATING' THEN 'investigating'
                   WHEN 'RESOLVED' THEN 'closed'
                   WHEN 'FALSE_POSITIVE' THEN 'false_positive'
                   ELSE 'open'
               END,
               case_priority = CASE UPPER(risk_level)
                   WHEN 'CRITICAL' THEN 'critical'
                   WHEN 'HIGH' THEN 'high'
                   WHEN 'MEDIUM' THEN 'medium'
                   ELSE 'low'
               END,
               case_updated_at = COALESCE(NULLIF(updated_at, ''), created_at)
           WHERE case_updated_at = ''"""
    )

    for stmt in DDL_STATEMENTS_008:
        conn.execute(stmt)

    return {
        "case_columns_added": added_cols,
        "case_tables_ensured": 2,
    }


_CHECKSUM_008 = hashlib.sha256(
    (
        "\n;\n".join(f"{c}:{d}" for c, d in _INCIDENT_CASE_COLUMNS)
        + "\n;\n"
        + "\n;\n".join(DDL_STATEMENTS_008)
        + "\npkg4f_case_management_v1"
    ).encode("utf-8")
).hexdigest()

MIGRATION_008 = Migration(
    version=8,
    name="m008_case_management",
    checksum=_CHECKSUM_008,
    apply=apply_008,
)

__all__ = ["DDL_STATEMENTS_008", "MIGRATION_008", "apply_008"]
