"""Migration 003: Evidence-backed IOC <-> Incident and Incident <-> CVE association tables.

Security & data integrity invariants enforced at the SQLite schema level:
- Strict FOREIGN KEY references with ON DELETE CASCADE to incidents, indicators, and cve_records.
- UNIQUE constraints preventing duplicate (incident, indicator, relation_type) and (incident, cve, relation_type) links.
- CHECK constraints preventing LLM_SUGGESTED links from ever being stored as APPROVED or EVIDENCE_ONLY.
- Purely additive DDL (zero destructive changes to existing v2 tables or user records).
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_003: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS incident_ioc_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
        relation_type TEXT NOT NULL DEFAULT 'IOC_OBSERVED',
        origin TEXT NOT NULL CHECK (origin IN ('AUTO_DETECTED', 'ANALYST_APPROVED', 'LLM_SUGGESTED')),
        approval_status TEXT NOT NULL CHECK (
            (origin = 'LLM_SUGGESTED' AND approval_status IN ('PENDING_REVIEW', 'REJECTED'))
            OR (origin = 'AUTO_DETECTED' AND approval_status IN ('EVIDENCE_ONLY', 'APPROVED', 'REJECTED'))
            OR (origin = 'ANALYST_APPROVED' AND approval_status IN ('APPROVED', 'REJECTED'))
        ),
        evidence_summary TEXT NOT NULL DEFAULT '',
        evidence_source TEXT NOT NULL DEFAULT '',
        evidence_sha256 TEXT NOT NULL DEFAULT '',
        confidence REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '',
        approved_at TEXT NOT NULL DEFAULT '',
        UNIQUE(incident_id, indicator_id, relation_type)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_ioc_incident ON incident_ioc_links(incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_inc_ioc_indicator ON incident_ioc_links(indicator_id)",
    "CREATE INDEX IF NOT EXISTS idx_inc_ioc_origin_status ON incident_ioc_links(origin, approval_status)",
    """CREATE TABLE IF NOT EXISTS incident_cve_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        cve_id TEXT NOT NULL REFERENCES cve_records(cve_id) ON DELETE CASCADE,
        relation_type TEXT NOT NULL DEFAULT 'CVE_TEXT_MENTION',
        origin TEXT NOT NULL CHECK (origin IN ('AUTO_DETECTED', 'ANALYST_APPROVED', 'LLM_SUGGESTED')),
        approval_status TEXT NOT NULL CHECK (
            (origin = 'LLM_SUGGESTED' AND approval_status IN ('PENDING_REVIEW', 'REJECTED'))
            OR (origin = 'AUTO_DETECTED' AND approval_status IN ('EVIDENCE_ONLY', 'APPROVED', 'REJECTED'))
            OR (origin = 'ANALYST_APPROVED' AND approval_status IN ('APPROVED', 'REJECTED'))
        ),
        evidence_summary TEXT NOT NULL DEFAULT '',
        evidence_source TEXT NOT NULL DEFAULT '',
        evidence_sha256 TEXT NOT NULL DEFAULT '',
        confidence REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '',
        approved_at TEXT NOT NULL DEFAULT '',
        UNIQUE(incident_id, cve_id, relation_type)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inc_cve_incident ON incident_cve_links(incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_inc_cve_cve ON incident_cve_links(cve_id)",
    "CREATE INDEX IF NOT EXISTS idx_inc_cve_origin_status ON incident_cve_links(origin, approval_status)",
)


def apply_003(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create evidence-backed association tables individually inside the caller's transaction."""
    for stmt in DDL_STATEMENTS_003:
        conn.execute(stmt)
    return {"association_tables_ensured": 2}


_CHECKSUM_003 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS_003) + "\nphase14_1_evidence_associations").encode("utf-8")
).hexdigest()

MIGRATION_003 = Migration(
    version=3,
    name="m003_evidence_associations",
    checksum=_CHECKSUM_003,
    apply=apply_003,
)

__all__ = ["DDL_STATEMENTS_003", "MIGRATION_003", "apply_003"]
