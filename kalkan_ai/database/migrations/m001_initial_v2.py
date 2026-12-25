"""Migration 001: Create Kalkan AI v2 10-table schema and preserve existing allowlist safely."""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS analyses (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_label TEXT NOT NULL DEFAULT '',
        content_sha256 TEXT NOT NULL DEFAULT '',
        redacted_preview TEXT NOT NULL DEFAULT '',
        risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
        risk_level TEXT NOT NULL DEFAULT 'SAFE',
        legacy_status TEXT NOT NULL DEFAULT 'GUVENLI',
        analysis_method TEXT NOT NULL DEFAULT '',
        findings_json TEXT NOT NULL DEFAULT '{}',
        legacy_id INTEGER UNIQUE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_analyses_sha256 ON analyses(content_sha256)",
    "CREATE INDEX IF NOT EXISTS idx_analyses_risk_level ON analyses(risk_level)",
    """CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        analysis_id TEXT REFERENCES analyses(id) ON DELETE SET NULL,
        source TEXT NOT NULL,
        risk_level TEXT NOT NULL DEFAULT 'MEDIUM',
        risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
        status TEXT NOT NULL DEFAULT 'NEW',
        summary TEXT NOT NULL DEFAULT '',
        analyst_notes TEXT NOT NULL DEFAULT '',
        related_ids_json TEXT NOT NULL DEFAULT '[]',
        legacy_alert_id INTEGER UNIQUE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_risk_level ON incidents(risk_level)",
    """CREATE TABLE IF NOT EXISTS indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc_type TEXT NOT NULL,
        value_norm TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        seen_count INTEGER NOT NULL DEFAULT 1,
        max_risk_level TEXT NOT NULL DEFAULT 'LOW',
        UNIQUE(ioc_type, value_norm)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_indicators_type_value ON indicators(ioc_type, value_norm)",
    "CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen)",
    """CREATE TABLE IF NOT EXISTS indicator_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
        analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
        incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
        observed_at TEXT NOT NULL,
        context_json TEXT NOT NULL DEFAULT '{}'
    )""",
    "CREATE INDEX IF NOT EXISTS idx_obs_indicator ON indicator_observations(indicator_id)",
    "CREATE INDEX IF NOT EXISTS idx_obs_analysis ON indicator_observations(analysis_id)",
    "CREATE INDEX IF NOT EXISTS idx_obs_incident ON indicator_observations(incident_id)",
    """CREATE TABLE IF NOT EXISTS cve_records (
        cve_id TEXT PRIMARY KEY,
        published TEXT NOT NULL DEFAULT '',
        modified TEXT NOT NULL DEFAULT '',
        cvss_score REAL,
        cvss_severity TEXT NOT NULL DEFAULT '',
        cvss_version TEXT NOT NULL DEFAULT '',
        kev_listed INTEGER NOT NULL DEFAULT 0,
        kev_due_date TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        affected_cpes_json TEXT NOT NULL DEFAULT '[]',
        turkish_summary_json TEXT,
        cached_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_cve_kev ON cve_records(kev_listed)",
    "CREATE INDEX IF NOT EXISTS idx_cve_published ON cve_records(published)",
    "CREATE INDEX IF NOT EXISTS idx_cve_cached_at ON cve_records(cached_at)",
    """CREATE TABLE IF NOT EXISTS system_inventory (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        snapshot_id TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        software_name TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '',
        publisher TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'registry'
    )""",
    "CREATE INDEX IF NOT EXISTS idx_inventory_snapshot ON system_inventory(snapshot_id)",
    "CREATE INDEX IF NOT EXISTS idx_inventory_name ON system_inventory(software_name)",
    """CREATE TABLE IF NOT EXISTS email_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scanned_at TEXT NOT NULL,
        folder TEXT NOT NULL,
        uid_key TEXT NOT NULL UNIQUE,
        sender_domain TEXT NOT NULL DEFAULT '',
        subject_preview TEXT NOT NULL DEFAULT '',
        analysis_id TEXT REFERENCES analyses(id) ON DELETE SET NULL,
        allowlisted INTEGER NOT NULL DEFAULT 0
    )""",
    "CREATE INDEX IF NOT EXISTS idx_email_scans_uid ON email_scans(uid_key)",
    "CREATE INDEX IF NOT EXISTS idx_email_scans_date ON email_scans(scanned_at)",
    """CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'system',
        action TEXT NOT NULL,
        target_type TEXT NOT NULL DEFAULT '',
        target_id TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}'
    )""",
    "CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_logs(target_type, target_id)",
    """CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""",
)


def _ensure_allowlist_table_safely(conn: sqlite3.Connection) -> dict[str, Any]:
    """Inspect existing allowlist schema to avoid collisions and preserve all existing rows."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'allowlist'"
    ).fetchone()
    if not exists:
        conn.execute(
            """CREATE TABLE allowlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_allowlist_entry ON allowlist(entry)")
        return {"allowlist_status": "created", "preserved_rows": 0}

    columns = {str(row[1]).lower() for row in conn.execute("PRAGMA table_info(allowlist)").fetchall()}
    if "entry" not in columns:
        raise DatabaseMigrationError(
            f"Mevcut allowlist tablosu beklenen 'entry' sütununu içermiyor: sütunlar={sorted(columns)}"
        )
    before_count = int(conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0])
    if "created_at" not in columns:
        conn.execute("ALTER TABLE allowlist ADD COLUMN created_at TEXT NOT NULL DEFAULT ''")
    # Ensure case-insensitive/exact lookup index exists without altering or deleting existing rows.
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_allowlist_entry ON allowlist(entry)")
    after_count = int(conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0])
    if after_count != before_count:
        raise DatabaseMigrationError(
            f"allowlist koruma kontrolü başarısız: önce={before_count}, sonra={after_count}"
        )
    return {"allowlist_status": "preserved", "preserved_rows": after_count}


def apply_001(conn: sqlite3.Connection) -> dict[str, Any]:
    """Apply all v2 DDL statements individually (never executescript) inside caller's transaction."""
    for stmt in DDL_STATEMENTS:
        conn.execute(stmt)
    allowlist_info = _ensure_allowlist_table_safely(conn)
    return {"tables_ensured": 10, **allowlist_info}


_CHECKSUM_001 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS) + "\nallowlist_v2_safe_preserve").encode("utf-8")
).hexdigest()

MIGRATION_001 = Migration(
    version=1,
    name="m001_initial_v2_schema",
    checksum=_CHECKSUM_001,
    apply=apply_001,
)
