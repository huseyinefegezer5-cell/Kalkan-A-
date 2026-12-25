"""Migration 006: Threat Intelligence sources, offline feed imports/entries, and IOC enrichment cache.

Security & data integrity invariants enforced at the SQLite schema level:
- Strictly additive DDL (zero changes to m001–m005 tables or existing user data).
- Separates per-feed provenance history (`threat_feed_entries`, UNIQUE(feed_import_id, indicator_id))
  from per-source current external enrichment cache (`ioc_enrichments`, UNIQUE(indicator_id, source_key)).
- Zero API key columns in SQLite (external provider credentials belong strictly in OS keyring).
- External reputation sources (`virustotal`, `abuseipdb`) are seeded DISABLED (enabled=0) by default.
"""
from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_006: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS threat_sources (
        source_key TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK (source_type IN ('CVE_FEED', 'OFFLINE_FEED', 'EXTERNAL_REPUTATION')),
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        requires_api_key INTEGER NOT NULL DEFAULT 0 CHECK (requires_api_key IN (0, 1)),
        supported_ioc_types_json TEXT NOT NULL DEFAULT '[]',
        cache_ttl_hours INTEGER NOT NULL DEFAULT 24 CHECK (cache_ttl_hours >= 1),
        last_success_at TEXT NOT NULL DEFAULT '',
        last_error_at TEXT NOT NULL DEFAULT '',
        last_error_summary TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS threat_feed_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        feed_name TEXT NOT NULL,
        feed_format TEXT NOT NULL CHECK (feed_format IN ('CSV', 'STIX_2_1')),
        file_sha256 TEXT NOT NULL,
        record_count INTEGER NOT NULL DEFAULT 0,
        skipped_count INTEGER NOT NULL DEFAULT 0,
        imported_by TEXT NOT NULL DEFAULT 'desktop_user',
        imported_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_feed_imports_time ON threat_feed_imports(imported_at DESC)",
    """CREATE TABLE IF NOT EXISTS threat_feed_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        feed_import_id INTEGER NOT NULL REFERENCES threat_feed_imports(id) ON DELETE CASCADE,
        indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
        verdict TEXT NOT NULL CHECK (verdict IN ('MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN')),
        confidence REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
        summary TEXT NOT NULL DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        imported_at TEXT NOT NULL,
        UNIQUE(feed_import_id, indicator_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_feed_entries_indicator ON threat_feed_entries(indicator_id)",
    "CREATE INDEX IF NOT EXISTS idx_feed_entries_import ON threat_feed_entries(feed_import_id)",
    """CREATE TABLE IF NOT EXISTS ioc_enrichments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
        source_key TEXT NOT NULL REFERENCES threat_sources(source_key) ON DELETE CASCADE,
        verdict TEXT NOT NULL CHECK (verdict IN ('MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN')),
        confidence REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
        summary TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL DEFAULT '{}',
        queried_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        UNIQUE(indicator_id, source_key)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_ioc_enrich_indicator ON ioc_enrichments(indicator_id)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_enrich_source ON ioc_enrichments(source_key)",
    "CREATE INDEX IF NOT EXISTS idx_ioc_enrich_expires ON ioc_enrichments(expires_at)",
)

DEFAULT_THREAT_SOURCES_SEED: tuple[tuple[str, str, str, int, int, str, int], ...] = (
    ("nvd_api_2", "NVD API 2.0 (NIST)", "CVE_FEED", 1, 0, "[]", 24),
    ("cisa_kev", "CISA KEV Kataloğu", "CVE_FEED", 1, 0, "[]", 24),
    ("offline_feed", "Yerel Çevrimdışı Feed (CSV / STIX 2.1)", "OFFLINE_FEED", 1, 0, '["ip", "domain", "url", "sha256"]', 8760),
    ("virustotal", "VirusTotal API v3", "EXTERNAL_REPUTATION", 0, 1, '["ip", "domain", "url", "sha256"]', 24),
    ("abuseipdb", "AbuseIPDB API v2", "EXTERNAL_REPUTATION", 0, 1, '["ip"]', 24),
)


def apply_006(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create threat intelligence tables and seed default source registry inside the caller's transaction."""
    for stmt in DDL_STATEMENTS_006:
        conn.execute(stmt)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    seeded = 0
    for src_key, disp, src_type, enabled, req_key, ioc_types_json, ttl_h in DEFAULT_THREAT_SOURCES_SEED:
        cur = conn.execute(
            """INSERT INTO threat_sources (
                source_key, display_name, source_type, enabled, requires_api_key,
                supported_ioc_types_json, cache_ttl_hours, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_key) DO NOTHING""",
            (src_key, disp, src_type, enabled, req_key, ioc_types_json, ttl_h, now),
        )
        seeded += int(cur.rowcount)
    return {"threat_intel_tables_ensured": 4, "sources_seeded": seeded}


_CHECKSUM_006 = hashlib.sha256(
    ("\n;\n".join(DDL_STATEMENTS_006) + "\npkg2a_threat_intelligence_v1").encode("utf-8")
).hexdigest()

MIGRATION_006 = Migration(
    version=6,
    name="m006_threat_intelligence",
    checksum=_CHECKSUM_006,
    apply=apply_006,
)

__all__ = ["DDL_STATEMENTS_006", "DEFAULT_THREAT_SOURCES_SEED", "MIGRATION_006", "apply_006"]
