"""Migration 009: SQLite FTS5 + metadata tables for Local RAG Index (PAKET 4E / P1-01).

Security & data integrity invariants:
- Strictly additive DDL (zero destructive changes to m001–m008 tables).
- 100% idempotent (`CREATE TABLE/INDEX/VIRTUAL TABLE IF NOT EXISTS`).
- Graceful degrade when SQLite FTS5 extension is unavailable in the host runtime.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any

from kalkan_ai.database.migrations.runner import Migration

DDL_STATEMENTS_009: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS rag_documents (
        doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_type TEXT NOT NULL,
        source_id TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        snippet TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(source_type, source_id)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_rag_docs_type ON rag_documents(source_type)",
    "CREATE INDEX IF NOT EXISTS idx_rag_docs_source ON rag_documents(source_type, source_id)",
)

FTS5_DDL_009 = """CREATE VIRTUAL TABLE IF NOT EXISTS rag_documents_fts USING fts5(
    source_type UNINDEXED,
    source_id UNINDEXED,
    title,
    body,
    tokenize='unicode61 remove_diacritics 2'
)"""


def apply_009(conn: sqlite3.Connection) -> dict[str, Any]:
    """Create rag_documents metadata table and optional FTS5 virtual table idempotently."""
    for stmt in DDL_STATEMENTS_009:
        conn.execute(stmt)

    fts5_enabled = False
    try:
        conn.execute(FTS5_DDL_009)
        fts5_enabled = True
    except sqlite3.OperationalError:
        fts5_enabled = False

    return {
        "rag_tables_ensured": 1,
        "fts5_enabled": fts5_enabled,
    }


_CHECKSUM_009 = hashlib.sha256(
    (
        "\n;\n".join(DDL_STATEMENTS_009)
        + "\n;\n"
        + FTS5_DDL_009
        + "\npkg4e_local_rag_fts5_v1"
    ).encode("utf-8")
).hexdigest()

MIGRATION_009 = Migration(
    version=9,
    name="m009_local_rag_fts5",
    checksum=_CHECKSUM_009,
    apply=apply_009,
)

__all__ = ["DDL_STATEMENTS_009", "FTS5_DDL_009", "MIGRATION_009", "apply_009"]
