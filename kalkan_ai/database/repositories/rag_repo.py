"""Repository for SQLite FTS5 + metadata storage backing LocalRagIndex (PAKET 4E / P1-01).

All schema provisioning is delegated strictly to `m009_local_rag_fts5.apply_009` in the database
layer so `kalkan_ai/services/` contains zero schema DDL statements.
"""
from __future__ import annotations

import sqlite3
from typing import Any, Sequence

from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.m009_local_rag_fts5 import apply_009


class RagRepository:
    """Parameterized CRUD and search queries for `rag_documents` and `rag_documents_fts`."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def ensure_schema(self, *, force_like_fallback: bool = False) -> bool:
        """Ensure RAG tables exist via migration 009 and report whether FTS5 is active."""
        with self.db.connection() as conn:
            has_docs = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rag_documents'"
            ).fetchone()
            has_fts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rag_documents_fts'"
            ).fetchone()
            if not has_docs or (not force_like_fallback and not has_fts):
                result = apply_009(conn)
                if force_like_fallback:
                    return False
                return bool(result.get("fts5_enabled", False))
            if force_like_fallback:
                return False
            return has_fts is not None

    def upsert_document(
        self,
        *,
        source_type: str,
        source_id: str,
        title: str,
        body: str,
        snippet: str,
        updated_at: str,
        fts5_enabled: bool,
    ) -> int:
        """Insert or update a single RAG document and keep FTS5 synchronized."""
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT doc_id FROM rag_documents WHERE source_type = ? AND source_id = ?",
                (source_type, source_id),
            ).fetchone()
            if existing is not None:
                doc_id = int(existing["doc_id"])
                conn.execute(
                    """UPDATE rag_documents
                       SET title = ?, body = ?, snippet = ?, updated_at = ?
                       WHERE doc_id = ?""",
                    (title, body, snippet, updated_at, doc_id),
                )
                if fts5_enabled:
                    conn.execute("DELETE FROM rag_documents_fts WHERE rowid = ?", (doc_id,))
                    conn.execute(
                        """INSERT INTO rag_documents_fts (rowid, source_type, source_id, title, body)
                           VALUES (?, ?, ?, ?, ?)""",
                        (doc_id, source_type, source_id, title, body),
                    )
                return doc_id

            cur = conn.execute(
                """INSERT INTO rag_documents (source_type, source_id, title, body, snippet, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (source_type, source_id, title, body, snippet, updated_at),
            )
            doc_id = int(cur.lastrowid)
            if fts5_enabled:
                conn.execute(
                    """INSERT INTO rag_documents_fts (rowid, source_type, source_id, title, body)
                       VALUES (?, ?, ?, ?, ?)""",
                    (doc_id, source_type, source_id, title, body),
                )
            return doc_id

    def replace_all_documents(
        self,
        docs: Sequence[dict[str, str]],
        *,
        fts5_enabled: bool,
    ) -> int:
        """Atomically clear and bulk-insert all RAG documents (avoids per-row SELECT during rebuild)."""
        inserted = 0
        seen: set[tuple[str, str]] = set()
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM rag_documents")
            if fts5_enabled:
                conn.execute("DELETE FROM rag_documents_fts")
            for doc in docs:
                key = (doc["source_type"], doc["source_id"])
                if key in seen:
                    continue
                seen.add(key)
                cur = conn.execute(
                    """INSERT INTO rag_documents (source_type, source_id, title, body, snippet, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        doc["source_type"],
                        doc["source_id"],
                        doc["title"],
                        doc["body"],
                        doc["snippet"],
                        doc["updated_at"],
                    ),
                )
                doc_id = int(cur.lastrowid)
                if fts5_enabled:
                    conn.execute(
                        """INSERT INTO rag_documents_fts (rowid, source_type, source_id, title, body)
                           VALUES (?, ?, ?, ?, ?)""",
                        (doc_id, doc["source_type"], doc["source_id"], doc["title"], doc["body"]),
                    )
                inserted += 1
        return inserted

    def delete_document(self, source_type: str, source_id: str, *, fts5_enabled: bool) -> bool:
        """Delete a single indexed document from rag_documents and FTS5."""
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT doc_id FROM rag_documents WHERE source_type = ? AND source_id = ?",
                (source_type, source_id),
            ).fetchone()
            if not row:
                return False
            doc_id = int(row["doc_id"])
            conn.execute("DELETE FROM rag_documents WHERE doc_id = ?", (doc_id,))
            if fts5_enabled:
                conn.execute("DELETE FROM rag_documents_fts WHERE rowid = ?", (doc_id,))
            return True

    def clear_all(self, *, fts5_enabled: bool = True) -> int:
        """Delete all indexed documents from rag_documents and optional rag_documents_fts."""
        with self.db.transaction() as conn:
            removed = int(conn.execute("DELETE FROM rag_documents").rowcount)
            if fts5_enabled:
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rag_documents_fts'"
                ).fetchone()
                if exists:
                    conn.execute("DELETE FROM rag_documents_fts")
        return removed

    def get_counts_by_type(self) -> dict[str, int]:
        """Return indexed document counts grouped by source_type."""
        counts: dict[str, int] = {}
        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rag_documents'"
            ).fetchone()
            if not exists:
                return counts
            rows = conn.execute(
                "SELECT source_type, COUNT(*) AS cnt FROM rag_documents GROUP BY source_type"
            ).fetchall()
        for r in rows:
            counts[str(r["source_type"]).lower()] = int(r["cnt"])
        return counts

    def search_fts5(
        self,
        fts_expr: str,
        *,
        top_k: int,
        types_filter: Sequence[str] = (),
    ) -> list[dict[str, Any]]:
        """Run BM25-ranked FTS5 query with explicit weights for (source_type, source_id, title, body).

        Columns 0 and 1 are UNINDEXED (`0.0, 0.0`); `title` gets weight `2.0` and `body` gets `1.0`.
        """
        type_clause = ""
        params: list[Any] = [fts_expr]
        if types_filter:
            placeholders = ",".join("?" for _ in types_filter)
            type_clause = f"AND d.source_type IN ({placeholders})"
            params.extend(types_filter)
        params.append(top_k)

        sql = f"""
            SELECT
                d.source_type,
                d.source_id,
                d.title,
                d.snippet,
                d.updated_at,
                bm25(rag_documents_fts, 0.0, 0.0, 2.0, 1.0) AS rank_score
            FROM rag_documents_fts
            JOIN rag_documents d ON d.doc_id = rag_documents_fts.rowid
            WHERE rag_documents_fts MATCH ?
            {type_clause}
            ORDER BY rank_score ASC, d.updated_at DESC, d.doc_id DESC
            LIMIT ?
        """
        with self.db.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def fetch_candidates_for_like_fallback(
        self,
        *,
        tokens: Sequence[str],
        types_filter: Sequence[str] = (),
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Fetch bounded, deterministically ordered candidate rows for LIKE/Turkish-folded fallback.

        Catches `sqlite3.OperationalError` defensively so overly complex patterns never crash callers.
        Uses deterministic recency ordering (`ORDER BY updated_at DESC, doc_id DESC`) so Python-side
        Turkish case-folding (`İ`/`ı`/`ş`/`ğ`/`ö`/`ü`/`ç`) matches accurately in both directions.
        """
        bounded = max(1, min(1000, int(limit)))
        params: list[Any] = []
        where_parts: list[str] = []
        if types_filter:
            placeholders = ",".join("?" for _ in types_filter)
            where_parts.append(f"source_type IN ({placeholders})")
            params.extend(types_filter)

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
        sql = (
            f"SELECT source_type, source_id, title, body, snippet, updated_at "
            f"FROM rag_documents {where_sql} "
            f"ORDER BY updated_at DESC, doc_id DESC LIMIT ?"
        )
        params.append(bounded)
        try:
            with self.db.connection() as conn:
                rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []


__all__ = ["RagRepository"]
