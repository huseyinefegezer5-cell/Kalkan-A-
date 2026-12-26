"""Zero-dependency SQLite FTS5 + BM25 Local RAG Index Service (PAKET 4E).

Security & Reliability Invariants:
- Python stdlib (`sqlite3`) ONLY — zero external vector DB / embedding dependencies.
- Zero schema DDL in the service layer (all schema definitions live in `m009_local_rag_fts5.py` + `RagRepository`).
- Demo Mode isolation: binds strictly to the provided `DatabaseManager` (live or temporary demo DB).
- Safe FTS5 query sanitizer: bounds query/token length and neutralizes all FTS5 syntax operators
  (`"`, `*`, `NEAR`, `:`, `-`, `(`, `)`) so malformed or oversized queries NEVER raise `sqlite3.OperationalError`.
- Deterministic Turkish-aware fallback when SQLite FTS5 is unavailable in the runtime environment.
- Prompt-injection boundary: formats Top-K context strictly inside `<UNTRUSTED_LOCAL_CONTEXT>` delimiters
  with hard character cap (`DEFAULT_MAX_RAG_CONTEXT_CHARS = 3000`) and BiDi/invisible-char stripping.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Sequence

from kalkan_ai.core.sanitization import redact_sensitive_preview, redact_sensitive_text
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.rag_repo import RagRepository
from kalkan_ai.engines.mitre_mapper import MitrePlaybookMapper
from kalkan_ai.engines.prompt_injection import escape_untrusted_tags
from kalkan_ai.engines.prompt_rag_shield import (
    MAX_RAG_CHUNK_CHARS,
    escape_envelope_tags,
    mask_for_local_llm,
    sanitize_llm_output_for_render,
)
from kalkan_ai.engines.url_analyzer import fold_turkish

VALID_RAG_SOURCE_TYPES: tuple[str, ...] = (
    "incident",
    "analyst_note",
    "cve_kev",
    "playbook",
    "sigma_rule",
)
VALID_RAG_SOURCE_SET: frozenset[str] = frozenset(VALID_RAG_SOURCE_TYPES)

DEFAULT_RAG_TOP_K = 5
DEFAULT_MAX_RAG_CONTEXT_CHARS = 3_000
MAX_RAG_QUERY_CHARS = 1_024
MAX_RAG_TOKEN_LEN = 64

_INVISIBLE_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# Extract Unicode word tokens (including Turkish letters, digits, underscores, dots/hyphens inside IDs)
_QUERY_TOKEN_RE = re.compile(r"[0-9A-Za-zÇĞİÖŞÜçğıöşü_]+(?:[.\-][0-9A-Za-zÇĞİÖŞÜçğıöşü_]+)*")
_FTS5_RESERVED_WORDS = frozenset({"AND", "OR", "NOT", "NEAR"})
_UNTRUSTED_LOCAL_CLOSE_RE = re.compile(r"(?i)</?\s*UNTRUSTED_LOCAL_CONTEXT\s*>")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean_text(raw: str, *, max_len: int = MAX_RAG_CHUNK_CHARS) -> str:
    text = str(raw or "")
    text = _INVISIBLE_BIDI_RE.sub("", text)
    text = _CTRL_RE.sub(" ", text)
    text = " ".join(text.split())
    text = redact_sensitive_text(text)
    text = mask_for_local_llm(text, max_chars=max(256, max_len * 2)).masked_text
    text = sanitize_llm_output_for_render(text).safe_text
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


def sanitize_fts5_tokens(
    raw_query: str,
    *,
    max_tokens: int = 16,
    max_query_chars: int = MAX_RAG_QUERY_CHARS,
    max_token_len: int = MAX_RAG_TOKEN_LEN,
) -> list[str]:
    """Extract safe, length-bounded literal search tokens from untrusted user input."""
    bounded_raw = str(raw_query or "")[: max(1, int(max_query_chars))]
    cleaned = _INVISIBLE_BIDI_RE.sub("", bounded_raw)
    cleaned = _CTRL_RE.sub(" ", cleaned)
    tokens: list[str] = []
    seen: set[str] = set()
    tok_cap = max(2, int(max_token_len))
    for match in _QUERY_TOKEN_RE.findall(cleaned):
        tok = match.replace('"', "").strip(".-_")[:tok_cap]
        if not tok:
            continue
        # Keep short tokens only if numeric or >=2 chars so single punctuation/letters don't flood queries
        if len(tok) < 2 and not tok.isdigit():
            continue
        key = tok.lower()
        if key not in seen:
            seen.add(key)
            tokens.append(tok)
        if len(tokens) >= max_tokens:
            break
    return tokens


def sanitize_fts5_query(raw_query: str, *, join_operator: str = "OR") -> str:
    """Convert any raw user input into a syntax-safe FTS5 MATCH expression.

    Neutralizes quotes, wildcards (`*`), column prefixes (`title:`), `NEAR`, `-`, `(`, `)`, `^`, etc.
    Every token is enclosed in double quotes so SQLite treats it strictly as a literal phrase token.
    """
    tokens = sanitize_fts5_tokens(raw_query)
    if not tokens:
        return ""
    op = " AND " if str(join_operator).strip().upper() == "AND" else " OR "
    quoted: list[str] = []
    for tok in tokens:
        safe = tok.replace('"', "")
        if not safe:
            continue
        # Double-quoting even reserved keywords like NEAR/OR/AND/NOT forces FTS5 literal match
        quoted.append(f'"{safe}"')
    return op.join(quoted)


def format_source_badge(source_type: str, source_id: str) -> str:
    """Format a compact, readable UI citation badge (e.g. `[INC-42]`, `[CVE-...]`, `[Playbook]`)."""
    st = (source_type or "").strip().lower()
    sid = _clean_text(source_id, max_len=64)
    if st == "incident":
        return f"[{sid}]"
    if st == "analyst_note":
        inc_part = sid.split("#", 1)[0] if "#" in sid else sid
        return f"[{inc_part} · Not]"
    if st == "cve_kev":
        return f"[{sid}]"
    if st == "playbook":
        return f"[Playbook {sid}]"
    if st == "sigma_rule":
        return f"[Sigma {sid}]"
    return f"[{sid or st}]"


@dataclass(frozen=True)
class RagHit:
    """Single ranked document match returned by LocalRagIndex."""

    source_type: str
    source_id: str
    badge: str
    title: str
    snippet: str
    score: float
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type,
            "source_id": self.source_id,
            "badge": self.badge,
            "title": self.title,
            "snippet": self.snippet,
            "score": round(float(self.score), 4),
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class RagIndexStats:
    """Summary statistics of the local RAG index."""

    total_documents: int
    counts_by_type: dict[str, int]
    fts5_enabled: bool
    last_rebuilt_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_documents": self.total_documents,
            "counts_by_type": dict(self.counts_by_type),
            "fts5_enabled": self.fts5_enabled,
            "last_rebuilt_at": self.last_rebuilt_at,
        }


def build_untrusted_rag_context(
    hits: Sequence[RagHit],
    *,
    max_chars: int = DEFAULT_MAX_RAG_CONTEXT_CHARS,
) -> str:
    """Build strictly delimited `<UNTRUSTED_LOCAL_CONTEXT>` text capped at `max_chars`.

    Escapes any untrusted delimiter tags inside retrieved documents so indexed records
    can never break out of the untrusted context sandbox.
    """
    if not hits:
        return ""
    cap = max(256, int(max_chars))
    open_tag = "<UNTRUSTED_LOCAL_CONTEXT>\n"
    close_tag = "\n</UNTRUSTED_LOCAL_CONTEXT>"
    budget = cap - len(open_tag) - len(close_tag)
    if budget <= 32:
        return ""

    chunks: list[str] = []
    used = 0
    for idx, hit in enumerate(hits, start=1):
        safe_title = _UNTRUSTED_LOCAL_CLOSE_RE.sub(
            "[UNTRUSTED_LOCAL_CONTEXT_TAG]",
            escape_envelope_tags(escape_untrusted_tags(_clean_text(hit.title, max_len=140))),
        )
        safe_snippet = _UNTRUSTED_LOCAL_CLOSE_RE.sub(
            "[UNTRUSTED_LOCAL_CONTEXT_TAG]",
            escape_envelope_tags(escape_untrusted_tags(_clean_text(hit.snippet, max_len=520))),
        )
        line = f"[{idx}] {hit.badge} ({hit.source_type}) {safe_title}: {safe_snippet}"
        sep = "\n" if chunks else ""
        if used + len(sep) + len(line) <= budget:
            chunks.append(line)
            used += len(sep) + len(line)
        else:
            remaining = budget - used - len(sep)
            if remaining > 40:
                chunks.append(line[: remaining - 1].rstrip() + "…")
            break

    if not chunks:
        return ""
    block = f"{open_tag}{chr(10).join(chunks)}{close_tag}"
    if len(block) > cap:
        inner_cap = max(0, cap - len(open_tag) - len(close_tag) - 1)
        inner = "\n".join(chunks)[:inner_cap].rstrip() + "…"
        block = f"{open_tag}{inner}{close_tag}"
    return block


class LocalRagIndex:
    """SQLite FTS5 + BM25 local RAG indexer over Kalkan AI SOC knowledge sources."""

    def __init__(
        self,
        db: DatabaseManager,
        *,
        incident_repo: IncidentRepository | None = None,
        cve_repo: CveRepository | None = None,
        rag_repo: RagRepository | None = None,
        mitre_mapper: MitrePlaybookMapper | None = None,
        rule_engine_provider: Callable[[], Any] | None = None,
        force_like_fallback: bool = False,
    ):
        self.db = db
        self.incident_repo = incident_repo or IncidentRepository(db)
        self.cve_repo = cve_repo or CveRepository(db)
        self.rag_repo = rag_repo or RagRepository(db)
        self.mitre_mapper = mitre_mapper or MitrePlaybookMapper()
        self._rule_engine_provider = rule_engine_provider
        self._force_like_fallback = bool(force_like_fallback)
        self._fts5_enabled = False
        self._last_rebuilt_at = ""
        self.ensure_schema()

    @property
    def fts5_enabled(self) -> bool:
        return self._fts5_enabled

    def ensure_schema(self) -> bool:
        """Delegate schema readiness check to the database repository layer."""
        self._fts5_enabled = self.rag_repo.ensure_schema(
            force_like_fallback=self._force_like_fallback
        )
        return self._fts5_enabled

    def upsert_document(
        self,
        *,
        source_type: str,
        source_id: str,
        title: str,
        body: str,
        snippet: str | None = None,
        updated_at: str | None = None,
    ) -> int:
        """Incrementally insert or update a single document in rag_documents and FTS5 index."""
        st = (source_type or "").strip().lower()
        if st not in VALID_RAG_SOURCE_SET:
            raise ValueError(
                f"Geçersiz RAG kaynak türü: {source_type!r}. İzin verilenler: {VALID_RAG_SOURCE_TYPES}"
            )
        sid = _clean_text(source_id, max_len=120)
        if not sid:
            raise ValueError("source_id boş olamaz.")
        clean_title = _clean_text(title, max_len=240) or sid
        clean_body = _clean_text(body, max_len=4_000)
        clean_snippet = _clean_text(
            snippet if snippet is not None else clean_body,
            max_len=420,
        )
        ts = (updated_at or "").strip() or _now_iso()

        return self.rag_repo.upsert_document(
            source_type=st,
            source_id=sid,
            title=clean_title,
            body=clean_body,
            snippet=clean_snippet,
            updated_at=ts,
            fts5_enabled=self._fts5_enabled,
        )

    def delete_document(self, source_type: str, source_id: str) -> bool:
        """Delete a single indexed document from rag_documents and FTS5."""
        st = (source_type or "").strip().lower()
        sid = (source_id or "").strip()
        if not st or not sid:
            return False
        return self.rag_repo.delete_document(st, sid, fts5_enabled=self._fts5_enabled)

    def _collect_all_source_documents(self) -> list[dict[str, str]]:
        """Collect normalized documents from all 5 local SOC knowledge sources."""
        docs: list[dict[str, str]] = []

        # 1. Incidents
        for inc in self.incident_repo.list_incidents(limit=500):
            tags_str = ", ".join(inc.case_tags) if inc.case_tags else ""
            body_parts = [
                f"Olay ID: {inc.id}",
                f"Kaynak: {inc.source}",
                f"Risk: {inc.risk_level.value} ({inc.risk_score}/100)",
                f"Vaka Durumu: {inc.case_status} · Öncelik: {inc.case_priority}",
                f"Özet: {inc.summary}",
            ]
            if tags_str:
                body_parts.append(f"Etiketler: {tags_str}")
            if inc.analyst_notes:
                body_parts.append(f"Notlar: {inc.analyst_notes}")
            full_body = " | ".join(body_parts)
            docs.append(
                {
                    "source_type": "incident",
                    "source_id": inc.id,
                    "title": f"{inc.id} · {inc.source} ({inc.risk_level.value})",
                    "body": full_body,
                    "snippet": f"[{inc.case_status}/{inc.case_priority}] {inc.summary}",
                    "updated_at": inc.case_updated_at or inc.updated_at,
                }
            )

        # 2. Structured Analyst Notes (Phase 1 / PAKET 4F)
        for note in self.incident_repo.list_all_incident_notes(limit=1000):
            sid = f"{note['incident_id']}#NOTE-{note['id']}"
            docs.append(
                {
                    "source_type": "analyst_note",
                    "source_id": sid,
                    "title": f"Analist Notu ({note['incident_id']} · {note['author']})",
                    "body": f"Olay {note['incident_id']} analist notu ({note['author']}): {note['body']}",
                    "snippet": f"{note['author']}: {note['body']}",
                    "updated_at": str(note.get("updated_at") or note.get("created_at") or _now_iso()),
                }
            )

        # 3. Local CVE / CISA KEV cache
        for cve in self.cve_repo.search_cached_filtered(limit=500):
            tr_sum = ""
            if isinstance(cve.turkish_summary, dict):
                tr_sum = " ".join(str(v) for v in cve.turkish_summary.values() if v)
            cpes = ", ".join(
                str(c.get("criteria") or f"{c.get('vendor', '')} {c.get('product', '')}")
                for c in (cve.affected_cpes or [])[:6]
                if isinstance(c, dict)
            )
            kev_tag = "CISA KEV aktif istismar" if cve.kev_listed else ""
            cvss_str = f"CVSS {cve.cvss_score}" if cve.cvss_score is not None else ""
            body = " | ".join(
                p for p in (cve.cve_id, cvss_str, cve.cvss_severity, kev_tag, cve.description, tr_sum, cpes) if p
            )
            docs.append(
                {
                    "source_type": "cve_kev",
                    "source_id": cve.cve_id,
                    "title": f"{cve.cve_id} ({cve.cvss_severity or 'CVE'}{' · KEV' if cve.kev_listed else ''})",
                    "body": body,
                    "snippet": redact_sensitive_preview(cve.description or tr_sum, max_len=280),
                    "updated_at": cve.cached_at or cve.modified or _now_iso(),
                }
            )

        # 4. MITRE ATT&CK Playbooks
        for tid, tech in sorted(self.mitre_mapper.catalog.items()):
            steps_text = "; ".join(
                f"{s.phase}: {s.title_tr} ({s.title_en}) - {s.detail_tr}"
                for s in tech.playbook_steps
            )
            body = (
                f"{tid} {tech.name_tr} {tech.name_en} | "
                f"Taktik: {tech.tactic_tr} / {tech.tactic_en} | "
                f"{tech.summary_tr} {tech.summary_en} | Adımlar: {steps_text}"
            )
            docs.append(
                {
                    "source_type": "playbook",
                    "source_id": tid,
                    "title": f"{tid}: {tech.name_tr} ({tech.name_en})",
                    "body": body,
                    "snippet": f"{tech.tactic_tr}: {tech.summary_tr}",
                    "updated_at": _now_iso(),
                }
            )

        # 5. Sigma-Lite Rules (never fall back to demo_mode=True when an explicit provider was given)
        rule_engine = None
        if self._rule_engine_provider is not None:
            try:
                rule_engine = self._rule_engine_provider()
            except Exception:
                rule_engine = None
        else:
            try:
                from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine

                rule_engine = CustomRuleEngine(rules_path=None, demo_mode=True)
            except Exception:
                rule_engine = None
        if rule_engine is not None and hasattr(rule_engine, "list_rules"):
            for rule in rule_engine.list_rules():
                pats = ", ".join(getattr(rule, "patterns", ()) or ())
                body = (
                    f"{rule.id} {rule.title} | Hedef: {rule.target} | Önem: {rule.severity} | "
                    f"MITRE: {rule.mitre_technique} | {rule.description} | Desenler: {pats}"
                )
                docs.append(
                    {
                        "source_type": "sigma_rule",
                        "source_id": str(rule.id),
                        "title": f"{rule.id}: {rule.title} ({rule.severity})",
                        "body": body,
                        "snippet": f"[{rule.target}/{rule.severity}] {rule.description or rule.title}",
                        "updated_at": _now_iso(),
                    }
                )

        return docs

    def rebuild_index(self) -> RagIndexStats:
        """Atomically rebuild the entire local RAG index from all 5 local SOC sources."""
        self.ensure_schema()
        raw_docs = self._collect_all_source_documents()
        now = _now_iso()
        cleaned_docs = [
            {
                "source_type": doc["source_type"],
                "source_id": _clean_text(doc["source_id"], max_len=120),
                "title": _clean_text(doc["title"], max_len=240),
                "body": _clean_text(doc["body"], max_len=4_000),
                "snippet": _clean_text(doc["snippet"], max_len=420),
                "updated_at": str(doc.get("updated_at") or now),
            }
            for doc in raw_docs
        ]
        self.rag_repo.replace_all_documents(cleaned_docs, fts5_enabled=self._fts5_enabled)
        self._last_rebuilt_at = now
        return self.get_stats()

    def get_stats(self) -> RagIndexStats:
        """Return current indexed document counts grouped by source_type."""
        counts: dict[str, int] = {st: 0 for st in VALID_RAG_SOURCE_TYPES}
        raw_counts = self.rag_repo.get_counts_by_type()
        total = 0
        for st, cnt in raw_counts.items():
            counts[st] = cnt
            total += cnt
        return RagIndexStats(
            total_documents=total,
            counts_by_type=counts,
            fts5_enabled=self._fts5_enabled,
            last_rebuilt_at=self._last_rebuilt_at,
        )

    def _normalize_source_filter(self, source_types: Iterable[str] | None) -> list[str]:
        if not source_types:
            return []
        clean: list[str] = []
        for raw in source_types:
            st = str(raw or "").strip().lower()
            if st and st in VALID_RAG_SOURCE_SET and st not in clean:
                clean.append(st)
        return clean

    def search(
        self,
        query: str,
        *,
        top_k: int = DEFAULT_RAG_TOP_K,
        source_types: Iterable[str] | None = None,
    ) -> list[RagHit]:
        """Search indexed local SOC documents using SQLite FTS5 BM25 (or Turkish-aware fallback).

        Never raises `sqlite3.OperationalError` on special, malformed, or oversized queries.
        """
        k = max(1, min(25, int(top_k)))
        tokens = sanitize_fts5_tokens(query)
        if not tokens:
            return []
        types_filter = self._normalize_source_filter(source_types)

        if self._fts5_enabled:
            try:
                return self._search_fts5(tokens, top_k=k, types_filter=types_filter)
            except sqlite3.OperationalError:
                # Defensive fallback if runtime FTS5 query fails unexpectedly
                pass
        return self._search_like_fallback(tokens, top_k=k, types_filter=types_filter)

    def _search_fts5(
        self,
        tokens: list[str],
        *,
        top_k: int,
        types_filter: list[str],
    ) -> list[RagHit]:
        fts_expr = sanitize_fts5_query(" ".join(tokens), join_operator="OR")
        if not fts_expr:
            return []
        rows = self.rag_repo.search_fts5(fts_expr, top_k=top_k, types_filter=types_filter)

        hits: list[RagHit] = []
        for r in rows:
            # SQLite bm25() returns negative values where more negative = more relevant; invert for intuitive positive score
            raw_bm25 = float(r["rank_score"]) if r["rank_score"] is not None else 0.0
            score = abs(raw_bm25) if raw_bm25 < 0 else (1.0 / (1.0 + raw_bm25))
            st = str(r["source_type"])
            sid = str(r["source_id"])
            hits.append(
                RagHit(
                    source_type=st,
                    source_id=sid,
                    badge=format_source_badge(st, sid),
                    title=str(r["title"]),
                    snippet=str(r["snippet"]),
                    score=score,
                    updated_at=str(r["updated_at"]),
                )
            )
        return hits

    def _search_like_fallback(
        self,
        tokens: list[str],
        *,
        top_k: int,
        types_filter: list[str],
    ) -> list[RagHit]:
        """Deterministic Turkish-aware fallback when SQLite FTS5 is unavailable."""
        rows = self.rag_repo.fetch_candidates_for_like_fallback(
            tokens=tokens,
            types_filter=types_filter,
            limit=500,
        )
        scored: list[tuple[float, str, RagHit]] = []
        folded_tokens = [fold_turkish(t) for t in tokens[:16]]
        for r in rows:
            title_std, title_tr = fold_turkish(str(r["title"]))
            body_std, body_tr = fold_turkish(str(r["body"]))
            score = 0.0
            for tok_std, tok_tr in folded_tokens:
                if tok_std in title_std or tok_tr in title_tr:
                    score += 2.0
                if tok_std in body_std or tok_tr in body_tr:
                    score += 1.0
            if score <= 0:
                continue
            st = str(r["source_type"])
            sid = str(r["source_id"])
            hit = RagHit(
                source_type=st,
                source_id=sid,
                badge=format_source_badge(st, sid),
                title=str(r["title"]),
                snippet=str(r["snippet"]),
                score=score,
                updated_at=str(r["updated_at"]),
            )
            scored.append((score, str(r["updated_at"]), hit))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in scored[:top_k]]


__all__ = [
    "DEFAULT_MAX_RAG_CONTEXT_CHARS",
    "DEFAULT_RAG_TOP_K",
    "MAX_RAG_QUERY_CHARS",
    "MAX_RAG_TOKEN_LEN",
    "LocalRagIndex",
    "RagHit",
    "RagIndexStats",
    "VALID_RAG_SOURCE_SET",
    "VALID_RAG_SOURCE_TYPES",
    "build_untrusted_rag_context",
    "format_source_badge",
    "sanitize_fts5_query",
    "sanitize_fts5_tokens",
]
