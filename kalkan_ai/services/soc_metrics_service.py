"""Read-only SOC Metrics aggregation service (PAKET 5D).

Security & Reliability Invariants:
- Strictly read-only parameterized SQLite queries; zero DDL, zero writes, zero network/OS imports.
- Demo Mode isolation: reads exclusively from the injected `DatabaseManager` (live or demo temp DB).
- Clean empty-state handling when zero incidents/records exist.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.engines.mitre_mapper import MitrePlaybookMapper

_CASE_STATUS_KEYS: tuple[str, ...] = ("open", "investigating", "contained", "closed", "false_positive")


def _parse_iso(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@dataclass(frozen=True)
class SocMetricsSnapshot:
    """Immutable read-only snapshot of local SOC operational metrics."""

    total_incidents: int
    case_status_counts: dict[str, int]
    mttr_minutes: float | None
    top_mitre_techniques: tuple[tuple[str, int], ...]
    watchlist_total_entries: int
    watchlist_active_entries: int
    watchlist_total_matches: int
    rag_total_documents: int
    cve_cached_count: int
    cve_kev_count: int

    @property
    def open_and_investigating(self) -> int:
        return int(self.case_status_counts.get("open", 0)) + int(
            self.case_status_counts.get("investigating", 0)
        )

    @property
    def is_empty(self) -> bool:
        return (
            self.total_incidents == 0
            and self.watchlist_total_entries == 0
            and self.cve_cached_count == 0
            and self.rag_total_documents == 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_incidents": self.total_incidents,
            "case_status_counts": dict(self.case_status_counts),
            "open_and_investigating": self.open_and_investigating,
            "mttr_minutes": round(self.mttr_minutes, 1) if self.mttr_minutes is not None else None,
            "top_mitre_techniques": [[tid, cnt] for tid, cnt in self.top_mitre_techniques],
            "watchlist_total_entries": self.watchlist_total_entries,
            "watchlist_active_entries": self.watchlist_active_entries,
            "watchlist_total_matches": self.watchlist_total_matches,
            "rag_total_documents": self.rag_total_documents,
            "cve_cached_count": self.cve_cached_count,
            "cve_kev_count": self.cve_kev_count,
            "is_empty": self.is_empty,
        }


class SocMetricsService:
    """Computes read-only SOC KPIs from the bound SQLite database (live or Demo Mode)."""

    def __init__(
        self,
        db: DatabaseManager,
        *,
        incident_repo: IncidentRepository | None = None,
        cve_repo: CveRepository | None = None,
        mitre_mapper: MitrePlaybookMapper | None = None,
    ):
        self.db = db
        self.incident_repo = incident_repo or IncidentRepository(db)
        self.cve_repo = cve_repo or CveRepository(db)
        self.mitre_mapper = mitre_mapper or MitrePlaybookMapper()

    def compute_snapshot(self, *, max_incidents: int = 500) -> SocMetricsSnapshot:
        """Compute a deterministic read-only SOC metrics snapshot without mutating DB state."""
        incidents = self.incident_repo.list_incidents(limit=max(1, min(1000, int(max_incidents))))
        status_counts: dict[str, int] = {k: 0 for k in _CASE_STATUS_KEYS}
        mttr_samples: list[float] = []
        mitre_counter: Counter[str] = Counter()

        for inc in incidents:
            cs = (inc.case_status or "open").strip().lower()
            if cs in status_counts:
                status_counts[cs] += 1
            else:
                status_counts["open"] += 1

            # MTTR for closed / resolved incidents
            if cs == "closed" or inc.status.value == "RESOLVED":
                t_start = _parse_iso(inc.created_at)
                t_end = _parse_iso(inc.case_updated_at or inc.updated_at)
                if t_start is not None and t_end is not None and t_end >= t_start:
                    mttr_samples.append((t_end - t_start).total_seconds() / 60.0)

            # Map MITRE ATT&CK techniques read-only
            rec_dict = {
                "id": inc.id,
                "source": inc.source,
                "summary": inc.summary,
                "risk_level": inc.risk_level.value,
                "risk_score": inc.risk_score,
            }
            for match in self.mitre_mapper.map_incident(rec_dict):
                tid = str(getattr(match, "technique_id", "") or "").strip().upper()
                if tid:
                    mitre_counter[tid] += 1

        mttr_avg: float | None = (
            sum(mttr_samples) / len(mttr_samples) if mttr_samples else None
        )
        top_mitre = tuple(mitre_counter.most_common(5))

        # Watchlist & RAG counts (strictly read-only, safe if optional tables absent)
        wl_total = 0
        wl_active = 0
        wl_matches = 0
        rag_docs = 0
        with self.db.connection() as conn:
            has_wl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ioc_watchlist'"
            ).fetchone()
            if has_wl:
                row = conn.execute(
                    """SELECT
                           COUNT(*) AS total_cnt,
                           COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) AS active_cnt,
                           COALESCE(SUM(match_count), 0) AS match_sum
                       FROM ioc_watchlist"""
                ).fetchone()
                if row is not None:
                    wl_total = int(row["total_cnt"] or 0)
                    wl_active = int(row["active_cnt"] or 0)
                    wl_matches = int(row["match_sum"] or 0)

            has_rag = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rag_documents'"
            ).fetchone()
            if has_rag:
                rrow = conn.execute("SELECT COUNT(*) AS cnt FROM rag_documents").fetchone()
                if rrow is not None:
                    rag_docs = int(rrow["cnt"] or 0)

        cve_cached = self.cve_repo.count_cached()
        cve_kev = len(self.cve_repo.list_kev_cached(limit=1000))

        return SocMetricsSnapshot(
            total_incidents=len(incidents),
            case_status_counts=status_counts,
            mttr_minutes=mttr_avg,
            top_mitre_techniques=top_mitre,
            watchlist_total_entries=wl_total,
            watchlist_active_entries=wl_active,
            watchlist_total_matches=wl_matches,
            rag_total_documents=rag_docs,
            cve_cached_count=cve_cached,
            cve_kev_count=cve_kev,
        )


__all__ = ["SocMetricsService", "SocMetricsSnapshot"]
