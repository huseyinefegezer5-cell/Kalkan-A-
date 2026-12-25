"""Repository for normalized IOC indicators and cross-event observations."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.schemas import IndicatorRecord, IocType, RiskLevel
from kalkan_ai.database.connection import DatabaseManager

_RISK_ORDER = {
    RiskLevel.SAFE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class IocRepository:
    """Parameterized storage and correlation lookups for IOCs."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def record_observation(
        self,
        *,
        ioc_type: IocType,
        value_norm: str,
        analysis_id: str,
        risk_level: RiskLevel,
        incident_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> IndicatorRecord:
        norm = value_norm.strip().lower()
        now = _now_iso()
        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT id, first_seen, last_seen, seen_count, max_risk_level "
                "FROM indicators WHERE ioc_type = ? AND value_norm = ?",
                (ioc_type.value, norm),
            ).fetchone()
            if existing:
                ind_id = int(existing["id"])
                prev_level = RiskLevel(str(existing["max_risk_level"]))
                best_level = risk_level if _RISK_ORDER[risk_level] > _RISK_ORDER[prev_level] else prev_level
                new_count = int(existing["seen_count"]) + 1
                conn.execute(
                    "UPDATE indicators SET last_seen = ?, seen_count = ?, max_risk_level = ? WHERE id = ?",
                    (now, new_count, best_level.value, ind_id),
                )
                first_seen = str(existing["first_seen"])
            else:
                cur = conn.execute(
                    """INSERT INTO indicators (ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level)
                       VALUES (?, ?, ?, ?, 1, ?)""",
                    (ioc_type.value, norm, now, now, risk_level.value),
                )
                ind_id = int(cur.lastrowid)
                first_seen = now
                new_count = 1
                best_level = risk_level

            conn.execute(
                """INSERT INTO indicator_observations (indicator_id, analysis_id, incident_id, observed_at, context_json)
                   VALUES (?, ?, ?, ?, ?)""",
                (ind_id, analysis_id, incident_id, now, json.dumps(context or {}, ensure_ascii=False)),
            )
        return IndicatorRecord(
            id=ind_id,
            ioc_type=ioc_type,
            value_norm=norm,
            first_seen=first_seen,
            last_seen=now,
            seen_count=new_count,
            max_risk_level=best_level,
        )

    def find_recurring(self, min_seen: int = 2, limit: int = 100) -> list[IndicatorRecord]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM indicators WHERE seen_count >= ? ORDER BY seen_count DESC, last_seen DESC LIMIT ?",
                (max(1, int(min_seen)), max(1, min(1000, int(limit)))),
            ).fetchall()
        return [
            IndicatorRecord(
                id=int(r["id"]),
                ioc_type=IocType(str(r["ioc_type"])),
                value_norm=str(r["value_norm"]),
                first_seen=str(r["first_seen"]),
                last_seen=str(r["last_seen"]),
                seen_count=int(r["seen_count"]),
                max_risk_level=RiskLevel(str(r["max_risk_level"])),
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_indicator(row: Any) -> IndicatorRecord:
        return IndicatorRecord(
            id=int(row["id"]),
            ioc_type=IocType(str(row["ioc_type"])),
            value_norm=str(row["value_norm"]),
            first_seen=str(row["first_seen"]),
            last_seen=str(row["last_seen"]),
            seen_count=int(row["seen_count"]),
            max_risk_level=RiskLevel(str(row["max_risk_level"])),
        )

    def get_indicator(self, ioc_type: IocType, value_norm: str) -> IndicatorRecord | None:
        """Read-only lookup for a single normalized indicator by (type, value_norm)."""
        norm = value_norm.strip().lower()
        if not norm:
            return None
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT id, ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level "
                "FROM indicators WHERE ioc_type = ? AND value_norm = ?",
                (ioc_type.value, norm),
            ).fetchone()
        return self._row_to_indicator(row) if row else None

    def get_by_id(self, indicator_id: int) -> IndicatorRecord | None:
        """Read-only lookup for a single indicator by primary key id."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT id, ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level "
                "FROM indicators WHERE id = ?",
                (int(indicator_id),),
            ).fetchone()
        return self._row_to_indicator(row) if row else None

    def ensure_indicator(self, *, ioc_type: IocType, value_norm: str) -> IndicatorRecord:
        """Return an existing indicator untouched or create a feed-only indicator (seen_count=0, SAFE).

        Unlike `record_observation`, this never increments `seen_count` or inserts into
        `indicator_observations`, so offline threat feed imports do not falsely inflate
        local incident observation counts.
        """
        norm = value_norm.strip().lower()
        if not norm:
            raise ValueError("IOC değeri boş olamaz.")
        now = _now_iso()
        with self.db.connection() as conn:
            conn.execute(
                """INSERT INTO indicators (ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level)
                   VALUES (?, ?, ?, ?, 0, ?)
                   ON CONFLICT(ioc_type, value_norm) DO NOTHING""",
                (ioc_type.value, norm, now, now, RiskLevel.SAFE.value),
            )
            row = conn.execute(
                "SELECT id, ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level "
                "FROM indicators WHERE ioc_type = ? AND value_norm = ?",
                (ioc_type.value, norm),
            ).fetchone()
        if row is None:
            raise RuntimeError("IOC kaydı oluşturulamadı veya okunamadı.")
        return self._row_to_indicator(row)

    def lookup_indicators(self, items: list[tuple[IocType, str]]) -> list[IndicatorRecord]:
        """Read-only batch lookup returning existing indicators matching (ioc_type, value_norm) pairs."""
        results: list[IndicatorRecord] = []
        seen_keys: set[tuple[str, str]] = set()
        with self.db.connection() as conn:
            for ioc_type, raw_value in items:
                norm = raw_value.strip().lower()
                key = (ioc_type.value, norm)
                if not norm or key in seen_keys:
                    continue
                seen_keys.add(key)
                row = conn.execute(
                    "SELECT id, ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level "
                    "FROM indicators WHERE ioc_type = ? AND value_norm = ?",
                    (ioc_type.value, norm),
                ).fetchone()
                if row:
                    results.append(self._row_to_indicator(row))
        return results

    def list_observations_for_analysis(self, analysis_id: str) -> list[dict[str, Any]]:
        """Read-only query listing all IOC observations linked to a given analysis_id."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT o.id, o.indicator_id, o.analysis_id, o.incident_id, o.observed_at, o.context_json,
                          i.ioc_type, i.value_norm, i.seen_count, i.max_risk_level
                   FROM indicator_observations o
                   JOIN indicators i ON i.id = o.indicator_id
                   WHERE o.analysis_id = ?
                   ORDER BY o.id ASC""",
                (analysis_id,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                ctx = json.loads(str(r["context_json"])) if r["context_json"] else {}
            except (json.JSONDecodeError, TypeError, ValueError):
                ctx = {}
            out.append({
                "observation_id": int(r["id"]),
                "indicator_id": int(r["indicator_id"]),
                "analysis_id": str(r["analysis_id"]),
                "incident_id": r["incident_id"],
                "observed_at": str(r["observed_at"]),
                "ioc_type": str(r["ioc_type"]),
                "value_norm": str(r["value_norm"]),
                "seen_count": int(r["seen_count"]),
                "max_risk_level": str(r["max_risk_level"]),
                "context": ctx,
            })
        return out

    def list_observations_for_indicator(self, indicator_id: int, limit: int = 100) -> list[dict[str, Any]]:
        """Read-only query listing recent observations for a given indicator ID."""
        bounded_limit = max(1, min(1000, int(limit)))
        with self.db.connection() as conn:
            rows = conn.execute(
                """SELECT id, indicator_id, analysis_id, incident_id, observed_at, context_json
                   FROM indicator_observations
                   WHERE indicator_id = ?
                   ORDER BY observed_at DESC, id DESC
                   LIMIT ?""",
                (int(indicator_id), bounded_limit),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                ctx = json.loads(str(r["context_json"])) if r["context_json"] else {}
            except (json.JSONDecodeError, TypeError, ValueError):
                ctx = {}
            out.append({
                "observation_id": int(r["id"]),
                "indicator_id": int(r["indicator_id"]),
                "analysis_id": str(r["analysis_id"]),
                "incident_id": r["incident_id"],
                "observed_at": str(r["observed_at"]),
                "context": ctx,
            })
        return out

    def count_indicators(self) -> int:
        """Read-only count of unique indicators stored in SQLite."""
        with self.db.connection() as conn:
            row = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()
        return int(row[0]) if row else 0

    def search_indicators(
        self,
        *,
        query: str = "",
        ioc_type: IocType | None = None,
        limit: int = 100,
    ) -> list[IndicatorRecord]:
        """Parameterized, case-insensitive, LIKE-escaped read-only search over normalized indicators.

        - Preserves existing `indicators.value_norm` standard (`strip().lower()`).
        - Safely escapes `\\`, `%`, and `_` using `ESCAPE '\\'`.
        - Prioritizes exact matches over substring matches, then sorts deterministically by
          `seen_count DESC, last_seen DESC, id DESC`.
        """
        bounded = max(1, min(200, int(limit)))
        q_norm = (query or "").strip().lower()
        where_clauses: list[str] = []
        params: list[Any] = []

        if q_norm:
            escaped = q_norm.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where_clauses.append("LOWER(value_norm) LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")

        if ioc_type is not None:
            where_clauses.append("ioc_type = ?")
            params.append(ioc_type.value)

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        if q_norm:
            order_sql = (
                "ORDER BY CASE WHEN LOWER(value_norm) = ? THEN 0 ELSE 1 END, "
                "seen_count DESC, last_seen DESC, id DESC"
            )
            params.append(q_norm)
        else:
            order_sql = "ORDER BY seen_count DESC, last_seen DESC, id DESC"

        params.append(bounded)
        sql = (
            "SELECT id, ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level "
            f"FROM indicators {where_sql} {order_sql} LIMIT ?"
        )
        with self.db.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_indicator(r) for r in rows]
