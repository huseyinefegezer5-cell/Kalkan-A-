"""Live IOC Watchlist service with cooldown-guarded alerting (PAKET 5C).

Security invariants:
- Strictly inside `kalkan_ai/services/` with ZERO network, OS/subprocess, or schema DDL imports.
- Normalizes all IOCs via `ioc_importer.normalize_ioc` before persistence or lookup.
- Enforces deduplication + per-IOC cooldown window to prevent alert flooding on repeated hits.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.core.schemas import RiskLevel
from kalkan_ai.database.repositories.watchlist_repo import WatchlistRepository
from kalkan_ai.services.ioc_importer import IocImportResult, normalize_ioc
from kalkan_ai.services.notification_service import NotificationPayload, NotificationService

VALID_WATCHLIST_SEVERITIES: frozenset[str] = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
DEFAULT_WATCHLIST_COOLDOWN_SECONDS = 120.0
MAX_WATCHLIST_CANDIDATES = 500

_SEVERITY_TO_RISK: dict[str, tuple[RiskLevel, int, str]] = {
    "CRITICAL": (RiskLevel.CRITICAL, 95, "critical"),
    "HIGH": (RiskLevel.HIGH, 82, "high"),
    "MEDIUM": (RiskLevel.MEDIUM, 55, "medium"),
    "LOW": (RiskLevel.LOW, 25, "info"),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class WatchlistHit:
    """Single live match against an enabled IOC Watchlist entry."""

    entry_id: int
    ioc_type: str
    value_norm: str
    severity: str
    label: str
    note: str
    source: str
    suppressed_by_cooldown: bool
    incident_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "ioc_type": self.ioc_type,
            "value_norm": self.value_norm,
            "severity": self.severity,
            "label": self.label,
            "note": self.note,
            "source": self.source,
            "suppressed_by_cooldown": self.suppressed_by_cooldown,
            "incident_id": self.incident_id,
        }


class WatchlistService:
    """Manages IOC Watchlist CRUD, importer ingestion, and cooldown-protected live matching."""

    def __init__(
        self,
        repo: WatchlistRepository,
        *,
        cooldown_seconds: float = DEFAULT_WATCHLIST_COOLDOWN_SECONDS,
        clock_fn: Callable[[], float] = time.monotonic,
    ):
        self.repo = repo
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._clock = clock_fn
        self._cooldown_lock = threading.Lock()
        self._last_alert_by_key: dict[tuple[str, str], float] = {}

    def add_ioc(
        self,
        raw_value: str,
        *,
        hinted_type: str = "",
        label: str = "",
        note: str = "",
        severity: str = "HIGH",
        enabled: bool = True,
    ) -> dict[str, Any]:
        ioc_type, value_norm = normalize_ioc(raw_value, hinted_type=hinted_type)
        sev = (severity or "HIGH").strip().upper()
        if sev not in VALID_WATCHLIST_SEVERITIES:
            raise ValueError(f"Geçersiz watchlist önem seviyesi: {severity!r}")
        safe_label = redact_sensitive_preview(label, max_len=64)
        safe_note = redact_sensitive_preview(note, max_len=200)
        return self.repo.add_or_update(
            ioc_type=ioc_type,
            value_norm=value_norm,
            label=safe_label,
            note=safe_note,
            severity=sev,
            enabled=bool(enabled),
        )

    def import_from_result(
        self,
        import_result: IocImportResult,
        *,
        severity: str = "HIGH",
        label: str = "",
    ) -> int:
        """Persist all valid normalized IOCs from an `IocImportResult` into the Watchlist."""
        added = 0
        sev = (severity or "HIGH").strip().upper()
        if sev not in VALID_WATCHLIST_SEVERITIES:
            sev = "HIGH"
        for rec in import_result.valid_records:
            self.repo.add_or_update(
                ioc_type=rec.ioc_type,
                value_norm=rec.value_norm,
                label=redact_sensitive_preview(label or rec.source_format, max_len=64),
                note=redact_sensitive_preview(rec.description, max_len=200),
                severity=sev,
                enabled=True,
            )
            added += 1
        return added

    def list_entries(self, *, enabled_only: bool = False, limit: int = 500) -> list[dict[str, Any]]:
        return self.repo.list_entries(enabled_only=enabled_only, limit=limit)

    def set_enabled(self, entry_id: int, enabled: bool) -> dict[str, Any] | None:
        return self.repo.set_enabled(int(entry_id), bool(enabled))

    def delete_entry(self, entry_id: int) -> bool:
        return self.repo.delete_entry(int(entry_id))

    def clear_cooldown_cache(self) -> None:
        with self._cooldown_lock:
            self._last_alert_by_key.clear()

    def match_iocs(
        self,
        candidates: Iterable[str | tuple[str, str]],
        *,
        source: str = "live_monitor",
        incident_manager: Any | None = None,
        notification_service: NotificationService | None = None,
    ) -> list[WatchlistHit]:
        """Match candidate IOCs against enabled watchlist entries with cooldown anti-flooding."""
        normalized_pairs: list[tuple[str, str]] = []
        for idx, item in enumerate(candidates or ()):
            if idx >= MAX_WATCHLIST_CANDIDATES:
                break
            try:
                if isinstance(item, tuple) and len(item) >= 2:
                    t, v = normalize_ioc(str(item[1]), hinted_type=str(item[0]))
                else:
                    t, v = normalize_ioc(str(item))
                normalized_pairs.append((t, v))
            except ValueError:
                continue

        if not normalized_pairs:
            return []

        entries = self.repo.find_active_by_values(normalized_pairs)
        if not entries:
            return []

        now = self._clock()
        safe_source = redact_sensitive_preview(source or "live_monitor", max_len=80)
        hits: list[WatchlistHit] = []

        for entry in entries:
            key = (str(entry["ioc_type"]), str(entry["value_norm"]))
            with self._cooldown_lock:
                last_ts = self._last_alert_by_key.get(key)
                suppressed = last_ts is not None and (now - last_ts) < self.cooldown_seconds
                if not suppressed:
                    self._last_alert_by_key[key] = now
                    if len(self._last_alert_by_key) > 512:
                        stale = [k for k, ts in self._last_alert_by_key.items() if (now - ts) >= self.cooldown_seconds]
                        for k in stale:
                            self._last_alert_by_key.pop(k, None)

            incident_id: str | None = None
            if not suppressed:

                self.repo.record_match(int(entry["id"]))
                sev = str(entry["severity"]).upper()
                risk_lvl, risk_score, notif_lvl = _SEVERITY_TO_RISK.get(
                    sev, (RiskLevel.HIGH, 82, "high")
                )
                summary = (
                    f"IOC Watchlist eşleşmesi ({entry['ioc_type']}): {entry['value_norm']}"
                    + (f" [{entry['label']}]" if entry.get("label") else "")
                )

                if incident_manager is not None:
                    try:
                        decision = incident_manager.create_or_deduplicate(
                            source=f"Watchlist · {safe_source}",
                            risk_score=risk_score,
                            risk_level=risk_lvl,
                            summary=summary,
                            actor="watchlist_monitor",
                        )
                        incident_id = decision.incident.id
                    except Exception:
                        incident_id = None

                if notification_service is not None:
                    notification_service.notify_analysis(
                        source=f"Watchlist · {safe_source}",
                        risk_score=risk_score,
                        risk_level=risk_lvl,
                        analysis_id=None,
                        incident_id=incident_id,
                        deduplicated=False,
                        suppressed_by_allowlist=False,
                        preview=summary,
                    )

            hits.append(
                WatchlistHit(
                    entry_id=int(entry["id"]),
                    ioc_type=str(entry["ioc_type"]),
                    value_norm=str(entry["value_norm"]),
                    severity=str(entry["severity"]),
                    label=str(entry["label"]),
                    note=str(entry["note"]),
                    source=safe_source,
                    suppressed_by_cooldown=suppressed,
                    incident_id=incident_id,
                )
            )

        return hits


__all__ = [
    "DEFAULT_WATCHLIST_COOLDOWN_SECONDS",
    "VALID_WATCHLIST_SEVERITIES",
    "WatchlistHit",
    "WatchlistService",
]
