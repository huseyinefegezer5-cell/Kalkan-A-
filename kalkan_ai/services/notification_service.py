"""Purely observational SOC notification dispatcher (zero automatic blocking or OS modification)."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.core.schemas import RiskLevel

_logger = get_logger("kalkan_ai.services.notification")

NotificationListener = Callable[["NotificationPayload"], None]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class NotificationPayload:
    """Structured observational alert notification (detection/analysis only, never blocking)."""

    level: str  # "critical" | "high" | "medium" | "info"
    title: str
    message: str
    source: str
    analysis_id: str | None
    incident_id: str | None
    risk_score: int
    risk_level: str
    deduplicated: bool
    suppressed_by_allowlist: bool
    created_at: str


class NotificationService:
    """Dispatches severity-tiered SOC alerts to registered observers without side effects."""

    def __init__(self, *, max_history: int = 200):
        self._listeners: list[NotificationListener] = []
        self._history: deque[NotificationPayload] = deque(maxlen=max(10, int(max_history)))

    def register_listener(self, listener: NotificationListener) -> None:
        if listener not in self._listeners:
            self._listeners.append(listener)

    def unregister_listener(self, listener: NotificationListener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def history(self, limit: int = 50) -> list[NotificationPayload]:
        bounded = max(1, int(limit))
        return list(self._history)[:bounded]

    def notify_analysis(
        self,
        *,
        source: str,
        risk_score: int,
        risk_level: RiskLevel,
        analysis_id: str | None = None,
        incident_id: str | None = None,
        deduplicated: bool = False,
        suppressed_by_allowlist: bool = False,
        preview: str = "",
    ) -> NotificationPayload | None:
        """Emit a notification only for actionable non-suppressed, non-duplicate detections."""
        if suppressed_by_allowlist:
            return None
        if risk_level in {RiskLevel.SAFE, RiskLevel.LOW}:
            return None
        if deduplicated:
            # Repeat identical detections within dedup window are logged on the incident without alert fatigue.
            return None

        level_map = {
            RiskLevel.CRITICAL: ("critical", "Kritik Risk Tespit Edildi"),
            RiskLevel.HIGH: ("high", "Yüksek Risk Tespit Edildi"),
            RiskLevel.MEDIUM: ("medium", "Şüpheli Mesaj İncelemesi Gerekiyor"),
        }
        level_key, title_prefix = level_map.get(risk_level, ("info", "Güvenlik Analizi"))
        safe_preview = redact_sensitive_preview(preview, max_len=100)
        detail_suffix = f" · {safe_preview}" if safe_preview else ""
        payload = NotificationPayload(
            level=level_key,
            title=f"Kalkan AI · {title_prefix}",
            message=f"{source} ({risk_score}/100){detail_suffix}",
            source=source[:160],
            analysis_id=analysis_id,
            incident_id=incident_id,
            risk_score=int(risk_score),
            risk_level=risk_level.value,
            deduplicated=deduplicated,
            suppressed_by_allowlist=suppressed_by_allowlist,
            created_at=_now_iso(),
        )
        self._history.appendleft(payload)
        for listener in list(self._listeners):
            try:
                listener(payload)
            except Exception as exc:  # Listener errors must never disrupt security analysis.
                _logger.warning("Bildirim dinleyicisi hata verdi: %s", exc)
        return payload


__all__ = ["NotificationPayload", "NotificationService", "NotificationListener"]
