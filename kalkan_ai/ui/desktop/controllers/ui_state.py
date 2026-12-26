"""Centralized UI state controllers isolating model connection status from busy states and toasts.

Solves the legacy `self.status` / `self.progress` collision where transient notifications overwrote
LM Studio status and background IMAP scans toggled an invisible progress bar on another tab.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QObject, Signal

from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log

logger = logging.getLogger(__name__)

TRAY_SETTINGS_KEY = "tray_notifications_config"
DEFAULT_NOTIFICATION_COOLDOWN_SECONDS = 120


@dataclass(frozen=True)
class TrayPreferencesState:
    """Persisted System Tray & Smart Notification preferences (PAKET 4G).

    `minimize_to_tray_on_close` defaults to False so standard close behavior and offscreen tests
    remain unaffected unless explicitly enabled by the user.
    """

    minimize_to_tray_on_close: bool = False
    smart_notifications_enabled: bool = True
    notification_cooldown_seconds: int = DEFAULT_NOTIFICATION_COOLDOWN_SECONDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "minimize_to_tray_on_close": bool(self.minimize_to_tray_on_close),
            "smart_notifications_enabled": bool(self.smart_notifications_enabled),
            "notification_cooldown_seconds": max(5, min(3600, int(self.notification_cooldown_seconds))),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "TrayPreferencesState":
        if not isinstance(raw, dict):
            return cls()
        try:
            cooldown = int(raw.get("notification_cooldown_seconds", DEFAULT_NOTIFICATION_COOLDOWN_SECONDS))
        except (TypeError, ValueError):
            cooldown = DEFAULT_NOTIFICATION_COOLDOWN_SECONDS
        cooldown = max(5, min(3600, cooldown))
        return cls(
            minimize_to_tray_on_close=bool(raw.get("minimize_to_tray_on_close", False)),
            smart_notifications_enabled=bool(raw.get("smart_notifications_enabled", True)),
            notification_cooldown_seconds=cooldown,
        )


class TrayPreferencesController(QObject):
    """Persists and broadcasts System Tray & Smart Notification preferences via SettingsRepository."""

    preferences_changed = Signal(object)  # TrayPreferencesState

    def __init__(self, *, settings_repo: Any | None = None, parent: QObject | None = None):
        super().__init__(parent)
        self._settings_repo = settings_repo
        self._demo_mode: bool = False
        self._current = self._load()

    @property
    def current(self) -> TrayPreferencesState:
        return self._current

    def _load(self) -> TrayPreferencesState:
        if self._settings_repo is None:
            return TrayPreferencesState()
        try:
            raw = self._settings_repo.get(TRAY_SETTINGS_KEY, None)
            return TrayPreferencesState.from_dict(raw)
        except Exception:
            return TrayPreferencesState()

    def rebind_settings_repo(self, settings_repo: Any | None, *, is_demo: bool = False) -> None:
        was_demo = self._demo_mode
        self._settings_repo = settings_repo
        self._demo_mode = bool(is_demo)
        if was_demo and not self._demo_mode:
            self._current = self._load()
            self.preferences_changed.emit(self._current)

    def update(self, prefs: TrayPreferencesState, *, persist: bool = True) -> TrayPreferencesState:
        normalized = TrayPreferencesState.from_dict(prefs.to_dict())
        self._current = normalized
        if persist and self._settings_repo is not None and not self._demo_mode:
            try:
                self._settings_repo.set(TRAY_SETTINGS_KEY, normalized.to_dict())
            except Exception as exc:
                logger.debug("Could not persist tray preferences: %s", sanitize_exception_for_log(exc))
        self.preferences_changed.emit(normalized)
        return normalized


@dataclass(frozen=True)
class ModelConnectionState:
    """Immutable snapshot of local LLM (LM Studio / Ollama) readiness."""

    state: str  # "checking" | "online" | "offline"
    model_name: str = ""
    base_url: str = "http://127.0.0.1:1234/v1"
    error_detail: str = ""
    backend_label: str = "LM Studio"

    @property
    def pill_text(self) -> str:
        fallback = self.backend_label or "LM Studio"
        if self.state == "online":
            return f"Çevrimiçi · {self.model_name or fallback}"
        if self.state == "checking":
            return "Kontrol ediliyor…"
        return f"Kapalı · {fallback}"

    @property
    def sidebar_headline(self) -> str:
        if self.state == "online":
            return "Sistem Hazır"
        if self.state == "checking":
            return "Model Kontrol Ediliyor"
        return "Yalnızca Ön Tarama"

    @property
    def sidebar_subtext(self) -> str:
        label = self.backend_label or "LM Studio"
        if self.state == "online":
            return f"Yerel {label} bağlı"
        if self.state == "checking":
            host_port = self.base_url.replace("http://", "").replace("https://", "").split("/")[0]
            return f"{host_port} deneniyor"
        return f"{label} çevrimdışı · Yerel motor aktif"


class ModelStatusController(QObject):
    """Single source of truth for local LLM connection state (never overwritten by transient toasts)."""

    status_changed = Signal(object)  # emits ModelConnectionState

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:1234/v1",
        default_model: str = "qwen/qwen3.5-9b",
        backend_label: str = "LM Studio",
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._state = ModelConnectionState(
            state="checking",
            model_name=default_model,
            base_url=base_url,
            backend_label=backend_label or "LM Studio",
        )

    @property
    def current(self) -> ModelConnectionState:
        return self._state

    def set_backend(self, base_url: str, backend_label: str, *, default_model: str | None = None) -> None:
        self._state = ModelConnectionState(
            state="checking",
            model_name=default_model if default_model is not None else "",
            base_url=base_url,
            error_detail="",
            backend_label=backend_label or "LM Studio",
        )
        self.status_changed.emit(self._state)

    def set_checking(self) -> None:
        self._state = ModelConnectionState(
            state="checking",
            model_name=self._state.model_name,
            base_url=self._state.base_url,
            error_detail="",
            backend_label=self._state.backend_label,
        )
        self.status_changed.emit(self._state)

    def set_result(self, online: bool, model_name: str, error_detail: str = "") -> None:
        self._state = ModelConnectionState(
            state="online" if online else "offline",
            model_name=model_name or self._state.model_name,
            base_url=self._state.base_url,
            error_detail="" if online else error_detail,
            backend_label=self._state.backend_label,
        )
        self.status_changed.emit(self._state)


class BusyStateRegistry(QObject):
    """Per-scope busy/loading tracker so concurrent operations manage progress bars independently."""

    scope_changed = Signal(str, bool, str)  # (scope, is_busy, message)
    any_busy_changed = Signal(bool)

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self._busy_scopes: dict[str, str] = {}

    def is_busy(self, scope: str) -> bool:
        return scope in self._busy_scopes

    def any_busy(self) -> bool:
        return bool(self._busy_scopes)

    def message_for(self, scope: str) -> str:
        return self._busy_scopes.get(scope, "")

    def set_busy(self, scope: str, busy: bool, message: str = "") -> None:
        was_any = self.any_busy()
        if busy:
            self._busy_scopes[scope] = message
        else:
            self._busy_scopes.pop(scope, None)
        self.scope_changed.emit(scope, busy, message if busy else "")
        now_any = self.any_busy()
        if now_any != was_any:
            self.any_busy_changed.emit(now_any)


__all__ = [
    "DEFAULT_NOTIFICATION_COOLDOWN_SECONDS",
    "TRAY_SETTINGS_KEY",
    "TrayPreferencesState",
    "TrayPreferencesController",
    "ModelConnectionState",
    "ModelStatusController",
    "BusyStateRegistry",
]
