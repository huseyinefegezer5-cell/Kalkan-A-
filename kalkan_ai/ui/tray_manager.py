"""System Tray Manager and Smart Notification Engine (PAKET 4G).

Security & Lifecycle Invariants:
- Zero external dependencies (PySide6 `QSystemTrayIcon` + Python stdlib only).
- Safe offscreen / headless degradation: never crashes or hangs when `QT_QPA_PLATFORM=offscreen`
  or `not QSystemTrayIcon.isSystemTrayAvailable()`.
- Smart notifications only fire when enabled AND severity is `high` or `critical`, with
  per-event-key cooldown (default 120s) and sliding-window spam cap.
- Every notification title and message passes through `sanitize_ui_text()` from `helpers.py`.
- Clean shutdown (`hide()` + `deleteLater()`) ensures zero lingering Qt resources.
"""
from __future__ import annotations

import logging
import os
import time
import warnings
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.ui.desktop.controllers.ui_state import (
    DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
    TrayPreferencesState,
)
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, sanitize_ui_text

ALERT_NOTIFY_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})
DEFAULT_RATE_WINDOW_SECONDS: float = 300.0
DEFAULT_MAX_NOTIFICATIONS_PER_WINDOW: int = 5


@dataclass(frozen=True)
class SmartNotificationDecision:
    """Result of evaluating a desktop notification through SmartNotificationEngine."""

    allowed: bool
    reason: str  # "allowed" | "disabled" | "below_threshold" | "cooldown" | "rate_limited"
    title: str
    message: str
    severity: str
    event_key: str


class SmartNotificationEngine:
    """Low-noise desktop notification gate: severity threshold + per-key cooldown + sliding-window cap."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        cooldown_seconds: float = DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
        max_per_window: int = DEFAULT_MAX_NOTIFICATIONS_PER_WINDOW,
        rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        clock: Callable[[], float] | None = None,
    ):
        self.enabled: bool = bool(enabled)
        self.cooldown_seconds: float = max(1.0, float(cooldown_seconds))
        self.max_per_window: int = max(1, int(max_per_window))
        self.rate_window_seconds: float = max(10.0, float(rate_window_seconds))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._last_by_key: dict[str, float] = {}
        self._recent_timestamps: deque[float] = deque()

    def configure(
        self,
        *,
        enabled: bool | None = None,
        cooldown_seconds: float | None = None,
        max_per_window: int | None = None,
    ) -> None:
        if enabled is not None:
            self.enabled = bool(enabled)
        if cooldown_seconds is not None:
            self.cooldown_seconds = max(1.0, float(cooldown_seconds))
        if max_per_window is not None:
            self.max_per_window = max(1, int(max_per_window))

    def reset(self) -> None:
        self._last_by_key.clear()
        self._recent_timestamps.clear()

    def evaluate(
        self,
        title: str,
        message: str,
        *,
        severity: str = "high",
        event_key: str = "",
    ) -> SmartNotificationDecision:
        """Sanitize text and decide whether a notification should be displayed now."""
        safe_title = sanitize_ui_text(title, max_len=90) or "Kalkan AI"
        safe_msg = sanitize_ui_text(message, max_len=200)
        norm_sev = str(severity or "info").strip().lower()
        norm_key = (
            sanitize_ui_text(event_key, max_len=120).lower()
            if event_key and str(event_key).strip()
            else f"{norm_sev}:{safe_title.lower()}"
        )

        if not self.enabled:
            return SmartNotificationDecision(
                allowed=False,
                reason="disabled",
                title=safe_title,
                message=safe_msg,
                severity=norm_sev,
                event_key=norm_key,
            )

        if norm_sev not in ALERT_NOTIFY_SEVERITIES:
            return SmartNotificationDecision(
                allowed=False,
                reason="below_threshold",
                title=safe_title,
                message=safe_msg,
                severity=norm_sev,
                event_key=norm_key,
            )

        now = float(self._clock())

        # Prune expired rate-window entries
        cutoff = now - self.rate_window_seconds
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()

        # Check per-event-key cooldown deduplication
        last_ts = self._last_by_key.get(norm_key)
        if last_ts is not None and (now - last_ts) < self.cooldown_seconds:
            return SmartNotificationDecision(
                allowed=False,
                reason="cooldown",
                title=safe_title,
                message=safe_msg,
                severity=norm_sev,
                event_key=norm_key,
            )

        # Check global sliding-window spam cap
        if len(self._recent_timestamps) >= self.max_per_window:
            return SmartNotificationDecision(
                allowed=False,
                reason="rate_limited",
                title=safe_title,
                message=safe_msg,
                severity=norm_sev,
                event_key=norm_key,
            )

        # Record delivery timestamp
        self._last_by_key[norm_key] = now
        self._recent_timestamps.append(now)
        # Keep key map strictly bounded at <= 256 entries
        if len(self._last_by_key) > 256:
            stale = [k for k, ts in self._last_by_key.items() if (now - ts) >= self.cooldown_seconds]
            for k in stale:
                self._last_by_key.pop(k, None)
            if len(self._last_by_key) > 256:
                overflow = len(self._last_by_key) - 256
                oldest_keys = sorted(self._last_by_key.items(), key=lambda kv: kv[1])[:overflow]
                for k, _ts in oldest_keys:
                    self._last_by_key.pop(k, None)

        return SmartNotificationDecision(
            allowed=True,
            reason="allowed",
            title=safe_title,
            message=safe_msg,
            severity=norm_sev,
            event_key=norm_key,
        )


def is_tray_environment_available() -> bool:
    """Return True only when a live graphical tray is available (strictly False in offscreen mode)."""
    if os.environ.get("QT_QPA_PLATFORM", "").strip().lower() == "offscreen":
        return False
    try:
        return bool(QSystemTrayIcon.isSystemTrayAvailable())
    except Exception:
        return False


class TrayManager(QObject):
    """Manages QSystemTrayIcon, localized tray menu, Active Sentinel status item, and SmartNotificationEngine."""

    toggle_window_requested = Signal()
    open_alerts_requested = Signal()
    quit_requested = Signal()
    notification_dispatched = Signal(object)  # SmartNotificationDecision

    def __init__(
        self,
        *,
        icon: QIcon | None = None,
        i18n: I18nManager | None = None,
        preferences: TrayPreferencesState | None = None,
        enable_tray: bool = True,
        force_available: bool | None = None,
        tray_icon: Any | None = None,
        clock: Callable[[], float] | None = None,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._i18n: I18nManager = i18n or I18nManager(language="tr")
        self._preferences: TrayPreferencesState = preferences or TrayPreferencesState()
        self._sentinel_status: str = "off"
        self._shutting_down: bool = False

        self.notification_engine = SmartNotificationEngine(
            enabled=self._preferences.smart_notifications_enabled,
            cooldown_seconds=self._preferences.notification_cooldown_seconds,
            clock=clock,
        )

        # Menu & actions are always created so retranslate_ui() and unit tests work identically offscreen/onscreen.
        self.menu = QMenu()
        self.show_hide_action = QAction(self)
        self.show_hide_action.triggered.connect(self.toggle_window_requested.emit)

        self.alerts_action = QAction(self)
        self.alerts_action.triggered.connect(self.open_alerts_requested.emit)

        self.sentinel_status_action = QAction(self)
        self.sentinel_status_action.setEnabled(False)

        self.quit_action = QAction(self)
        self.quit_action.triggered.connect(self.quit_requested.emit)

        self.menu.addAction(self.show_hide_action)
        self.menu.addAction(self.alerts_action)
        self.menu.addAction(self.sentinel_status_action)
        self.menu.addSeparator()
        self.menu.addAction(self.quit_action)

        available = is_tray_environment_available() if force_available is None else bool(force_available)
        self._available: bool = bool(enable_tray and available)
        self.tray_icon: Any | None = None

        if tray_icon is not None and enable_tray:
            self._available = True
            self.tray_icon = tray_icon
            if hasattr(self.tray_icon, "setContextMenu"):
                self.tray_icon.setContextMenu(self.menu)
            if hasattr(self.tray_icon, "show"):
                self.tray_icon.show()
        elif self._available:
            self.tray_icon = QSystemTrayIcon(icon or QIcon(), self)
            self.tray_icon.setContextMenu(self.menu)
            self.tray_icon.activated.connect(self._on_tray_activated)
            self.tray_icon.show()

        self.retranslate_ui(self._i18n)

    @property
    def is_available(self) -> bool:
        return self._available

    @property
    def is_active(self) -> bool:
        """True when tray icon is initialized and visible (safe target for minimize-to-tray)."""
        if not self._available or self.tray_icon is None or self._shutting_down:
            return False
        if hasattr(self.tray_icon, "isVisible"):
            try:
                return bool(self.tray_icon.isVisible())
            except RuntimeError:
                return False
        return True

    @property
    def preferences(self) -> TrayPreferencesState:
        return self._preferences

    def update_preferences(self, prefs: TrayPreferencesState) -> None:
        self._preferences = prefs
        self.notification_engine.configure(
            enabled=prefs.smart_notifications_enabled,
            cooldown_seconds=prefs.notification_cooldown_seconds,
        )

    def set_sentinel_status(self, status_code: str) -> None:
        """Update the read-only Active Sentinel status item in the tray context menu."""
        self._sentinel_status = str(status_code or "off").strip().lower()
        self._refresh_sentinel_menu_text()

    def _refresh_sentinel_menu_text(self) -> None:
        key_map = {
            "watching": "tray.sentinel_watching",
            "paused_demo": "tray.sentinel_paused_demo",
            "off": "tray.sentinel_off",
        }
        txt = self._i18n.tr(key_map.get(self._sentinel_status, "tray.sentinel_off"))
        self.sentinel_status_action.setText(escape_qt_mnemonic(txt))

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in {
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        }:
            self.toggle_window_requested.emit()

    def notify(
        self,
        title: str,
        message: str,
        *,
        severity: str = "high",
        event_key: str = "",
        timeout_ms: int = 5000,
    ) -> SmartNotificationDecision:
        """Evaluate via SmartNotificationEngine and display a sanitized tray message if allowed."""
        decision = self.notification_engine.evaluate(
            title,
            message,
            severity=severity,
            event_key=event_key,
        )
        if not decision.allowed:
            return decision

        if self.is_active and self.tray_icon is not None and hasattr(self.tray_icon, "showMessage"):
            icon_kind = (
                QSystemTrayIcon.MessageIcon.Critical
                if decision.severity == "critical"
                else QSystemTrayIcon.MessageIcon.Warning
            )
            try:
                self.tray_icon.showMessage(decision.title, decision.message, icon_kind, int(timeout_ms))
            except Exception as exc:
                logging.getLogger(__name__).debug("Tray notification display failed: %s", type(exc).__name__)
        self.notification_dispatched.emit(decision)
        return decision

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Update tray tooltip and all context menu items for TR/EN language switching."""
        self._i18n = i18n
        self.show_hide_action.setText(escape_qt_mnemonic(i18n.tr("tray.show_hide")))
        self.alerts_action.setText(escape_qt_mnemonic(i18n.tr("tray.alerts")))
        self.quit_action.setText(escape_qt_mnemonic(i18n.tr("tray.quit_full")))
        self._refresh_sentinel_menu_text()
        if self.tray_icon is not None and hasattr(self.tray_icon, "setToolTip"):
            try:
                self.tray_icon.setToolTip(i18n.tr("tray.tooltip"))
            except RuntimeError:
                pass

    def shutdown(self) -> None:
        """Cleanly hide and schedule deletion of the system tray icon & menu on app exit."""
        self._shutting_down = True
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for sig in (
                self.toggle_window_requested,
                self.open_alerts_requested,
                self.quit_requested,
                self.notification_dispatched,
            ):
                try:
                    sig.disconnect()
                except (RuntimeError, TypeError):
                    pass
        if self.tray_icon is not None:
            try:
                if hasattr(self.tray_icon, "hide"):
                    self.tray_icon.hide()
                if hasattr(self.tray_icon, "setContextMenu"):
                    self.tray_icon.setContextMenu(None)
                if hasattr(self.tray_icon, "deleteLater"):
                    self.tray_icon.deleteLater()
            except RuntimeError:
                pass
            self.tray_icon = None
        if self.menu is not None:
            try:
                self.menu.clear()
                self.menu.deleteLater()
            except RuntimeError:
                pass
            self.menu = None


__all__ = [
    "ALERT_NOTIFY_SEVERITIES",
    "DEFAULT_MAX_NOTIFICATIONS_PER_WINDOW",
    "DEFAULT_RATE_WINDOW_SECONDS",
    "SmartNotificationDecision",
    "SmartNotificationEngine",
    "TrayManager",
    "is_tray_environment_available",
]
