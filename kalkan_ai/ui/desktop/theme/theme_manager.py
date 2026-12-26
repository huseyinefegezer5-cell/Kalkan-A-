"""Runtime Light/Dark ThemeManager with persistent preference via existing SettingsRepository."""
from __future__ import annotations

import logging
from PySide6.QtCore import QObject, QSettings, Signal
from PySide6.QtWidgets import QApplication, QWidget

from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.ui.desktop.theme.stylesheet import apply_windows_dwm_theme, build_stylesheet
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS, ThemeMode, ThemeTokens

logger = logging.getLogger(__name__)

THEME_SETTINGS_KEY = "ui_theme"
_STYLESHEET_CACHE: dict[ThemeMode, str] = {}


def _get_cached_stylesheet(tokens: ThemeTokens) -> str:
    qss = _STYLESHEET_CACHE.get(tokens.mode)
    if qss is None:
        qss = build_stylesheet(tokens)
        _STYLESHEET_CACHE[tokens.mode] = qss
    return qss


class ThemeManager(QObject):
    """Manages instant Light <-> Dark transitions, QSS updates, DWM titlebar tinting, and persistence."""

    theme_changed = Signal(object)  # emits ThemeTokens

    def __init__(
        self,
        *,
        settings_repo: SettingsRepository | None = None,
        initial_mode: ThemeMode | None = None,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._settings_repo = settings_repo
        self._mode: ThemeMode = initial_mode or self._load_saved_mode()
        self._tracked_windows: list[QWidget] = []

    def _load_saved_mode(self) -> ThemeMode:
        if self._settings_repo is not None:
            try:
                saved = str(self._settings_repo.get(THEME_SETTINGS_KEY, "") or "").strip().lower()
                if saved == ThemeMode.DARK.value:
                    return ThemeMode.DARK
                if saved == ThemeMode.LIGHT.value:
                    return ThemeMode.LIGHT
            except Exception as exc:
                logger.debug("Could not load theme from settings repo: %s", sanitize_exception_for_log(exc))
            # When an explicit SettingsRepository is bound (app DB or isolated test DB),
            # never leak or inherit global QSettings registry state.
            return ThemeMode.LIGHT
        try:
            qsettings = QSettings("KalkanAI", "DesktopUI")
            saved_q = str(qsettings.value(THEME_SETTINGS_KEY, "") or "").strip().lower()
            if saved_q == ThemeMode.DARK.value:
                return ThemeMode.DARK
        except Exception as exc:
            logger.debug("Could not load theme from QSettings: %s", sanitize_exception_for_log(exc))
        return ThemeMode.LIGHT

    def _persist_mode(self, mode: ThemeMode) -> None:
        if self._settings_repo is not None:
            try:
                self._settings_repo.set(THEME_SETTINGS_KEY, mode.value)
            except Exception as exc:
                logger.debug("Could not persist theme to settings repo: %s", sanitize_exception_for_log(exc))
            return
        try:
            qsettings = QSettings("KalkanAI", "DesktopUI")
            qsettings.setValue(THEME_SETTINGS_KEY, mode.value)
        except Exception as exc:
            logger.debug("Could not persist theme to QSettings: %s", sanitize_exception_for_log(exc))

    @property
    def mode(self) -> ThemeMode:
        return self._mode

    @property
    def tokens(self) -> ThemeTokens:
        return DARK_TOKENS if self._mode == ThemeMode.DARK else LIGHT_TOKENS

    def attach_window(self, window: QWidget) -> None:
        if window not in self._tracked_windows:
            self._tracked_windows.append(window)
        apply_windows_dwm_theme(window, self._mode)

    def rebind_settings_repo(self, settings_repo: SettingsRepository | None) -> None:
        """Rebind the backing SettingsRepository (used during Demo Mode isolation)."""
        self._settings_repo = settings_repo

    def apply(self, *, app: QApplication | None = None, force: bool = False) -> ThemeTokens:
        tokens = self.tokens
        target_app = app or QApplication.instance()
        if isinstance(target_app, QApplication):
            qss = _get_cached_stylesheet(tokens)
            if force or target_app.styleSheet() != qss:
                target_app.setStyleSheet(qss)
        for win in list(self._tracked_windows):
            try:
                apply_windows_dwm_theme(win, self._mode)
                win.update()
            except RuntimeError:
                self._tracked_windows.remove(win)
        self.theme_changed.emit(tokens)
        return tokens

    def apply_theme(
        self,
        app: QApplication | None = None,
        mode: ThemeMode | str | None = None,
        *,
        force: bool = False,
    ) -> ThemeTokens:
        """Apply Light/Dark theme idempotently with in-memory QSS cache (skips setStyleSheet if unchanged)."""
        if mode is not None:
            if isinstance(mode, ThemeMode):
                self._mode = mode
            else:
                norm = str(mode).strip().lower()
                self._mode = ThemeMode.DARK if norm == ThemeMode.DARK.value else ThemeMode.LIGHT
        return self.apply(app=app, force=force)

    def set_mode(self, mode: ThemeMode, *, persist: bool = True) -> ThemeTokens:
        self._mode = mode
        if persist:
            self._persist_mode(mode)
        return self.apply()

    def toggle(self) -> ThemeTokens:
        next_mode = ThemeMode.DARK if self._mode == ThemeMode.LIGHT else ThemeMode.LIGHT
        return self.set_mode(next_mode, persist=True)


__all__ = ["THEME_SETTINGS_KEY", "ThemeManager"]
