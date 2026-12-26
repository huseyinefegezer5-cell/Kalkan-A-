"""Runtime TR/EN I18nController backed by SettingsRepository with idempotent signal emission."""
from __future__ import annotations

import logging
from typing import Any

import warnings
from PySide6.QtCore import QObject, Signal

from kalkan_ai.core.i18n import DEFAULT_LANGUAGE, I18nManager
from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log
from kalkan_ai.database.repositories.settings_repo import SettingsRepository

logger = logging.getLogger(__name__)

LANGUAGE_SETTINGS_KEY = "ui_language"


class I18nController(QObject):
    """Coordinates runtime language switches, SQLite persistence, and safe Qt signal lifecycle."""

    language_changed = Signal(str)

    def __init__(
        self,
        *,
        settings_repo: SettingsRepository | None = None,
        i18n: I18nManager | None = None,
        initial_language: str | None = None,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._settings_repo = settings_repo
        resolved_lang = (
            I18nManager.normalize_language(initial_language)
            if initial_language is not None
            else self._load_saved_language()
        )
        if i18n is not None:
            self._i18n = i18n
            self._i18n.set_language(resolved_lang)
        else:
            self._i18n = I18nManager(language=resolved_lang)

    def _load_saved_language(self) -> str:
        if self._settings_repo is None:
            return DEFAULT_LANGUAGE
        try:
            saved = self._settings_repo.get(LANGUAGE_SETTINGS_KEY, DEFAULT_LANGUAGE)
        except Exception:
            return DEFAULT_LANGUAGE
        return I18nManager.normalize_language(saved)

    def _persist_language(self, lang: str) -> None:
        if self._settings_repo is None:
            return
        try:
            self._settings_repo.set(LANGUAGE_SETTINGS_KEY, lang)
        except Exception as exc:
            logger.debug("Could not persist language setting: %s", sanitize_exception_for_log(exc))

    @property
    def i18n(self) -> I18nManager:
        return self._i18n

    @property
    def language(self) -> str:
        return self._i18n.language

    def tr(self, key: str, **kwargs: Any) -> str:
        return self._i18n.tr(key, **kwargs)

    def set_language(self, lang: str, *, persist: bool = True) -> str:
        """Switch language idempotently; emits language_changed ONLY when language actually changes."""
        target = I18nManager.normalize_language(lang)
        if target == self._i18n.language:
            return target
        self._i18n.set_language(target)
        if persist:
            self._persist_language(target)
        self.language_changed.emit(target)
        return target

    def toggle_language(self, *, persist: bool = True) -> str:
        """Toggle between Turkish ('tr') and English ('en')."""
        next_lang = "en" if self._i18n.language == "tr" else "tr"
        return self.set_language(next_lang, persist=persist)

    def rebind_settings_repo(self, settings_repo: SettingsRepository | None) -> None:
        """Rebind the backing SettingsRepository (used during Demo Mode isolation)."""
        self._settings_repo = settings_repo

    def disconnect_all(self) -> None:
        """Safely disconnect all receivers from language_changed during window teardown."""
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                self.language_changed.disconnect()
        except (RuntimeError, TypeError):
            pass


__all__ = ["I18nController", "LANGUAGE_SETTINGS_KEY"]
