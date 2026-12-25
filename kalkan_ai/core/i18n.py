"""Zero-dependency JSON-backed TR/EN internationalization manager (PAKET 3A)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kalkan_ai.core.resources import resource_path

SUPPORTED_LANGUAGES: tuple[str, ...] = ("tr", "en")
DEFAULT_LANGUAGE: str = "tr"


class _SafeFormatDict(dict):
    """Preserves missing format placeholders verbatim instead of raising KeyError."""

    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


class I18nManager:
    """Loads UTF-8 JSON locale catalogs via resource_path() with fault-tolerant tr() fallback."""

    def __init__(
        self,
        *,
        language: str = DEFAULT_LANGUAGE,
        locales_dir: Path | None = None,
    ):
        self._locales_dir: Path = (
            Path(locales_dir) if locales_dir is not None else resource_path("kalkan_ai", "locales")
        )
        self._catalogs: dict[str, dict[str, str]] = {}
        for lang_code in SUPPORTED_LANGUAGES:
            self._catalogs[lang_code] = self._load_catalog(lang_code)
        self._language: str = self.normalize_language(language)

    @staticmethod
    def normalize_language(lang: Any) -> str:
        """Normalize language codes to SUPPORTED_LANGUAGES, falling back safely to 'tr'."""
        raw = str(lang or "").strip().lower().replace("_", "-")
        if not raw:
            return DEFAULT_LANGUAGE
        primary = raw.split("-", 1)[0]
        if primary in SUPPORTED_LANGUAGES:
            return primary
        return DEFAULT_LANGUAGE

    def _load_catalog(self, lang_code: str) -> dict[str, str]:
        path = self._locales_dir / f"{lang_code}.json"
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}

    @property
    def language(self) -> str:
        return self._language

    @property
    def locales_dir(self) -> Path:
        return self._locales_dir

    def set_language(self, lang: str) -> str:
        """Switch active language safely; unsupported codes normalize to 'tr'."""
        self._language = self.normalize_language(lang)
        return self._language

    def keys_for(self, lang: str) -> frozenset[str]:
        """Return loaded translation keys for a language code."""
        code = self.normalize_language(lang)
        return frozenset(self._catalogs.get(code, {}).keys())

    def tr(self, key: str, **kwargs: Any) -> str:
        """Translate key with fallback chain (active -> 'tr' -> key) and fault-tolerant formatting."""
        clean_key = str(key or "")
        if not clean_key:
            return ""
        active_map = self._catalogs.get(self._language, {})
        template = active_map.get(clean_key)
        if template is None:
            template = self._catalogs.get(DEFAULT_LANGUAGE, {}).get(clean_key)
        if template is None:
            template = clean_key
        if not kwargs:
            return template
        try:
            return template.format_map(_SafeFormatDict(kwargs))
        except (ValueError, KeyError, IndexError, TypeError):
            return template


__all__ = ["DEFAULT_LANGUAGE", "I18nManager", "SUPPORTED_LANGUAGES"]
