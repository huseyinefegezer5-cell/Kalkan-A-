"""Windows Credential Manager (keyring) store for external Threat Intel API keys (PAKET 2B / 2B.1).

Security Invariants:
- API keys are stored ONLY in OS keyring (Windows Credential Manager).
- Keys are NEVER written to SQLite, JSON config files, logs, exceptions, or audit details.
- Raw API keys are NEVER cached in memory; only masked status metadata (`has_key`, `masked_hint`)
  is cached and invalidated on every set/delete operation.
- Portable profile isolation is enforced via `AppConfig.threat_intel_keyring_service`.
- If OS keyring write/delete succeeds but SQLite `log_audit` fails, a compensating keyring restore
  is executed; if compensation also fails, an explicit secret-free error is raised (never swallowed).
- Missing keys for disabled providers return None without raising an error.
"""
from __future__ import annotations

import threading

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from kalkan_ai.core.config import INSTALLED_THREAT_INTEL_KEYRING_SERVICE
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository

ALLOWED_KEY_SOURCES: frozenset[str] = frozenset({"virustotal", "abuseipdb"})


def _normalize_source_key(source_key: str) -> str:
    key = (source_key or "").strip().lower()
    if key not in ALLOWED_KEY_SOURCES:
        raise ValueError(f"Desteklenmeyen harici API anahtarı kaynağı: {source_key!r}")
    return key


def _format_masked_hint(secret: str | None) -> str:
    if not secret:
        return "Ayarlanmamış"
    if len(secret) <= 6:
        return "Tanımlı (••••)"
    return f"Tanımlı (••••{secret[-4:]})"


class ThreatIntelCredentialStore:
    """Portable-isolated OS keyring wrapper for VirusTotal and AbuseIPDB API keys."""

    def __init__(
        self,
        *,
        service_name: str = INSTALLED_THREAT_INTEL_KEYRING_SERVICE,
        analysis_repo: AnalysisRepository | None = None,
    ):
        self.service_name = (service_name or INSTALLED_THREAT_INTEL_KEYRING_SERVICE).strip()
        self.analysis_repo = analysis_repo
        self._meta_lock = threading.Lock()
        # Caches ONLY non-secret UI metadata: source_key -> (has_key, masked_hint)
        self._meta_cache: dict[str, tuple[bool, str]] = {}

    def invalidate_cache(self, source_key: str | None = None) -> None:
        with self._meta_lock:
            if source_key is None:
                self._meta_cache.clear()
            else:
                self._meta_cache.pop((source_key or "").strip().lower(), None)

    def get_api_key(self, source_key: str) -> str | None:
        """Retrieve an API key directly from Windows Credential Manager (never cached in RAM)."""
        key = _normalize_source_key(source_key)
        try:
            secret = keyring.get_password(self.service_name, key)
        except KeyringError:
            return None
        cleaned = (secret or "").strip()
        return cleaned or None

    def _get_or_load_meta(self, source_key: str) -> tuple[bool, str]:
        key = _normalize_source_key(source_key)
        with self._meta_lock:
            cached = self._meta_cache.get(key)
        if cached is not None:
            return cached
        secret = self.get_api_key(key)
        meta = (secret is not None, _format_masked_hint(secret))
        with self._meta_lock:
            self._meta_cache[key] = meta
        return meta

    def has_api_key(self, source_key: str) -> bool:
        return self._get_or_load_meta(source_key)[0]

    def masked_key_hint(self, source_key: str) -> str:
        """Return a safe UI display hint without ever exposing or caching the full API key."""
        return self._get_or_load_meta(source_key)[1]

    def set_api_key(
        self,
        source_key: str,
        api_key: str,
        *,
        actor: str = "desktop_user",
    ) -> None:
        """Store an API key in OS keyring and log audit; compensate keyring on audit failure."""
        key = _normalize_source_key(source_key)
        clean_secret = (api_key or "").strip()
        if not clean_secret:
            raise ValueError("API anahtarı boş olamaz.")
        if any(ch in clean_secret for ch in ("\r", "\n", "\x00")) or len(clean_secret) > 512:
            raise ValueError("API anahtarı geçersiz karakter veya uzunluk içeriyor.")

        previous_secret = self.get_api_key(key)
        try:
            keyring.set_password(self.service_name, key, clean_secret)
        except KeyringError as exc:
            raise RuntimeError("Windows Kimlik Bilgisi Yöneticisi'ne API anahtarı kaydedilemedi.") from exc

        self.invalidate_cache(key)
        if self.analysis_repo is not None:
            try:
                self.analysis_repo.log_audit(
                    action="threat_source_api_key_updated",
                    actor=(actor or "desktop_user").strip()[:40] or "desktop_user",
                    target_type="threat_source",
                    target_id=key,
                    details={"source_key": key, "configured": True},
                )
            except Exception as audit_exc:
                # Compensate OS keyring back to previous state so key change is never un-audited
                try:
                    if previous_secret is not None:
                        keyring.set_password(self.service_name, key, previous_secret)
                    else:
                        try:
                            keyring.delete_password(self.service_name, key)
                        except PasswordDeleteError:
                            pass
                    self.invalidate_cache(key)
                except Exception as comp_exc:
                    self.invalidate_cache(key)
                    raise RuntimeError(
                        "API anahtarı denetim kaydı yazılamadı ve Windows Kimlik Bilgisi Yöneticisi "
                        "geri alma (telafi) işlemi de başarısız oldu. Lütfen anahtar durumunu kontrol edin."
                    ) from comp_exc
                raise RuntimeError(
                    "API anahtarı denetim kaydı yazılamadığı için işlem geri alındı."
                ) from audit_exc

    def delete_api_key(
        self,
        source_key: str,
        *,
        actor: str = "desktop_user",
    ) -> bool:
        """Remove an API key from OS keyring and log audit; compensate keyring on audit failure."""
        key = _normalize_source_key(source_key)
        previous_secret = self.get_api_key(key)
        removed = False
        try:
            keyring.delete_password(self.service_name, key)
            removed = True
        except PasswordDeleteError:
            removed = False
        except KeyringError as exc:
            raise RuntimeError("Windows Kimlik Bilgisi Yöneticisi'nden API anahtarı silinemedi.") from exc

        self.invalidate_cache(key)
        if self.analysis_repo is not None:
            try:
                self.analysis_repo.log_audit(
                    action="threat_source_api_key_deleted",
                    actor=(actor or "desktop_user").strip()[:40] or "desktop_user",
                    target_type="threat_source",
                    target_id=key,
                    details={"source_key": key, "configured": False, "removed": removed},
                )
            except Exception as audit_exc:
                if removed and previous_secret is not None:
                    try:
                        keyring.set_password(self.service_name, key, previous_secret)
                        self.invalidate_cache(key)
                    except Exception as comp_exc:
                        self.invalidate_cache(key)
                        raise RuntimeError(
                            "API anahtarı silme denetim kaydı yazılamadı ve önceki anahtar geri yüklenemedi."
                        ) from comp_exc
                raise RuntimeError(
                    "API anahtarı silme denetim kaydı yazılamadığı için işlem geri alındı."
                ) from audit_exc
        return removed


__all__ = ["ALLOWED_KEY_SOURCES", "ThreatIntelCredentialStore"]
