"""Opt-in scheduled NVD / CISA KEV threat intelligence synchronization (PAKET 5C).

Security & Reliability Invariants:
- Strictly opt-in (`enabled=False` by default): zero background network traffic unless user opts in.
- HTTPS-only + strict host allowlist (`services.nvd.nist.gov`, `www.cisa.gov`) + `allow_redirects=False`
  (blocks HTTP 3xx SSRF redirects) + bounded timeouts.
- Non-blocking lock prevents overlapping sync executions (`skipped_locked`).
- On any network, timeout, HTTP, or redirect error, the existing local SQLite CVE/KEV cache is
  preserved untouched and `last_success_at` is never overwritten.
"""
from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials

_logger = get_logger("kalkan_ai.intelligence.scheduled_sync")

INTEL_SYNC_SETTINGS_KEY = "scheduled_intel_sync_config"
ALLOWED_INTEL_SYNC_INTERVALS: tuple[int, ...] = (60, 180, 360, 720, 1440)
ALLOWED_INTEL_SYNC_HOSTS: frozenset[str] = frozenset({
    "services.nvd.nist.gov",
    "www.cisa.gov",
})


class IntelSyncSecurityError(ValueError):
    """Raised when a scheduled intel sync target violates HTTPS, allowlist, or anti-redirect rules."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_intel_sync_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] = ALLOWED_INTEL_SYNC_HOSTS,
) -> str:
    """Enforce HTTPS-only, allowlisted domain, and no IP literals or embedded credentials."""
    cleaned = str(url or "").strip()
    if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n", "\t")):
        raise IntelSyncSecurityError("Senkronizasyon URL'si boş veya geçersiz kontrol karakteri içeriyor.")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise IntelSyncSecurityError(f"Yalnızca HTTPS senkronizasyonuna izin verilir: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise IntelSyncSecurityError("Senkronizasyon URL'sinde kullanıcı bilgisi yasaktır.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise IntelSyncSecurityError("Senkronizasyon URL'sinde geçersiz port numarası.") from exc
    if port not in (None, 443):
        raise IntelSyncSecurityError(f"Standart dışı HTTPS portu reddedildi: {port}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise IntelSyncSecurityError("Geçerli alan adı bulunamadı.")
    try:
        ipaddress.ip_address(host)
        raise IntelSyncSecurityError(f"Doğrudan IP adresi reddedildi: {host}")
    except ValueError:
        pass
    if host not in {h.lower() for h in allowed_hosts}:
        raise IntelSyncSecurityError(f"İzinli istihbarat alan adları dışındaki hedef reddedildi: {host}")
    return cleaned


MAX_INTEL_RESPONSE_BYTES = 25 * 1024 * 1024  # 25 MiB safety cap


def fetch_verified_json(
    url: str,
    *,
    session: requests.Session | None = None,
    timeout: float = 20.0,
    allowed_hosts: frozenset[str] = ALLOWED_INTEL_SYNC_HOSTS,
    max_bytes: int = MAX_INTEL_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Perform a single HTTPS allowlisted GET with `allow_redirects=False` (SSRF/3xx guard) and size cap."""
    safe_url = validate_intel_sync_url(url, allowed_hosts=allowed_hosts)
    http = session or requests
    resp = http.get(safe_url, timeout=max(1.0, float(timeout)), allow_redirects=False)
    try:
        if 300 <= resp.status_code < 400:
            raise IntelSyncSecurityError(
                f"Beklenmeyen HTTP {resp.status_code} yönlendirmesi güvenlik (SSRF) gereği engellendi."
            )
        resp.raise_for_status()
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > max(1024, int(max_bytes)):
            raise ValueError(f"İstihbarat yanıt boyutu güvenlik sınırını aşıyor ({len(content)} > {max_bytes}).")
        data = resp.json()
    finally:
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass
    if not isinstance(data, dict):
        raise ValueError("İstihbarat yanıtı JSON nesnesi olmalıdır.")
    return data


@dataclass(frozen=True)
class ScheduledIntelSyncConfig:
    """Persisted opt-in configuration for periodic NVD/CISA KEV synchronization."""

    enabled: bool = False
    interval_minutes: int = 360

    def to_dict(self) -> dict[str, Any]:
        interval = (
            int(self.interval_minutes)
            if int(self.interval_minutes) in ALLOWED_INTEL_SYNC_INTERVALS
            else 360
        )
        return {
            "enabled": bool(self.enabled),
            "interval_minutes": interval,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "ScheduledIntelSyncConfig":
        if not isinstance(raw, dict):
            return cls()
        try:
            interval = int(raw.get("interval_minutes", 360))
        except (TypeError, ValueError):
            interval = 360
        if interval not in ALLOWED_INTEL_SYNC_INTERVALS:
            interval = 360
        return cls(
            enabled=bool(raw.get("enabled", False)),
            interval_minutes=interval,
        )


@dataclass(frozen=True)
class IntelSyncStatus:
    """Observable status of the scheduled NVD/CISA KEV synchronization service."""

    enabled: bool
    interval_minutes: int
    running: bool
    last_run_at: str = ""
    last_success_at: str = ""
    last_error: str = ""
    last_cve_count: int = 0
    last_kev_count: int = 0
    last_outcome: str = "idle"  # "idle" | "success" | "error" | "skipped_locked" | "skipped_disabled"

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "interval_minutes": self.interval_minutes,
            "running": self.running,
            "last_run_at": self.last_run_at,
            "last_success_at": self.last_success_at,
            "last_error": self.last_error,
            "last_cve_count": self.last_cve_count,
            "last_kev_count": self.last_kev_count,
            "last_outcome": self.last_outcome,
        }


class ScheduledIntelSyncService:
    """Concurrency-safe, opt-in NVD & CISA KEV sync coordinator preserving cache on failure."""

    def __init__(
        self,
        *,
        cve_analyzer: Any | None = None,
        sync_fn: Callable[[], tuple[int, int]] | None = None,
        nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        config: ScheduledIntelSyncConfig | None = None,
    ):
        self._cve_analyzer = cve_analyzer
        self._sync_fn = sync_fn
        self.nvd_url = validate_intel_sync_url(nvd_url)
        self.kev_url = validate_intel_sync_url(kev_url)
        self._config = config or ScheduledIntelSyncConfig()
        self._run_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._running = False
        self._last_run_at = ""
        self._last_success_at = ""
        self._last_error = ""
        self._last_cve_count = 0
        self._last_kev_count = 0
        self._last_outcome = "idle"

    @property
    def config(self) -> ScheduledIntelSyncConfig:
        with self._state_lock:
            return self._config

    def update_config(self, config: ScheduledIntelSyncConfig) -> ScheduledIntelSyncConfig:
        norm = ScheduledIntelSyncConfig.from_dict(config.to_dict())
        with self._state_lock:
            self._config = norm
        return norm

    def status(self) -> IntelSyncStatus:
        with self._state_lock:
            return IntelSyncStatus(
                enabled=self._config.enabled,
                interval_minutes=self._config.interval_minutes,
                running=self._running,
                last_run_at=self._last_run_at,
                last_success_at=self._last_success_at,
                last_error=self._last_error,
                last_cve_count=self._last_cve_count,
                last_kev_count=self._last_kev_count,
                last_outcome=self._last_outcome,
            )

    def run_once(self, *, force: bool = False) -> IntelSyncStatus:
        """Execute one guarded sync cycle; preserves last successful cache on any error."""
        with self._state_lock:
            if not force and not self._config.enabled:
                self._last_outcome = "skipped_disabled"
                return self.status()

        if not self._run_lock.acquire(blocking=False):
            with self._state_lock:
                self._last_outcome = "skipped_locked"
                return self.status()

        started_at = _now_iso()
        with self._state_lock:
            self._running = True
            self._last_run_at = started_at

        try:
            validate_intel_sync_url(self.nvd_url)
            validate_intel_sync_url(self.kev_url)
            if self._sync_fn is not None:
                cve_cnt, kev_cnt = self._sync_fn()
            elif self._cve_analyzer is not None:
                res = self._cve_analyzer.search_latest_cves(days=30, limit=50, online=True)
                cve_cnt = len(getattr(res, "records", ()) or ())
                kev_cnt = sum(1 for r in (getattr(res, "records", ()) or ()) if isinstance(r, dict) and r.get("kev_listed"))
            else:
                cve_cnt, kev_cnt = 0, 0

            with self._state_lock:
                self._last_cve_count = max(0, int(cve_cnt))
                self._last_kev_count = max(0, int(kev_cnt))
                self._last_success_at = _now_iso()
                self._last_error = ""
                self._last_outcome = "success"
        except Exception as exc:
            safe_err = redact_credentials(str(exc))
            _logger.warning("Zamanlanmış istihbarat senkronizasyonu başarısız (önbellek korundu): %s", safe_err)
            with self._state_lock:
                self._last_error = safe_err
                self._last_outcome = "error"
        finally:
            with self._state_lock:
                self._running = False
            self._run_lock.release()

        return self.status()


__all__ = [
    "ALLOWED_INTEL_SYNC_HOSTS",
    "ALLOWED_INTEL_SYNC_INTERVALS",
    "INTEL_SYNC_SETTINGS_KEY",
    "IntelSyncSecurityError",
    "IntelSyncStatus",
    "ScheduledIntelSyncConfig",
    "ScheduledIntelSyncService",
    "fetch_verified_json",
    "validate_intel_sync_url",
]
