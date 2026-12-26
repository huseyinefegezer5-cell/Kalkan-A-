"""Controlled CISA Known Exploited Vulnerabilities (KEV) catalog client.

Security invariants:
- Strictly allows HTTPS requests ONLY to `www.cisa.gov`.
- Never clears previously cached KEV data on transient outage, timeout, or malformed JSON.
- Treats KEV listing strictly as threat intelligence context, never as standalone proof of local vulnerability.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from kalkan_ai.core.exceptions import KalkanError
from kalkan_ai.core.logging import get_logger
from kalkan_ai.intelligence.bod2604_classifier import classify_kev_bod2604

_logger = get_logger("kalkan_ai.intelligence.cisa_kev")

ALLOWED_KEV_HOSTS = frozenset({"www.cisa.gov"})
DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 30.0


class CisaKevApiError(KalkanError):
    """Raised when CISA KEV catalog is unreachable or returns malformed JSON."""


def validate_kev_url(url: str) -> str:
    """Enforce HTTPS and strict host allowlist for CISA KEV feed."""
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or host not in ALLOWED_KEV_HOSTS:
        raise ValueError(
            f"İzinsiz KEV adresi reddedildi ({host or cleaned}). "
            "Yalnızca resmi HTTPS CISA KEV kaynağı (www.cisa.gov) kullanılabilir."
        )
    return cleaned


@dataclass(frozen=True)
class KevFeedSnapshot:
    """Parsed CISA KEV feed snapshot."""

    entries: dict[str, dict[str, Any]]
    date_released: str = ""
    catalog_version: str = ""
    from_memory_cache: bool = False


def parse_kev_payload(payload: Any) -> KevFeedSnapshot:
    """Validate and parse a CISA KEV catalog JSON payload."""
    if not isinstance(payload, dict):
        raise CisaKevApiError("CISA KEV yanıtı geçerli bir JSON nesnesi değil.")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise CisaKevApiError("CISA KEV yanıtında 'vulnerabilities' listesi eksik veya bozuk.")

    entries: dict[str, dict[str, Any]] = {}
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        enriched = dict(item)
        enriched["bod_26_04"] = classify_kev_bod2604(item).to_dict()
        entries[cve_id] = enriched
    return KevFeedSnapshot(
        entries=entries,
        date_released=str(payload.get("dateReleased") or ""),
        catalog_version=str(payload.get("catalogVersion") or ""),
        from_memory_cache=False,
    )


class CisaKevClient:
    """Controlled CISA KEV client with in-memory TTL caching and non-destructive error handling."""

    def __init__(
        self,
        *,
        feed_url: str = DEFAULT_KEV_URL,
        timeout: int = 20,
        memory_ttl_seconds: float = 900.0,
        max_retries: int = 2,
        backoff_seconds: float = 1.0,
        http_provider: Callable[[], requests.Session] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ):
        self.feed_url = validate_kev_url(feed_url)
        self.timeout = max(1, int(timeout))
        self.memory_ttl_seconds = max(0.0, float(memory_ttl_seconds))
        self.max_retries = max(0, min(5, int(max_retries)))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self._http_provider = http_provider
        self._default_session: requests.Session | None = None
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._snapshot: KevFeedSnapshot | None = None
        self._cached_at_mono: float = 0.0

    @property
    def http(self) -> requests.Session:
        if self._http_provider is not None:
            return self._http_provider()
        if self._default_session is None:
            self._default_session = requests.Session()
            self._default_session.headers.update({"User-Agent": "KalkanAI-SOC/2.0 (local security analysis)"})
        return self._default_session

    @property
    def last_snapshot(self) -> KevFeedSnapshot | None:
        return self._snapshot

    def fetch_kev(self, *, force_refresh: bool = False) -> KevFeedSnapshot:
        """Fetch CISA KEV catalog; preserves existing memory snapshot if network fetch fails."""
        now = self._clock()
        if (
            not force_refresh
            and self._snapshot is not None
            and (now - self._cached_at_mono) < self.memory_ttl_seconds
        ):
            return KevFeedSnapshot(
                entries=self._snapshot.entries,
                date_released=self._snapshot.date_released,
                catalog_version=self._snapshot.catalog_version,
                from_memory_cache=True,
            )

        last_error = ""
        for attempt in range(self.max_retries + 1):
            try:
                response = self.http.get(self.feed_url, timeout=self.timeout, allow_redirects=False)
                status_code = getattr(response, "status_code", 200)
                if isinstance(status_code, int) and 300 <= status_code < 400:
                    _logger.warning("CISA KEV beklenmedik HTTP %s yönlendirmesi güvenlik gereği engellendi.", status_code)
                    raise CisaKevApiError(
                        f"CISA KEV servisi beklenmedik bir yönlendirme yanıtı (HTTP {status_code}) döndürdü."
                    )
                if isinstance(status_code, int) and status_code in _RETRYABLE_STATUS_CODES:
                    headers = getattr(response, "headers", None) or {}
                    retry_after = headers.get("Retry-After") if hasattr(headers, "get") else None
                    last_error = f"CISA KEV geçici HTTP {status_code} yanıtı döndü."
                    if attempt < self.max_retries:
                        delay = self._retry_delay(retry_after, attempt)
                        _logger.warning("CISA KEV geçici hata (%s); %.2fs sonra tekrar denenecek.", status_code, delay)
                        self._sleep(delay)
                        continue
                    raise CisaKevApiError(f"CISA KEV hız sınırı/geçici hata ({status_code}) nedeniyle başarısız oldu.")

                response.raise_for_status()
                try:
                    payload = response.json()
                except (ValueError, TypeError) as exc:
                    raise CisaKevApiError(f"CISA KEV JSON yanıtı ayrıştırılamadı: {exc}") from exc

                snapshot = parse_kev_payload(payload)
                self._snapshot = snapshot
                self._cached_at_mono = self._clock()
                return snapshot
            except CisaKevApiError:
                raise
            except requests.Timeout as exc:
                _logger.warning("CISA KEV zaman aşımı (%ss)", self.timeout)
                last_error = f"CISA KEV isteği zaman aşımına uğradı ({self.timeout} sn)."
                if attempt < self.max_retries:
                    self._sleep(self._retry_delay(None, attempt))
                    continue
                raise CisaKevApiError(last_error) from exc
            except requests.HTTPError as exc:
                resp_code = getattr(getattr(exc, "response", None), "status_code", None)
                _logger.warning("CISA KEV HTTP hatası (kod=%s)", resp_code)
                last_error = (
                    f"CISA KEV servisi HTTP {resp_code} hatası döndürdü."
                    if isinstance(resp_code, int)
                    else "CISA KEV servisi beklenmedik bir HTTP hatası döndürdü."
                )
                raise CisaKevApiError(last_error) from exc
            except requests.ConnectionError as exc:
                _logger.warning("CISA KEV bağlantı hatası: %s", type(exc).__name__)
                last_error = "CISA KEV sunucusuna bağlanılamadı (internet veya DNS erişimi yok)."
                if attempt < self.max_retries:
                    self._sleep(self._retry_delay(None, attempt))
                    continue
                raise CisaKevApiError(last_error) from exc
            except requests.RequestException as exc:
                _logger.warning("CISA KEV istek hatası: %s", type(exc).__name__)
                last_error = "CISA KEV isteği ağ hatası nedeniyle tamamlanamadı."
                raise CisaKevApiError(last_error) from exc

        raise CisaKevApiError(last_error or "CISA KEV kataloğu alınamadı.")

    def _retry_delay(self, header_value: str | None, attempt: int) -> float:
        if header_value:
            try:
                sec = float(header_value.strip())
                if sec >= 0:
                    return min(sec, MAX_RETRY_AFTER_SECONDS)
            except ValueError:
                pass
        return min(self.backoff_seconds * (2 ** attempt), MAX_RETRY_AFTER_SECONDS)


__all__ = [
    "ALLOWED_KEV_HOSTS",
    "DEFAULT_KEV_URL",
    "CisaKevApiError",
    "KevFeedSnapshot",
    "CisaKevClient",
    "parse_kev_payload",
    "validate_kev_url",
]
