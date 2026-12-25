"""Controlled NVD API 2.0 client with endpoint allowlisting, timeout, rate-limit backoff, and secret redaction.

Security invariants:
- Strictly allows HTTPS requests ONLY to `services.nvd.nist.gov`.
- Never writes API keys or credentials to logs or exception messages.
- Defensively parses malformed/partial JSON without crashing or corrupting local cache.
- Never modifies OS configuration or installs patches.
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from kalkan_ai.core.exceptions import KalkanError
from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials

_logger = get_logger("kalkan_ai.intelligence.nvd")

ALLOWED_NVD_HOSTS = frozenset({"services.nvd.nist.gov"})
DEFAULT_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_CPES_PER_CVE = 50
MAX_RETRY_AFTER_SECONDS = 30.0
_RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
CVE_ID_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def normalize_exact_cve_id(keyword: str) -> str | None:
    """Return normalized uppercase CVE ID iff input strictly matches ^CVE-\\d{4}-\\d{4,}$."""
    cleaned = (keyword or "").strip().upper()
    if cleaned and CVE_ID_EXACT_RE.fullmatch(cleaned):
        return cleaned
    return None


def detect_cve_record_status(vuln_status: str = "", cve_tags: Any = None, description: str = "") -> str:
    """Deterministically classify NVD record status as REJECTED, DISPUTED, or ACTIVE."""
    vs_upper = (vuln_status or "").strip().upper()
    desc_lower = (description or "").strip().lower()

    if vs_upper == "REJECTED" or desc_lower.startswith("rejected reason:") or "** rejected **" in desc_lower:
        return "REJECTED"

    tag_tokens: set[str] = set()
    if isinstance(cve_tags, list):
        for entry in cve_tags:
            if isinstance(entry, str):
                tag_tokens.add(entry.strip().lower())
            elif isinstance(entry, dict):
                tags = entry.get("tags")
                if isinstance(tags, list):
                    for t in tags:
                        if isinstance(t, str):
                            tag_tokens.add(t.strip().lower())

    if vs_upper == "DISPUTED" or "disputed" in tag_tokens or "** disputed **" in desc_lower:
        return "DISPUTED"

    return "ACTIVE"


class NvdApiError(KalkanError):
    """Raised when NVD API 2.0 is unreachable, rate-limited beyond retries, or returns malformed data."""


def validate_nvd_url(url: str) -> str:
    """Enforce HTTPS and strict host allowlist for NVD API 2.0."""
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or host not in ALLOWED_NVD_HOSTS:
        raise ValueError(
            f"İzinsiz tehdit istihbaratı adresi reddedildi ({host or cleaned}). "
            "Yalnızca resmi HTTPS NVD API 2.0 (services.nvd.nist.gov) kullanılabilir."
        )
    return cleaned


def _parse_retry_after(header_value: str | None, attempt: int, base_backoff: float) -> float:
    if header_value:
        try:
            seconds = float(header_value.strip())
            if seconds >= 0:
                return min(seconds, MAX_RETRY_AFTER_SECONDS)
        except ValueError:
            pass
    return min(base_backoff * (2 ** attempt), MAX_RETRY_AFTER_SECONDS)


def _extract_cvss(metrics: dict[str, Any]) -> dict[str, Any] | None:
    """Extract CVSS score, severity, and version independently from KEV status."""
    if not isinstance(metrics, dict):
        return None
    for metric_group in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_group)
        if not isinstance(entries, list) or not entries:
            continue
        first = entries[0]
        if not isinstance(first, dict):
            continue
        data = first.get("cvssData")
        if not isinstance(data, dict):
            continue
        raw_score = data.get("baseScore")
        score: float | None = None
        if raw_score is not None:
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                score = None
        severity = data.get("baseSeverity") or first.get("baseSeverity") or ""
        version = data.get("version") or ""
        return {
            "score": score,
            "severity": str(severity) if severity is not None else "",
            "version": str(version) if version is not None else "",
        }
    return None


def _extract_affected_cpes(configurations: Any) -> list[dict[str, Any]]:
    """Defensively extract bounded vulnerable CPE match ranges from NVD configurations."""
    if not isinstance(configurations, list):
        return []
    affected: list[dict[str, Any]] = []
    for node in configurations:
        if not isinstance(node, dict):
            continue
        pending = list(node.get("nodes") or []) if isinstance(node.get("nodes"), list) else []
        while pending and len(affected) < MAX_CPES_PER_CVE:
            item = pending.pop()
            if not isinstance(item, dict):
                continue
            children = item.get("children")
            if isinstance(children, list):
                pending.extend(children)
            matches = item.get("cpeMatch")
            if not isinstance(matches, list):
                continue
            for match in matches:
                if len(affected) >= MAX_CPES_PER_CVE:
                    break
                if isinstance(match, dict) and match.get("vulnerable"):
                    entry = {
                        key: match.get(key)
                        for key in (
                            "criteria",
                            "versionStartIncluding",
                            "versionStartExcluding",
                            "versionEndIncluding",
                            "versionEndExcluding",
                        )
                        if match.get(key) is not None
                    }
                    if entry.get("criteria"):
                        affected.append(entry)
    return affected


def parse_nvd_payload(payload: Any, *, retrieved_at: str | None = None) -> list[dict[str, Any]]:
    """Validate and parse an NVD API 2.0 JSON payload into normalized records."""
    if not isinstance(payload, dict):
        raise NvdApiError("NVD API yanıtı geçerli bir JSON nesnesi değil.")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise NvdApiError("NVD API yanıtında 'vulnerabilities' listesi eksik veya bozuk.")

    ts = retrieved_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    records: list[dict[str, Any]] = []
    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        cve = entry.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        descriptions = cve.get("descriptions")
        description = ""
        if isinstance(descriptions, list):
            description = next(
                (
                    str(d.get("value", ""))
                    for d in descriptions
                    if isinstance(d, dict) and d.get("lang") == "en"
                ),
                "",
            )
            if not description:
                description = next(
                    (str(d.get("value", "")) for d in descriptions if isinstance(d, dict) and d.get("value")),
                    "",
                )
        cvss = _extract_cvss(cve.get("metrics") or {})
        affected_products = _extract_affected_cpes(cve.get("configurations"))
        vuln_status = str(cve.get("vulnStatus") or "").strip()
        record_status = detect_cve_record_status(vuln_status, cve.get("cveTags"), description)
        records.append(
            {
                "id": cve_id,
                "description": description,
                "affected_products": affected_products,
                "published": str(cve.get("published") or ""),
                "modified": str(cve.get("lastModified") or ""),
                "cvss": cvss,
                "vuln_status": vuln_status,
                "record_status": record_status,
                "retrieved_at": ts,
                "source": "NVD API 2.0",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )
    return records


class NvdClient:
    """Controlled NVD CVE API 2.0 client with timeout, retry/backoff, and API-key redaction."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_NVD_URL,
        timeout: int = 20,
        max_retries: int = 2,
        backoff_seconds: float = 1.0,
        api_key: str | None = None,
        http_provider: Callable[[], requests.Session] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.base_url = validate_nvd_url(base_url)
        self.timeout = max(1, int(timeout))
        self.max_retries = max(0, min(5, int(max_retries)))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self._api_key = (api_key if api_key is not None else os.getenv("NVD_API_KEY", "")).strip()
        self._http_provider = http_provider
        self._default_session: requests.Session | None = None
        self._sleep = sleep_fn

    @property
    def http(self) -> requests.Session:
        if self._http_provider is not None:
            return self._http_provider()
        if self._default_session is None:
            self._default_session = requests.Session()
            self._default_session.headers.update({"User-Agent": "KalkanAI-SOC/2.0 (local security analysis)"})
        return self._default_session

    def _safe_error(self, message: str, *, raw_exc: BaseException | None = None) -> str:
        cleaned = redact_credentials(message, self._api_key)
        if raw_exc is not None and self._api_key and self._api_key in str(raw_exc) and "***" not in cleaned:
            cleaned = f"{cleaned} (kimlik bilgisi maskelendi: ***)"
        return cleaned

    def fetch_cves(self, keyword: str = "", limit: int = 15, latest: bool = False) -> list[dict[str, Any]]:
        """Query NVD API 2.0 using exact `cveId` for valid CVE IDs or `keywordSearch` for general queries."""
        exact_cve_id = normalize_exact_cve_id(keyword)
        if exact_cve_id is not None:
            # NVD API 2.0 requires `cveId` without `keywordSearch` or date range filters.
            params: dict[str, Any] = {"cveId": exact_cve_id}
        else:
            params = {"resultsPerPage": min(max(int(limit), 1), 50)}
            clean_kw = (keyword or "").strip()[:200]
            if clean_kw:
                params["keywordSearch"] = clean_kw
            if latest:
                end = datetime.now(timezone.utc)
                params["pubStartDate"] = (end - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000")
                params["pubEndDate"] = end.strftime("%Y-%m-%dT%H:%M:%S.000")

        req_kwargs: dict[str, Any] = {"params": params, "timeout": self.timeout, "allow_redirects": False}
        if self._api_key:
            req_kwargs["headers"] = {"apiKey": self._api_key}

        last_error = ""
        for attempt in range(self.max_retries + 1):
            try:
                response = self.http.get(self.base_url, **req_kwargs)
                status_code = getattr(response, "status_code", 200)
                if isinstance(status_code, int) and 300 <= status_code < 400:
                    _logger.warning("NVD API beklenmedik HTTP %s yönlendirmesi güvenlik gereği engellendi.", status_code)
                    raise NvdApiError(
                        self._safe_error(f"NVD API beklenmedik bir yönlendirme yanıtı (HTTP {status_code}) döndürdü.")
                    )
                if isinstance(status_code, int) and status_code in _RETRYABLE_STATUS_CODES:
                    headers = getattr(response, "headers", None) or {}
                    retry_after = headers.get("Retry-After") if hasattr(headers, "get") else None
                    last_error = f"NVD API geçici HTTP {status_code} yanıtı döndü."
                    if attempt < self.max_retries:
                        delay = _parse_retry_after(retry_after, attempt, self.backoff_seconds)
                        _logger.warning("NVD API rate-limit/geçici hata (%s); %.2fs sonra tekrar denenecek.", status_code, delay)
                        self._sleep(delay)
                        continue
                    raise NvdApiError(self._safe_error(f"NVD API hız sınırı/geçici hata ({status_code}) nedeniyle başarısız oldu."))

                response.raise_for_status()
                try:
                    payload = response.json()
                except (ValueError, TypeError) as exc:
                    raise NvdApiError(self._safe_error(f"NVD API JSON yanıtı ayrıştırılamadı: {exc}")) from exc
                parsed_records = parse_nvd_payload(payload)
                if exact_cve_id is not None:
                    return [r for r in parsed_records if str(r.get("id", "")).upper() == exact_cve_id]
                return parsed_records
            except NvdApiError:
                raise
            except requests.Timeout as exc:
                _logger.warning("NVD API zaman aşımı (%ss): %s", self.timeout, self._safe_error(type(exc).__name__))
                last_error = self._safe_error(f"NVD API isteği zaman aşımına uğradı ({self.timeout} sn).", raw_exc=exc)
                if attempt < self.max_retries:
                    self._sleep(_parse_retry_after(None, attempt, self.backoff_seconds))
                    continue
                raise NvdApiError(last_error) from exc
            except requests.HTTPError as exc:
                resp_code = getattr(getattr(exc, "response", None), "status_code", None)
                _logger.warning("NVD API HTTP hatası (kod=%s)", resp_code)
                last_error = (
                    f"NVD API servisi HTTP {resp_code} hatası döndürdü."
                    if isinstance(resp_code, int)
                    else "NVD API servisi beklenmedik bir HTTP hatası döndürdü."
                )
                raise NvdApiError(self._safe_error(last_error, raw_exc=exc)) from exc
            except requests.ConnectionError as exc:
                _logger.warning("NVD API bağlantı hatası: %s", self._safe_error(type(exc).__name__))
                last_error = self._safe_error(
                    "NVD API sunucusuna bağlanılamadı (internet veya DNS erişimi yok).",
                    raw_exc=exc,
                )
                if attempt < self.max_retries:
                    self._sleep(_parse_retry_after(None, attempt, self.backoff_seconds))
                    continue
                raise NvdApiError(last_error) from exc
            except requests.RequestException as exc:
                _logger.warning("NVD API istek hatası: %s", self._safe_error(type(exc).__name__))
                last_error = self._safe_error("NVD API isteği ağ hatası nedeniyle tamamlanamadı.", raw_exc=exc)
                raise NvdApiError(last_error) from exc

        raise NvdApiError(self._safe_error(last_error or "NVD API isteği tamamlanamadı."))


__all__ = [
    "ALLOWED_NVD_HOSTS",
    "CVE_ID_EXACT_RE",
    "DEFAULT_NVD_URL",
    "MAX_CPES_PER_CVE",
    "NvdApiError",
    "NvdClient",
    "detect_cve_record_status",
    "normalize_exact_cve_id",
    "parse_nvd_payload",
    "validate_nvd_url",
]
