"""Hardened read-only External Reputation HTTP client for VirusTotal v3 and AbuseIPDB v2 (PAKET 2B).

Security Invariants:
- Strictly HTTPS GET requests ONLY (zero POST/PUT/DELETE, zero file uploads, zero URL scan submissions).
- Strict host allowlist: ONLY `www.virustotal.com` and `api.abuseipdb.com`.
- Redirects strictly disabled (`allow_redirects=False`) with explicit 3xx rejection.
- Streaming response size strictly bounded to `MAX_RESPONSE_BYTES` (2 MB).
- JSON nesting depth strictly bounded to `MAX_JSON_DEPTH` (16).
- Mandatory single-use consent consumption via `LookupConsentBroker.consume_consent()` before EVERY network request.
- API keys sent strictly in headers (`x-apikey` for VirusTotal, `Key` for AbuseIPDB), NEVER in URLs, logs, or errors.
- VirusTotal HTTP 404 is cached as `UNKNOWN` for 1 hour and NEVER treated as proof of benignity.
- External verdicts are advisory evidence ONLY and NEVER modify deterministic risk scores (`final_score = det_score`).
"""
from __future__ import annotations

import base64
import json
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import requests

from kalkan_ai.core.exceptions import KalkanError
from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials, redact_sensitive_preview
from kalkan_ai.core.schemas import IocType
from kalkan_ai.intelligence.consent_broker import ConsentGrant, LookupConsentBroker
from kalkan_ai.intelligence.offline_feed_importer import normalize_and_validate_ioc

_logger = get_logger("kalkan_ai.intelligence.external_reputation")

ALLOWED_REPUTATION_HOSTS: frozenset[str] = frozenset({
    "www.virustotal.com",
    "api.abuseipdb.com",
})

PROVIDER_HOSTS: dict[str, str] = {
    "virustotal": "www.virustotal.com",
    "abuseipdb": "api.abuseipdb.com",
}

PROVIDER_SUPPORTED_IOC_TYPES: dict[str, frozenset[IocType]] = {
    "virustotal": frozenset({IocType.IP, IocType.DOMAIN, IocType.URL, IocType.SHA256}),
    "abuseipdb": frozenset({IocType.IP}),
}

MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB hard cap
MAX_JSON_DEPTH = 16
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 1
DEFAULT_MIN_INTERVAL_SECONDS = 1.0
VIRUSTOTAL_404_TTL_HOURS = 1.0
_RETRYABLE_STATUS_CODES = frozenset({502, 503, 504})


class ExternalReputationError(KalkanError):
    """Raised when an external reputation lookup fails due to network, auth, limit, or schema issues."""


@dataclass(frozen=True)
class ExternalReputationResult:
    """Normalized advisory reputation result from an external threat intelligence provider."""

    source_key: str
    verdict: str
    confidence: float
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    ttl_hours_override: float | None = None
    not_found: bool = False


def validate_reputation_url(url: str, *, expected_host: str | None = None) -> str:
    """Enforce HTTPS, no embedded credentials, and strict host allowlist."""
    cleaned = (url or "").strip()
    parsed = urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or parsed.username or parsed.password or host not in ALLOWED_REPUTATION_HOSTS:
        raise ValueError(
            f"İzinsiz harici itibar adresi reddedildi ({host or 'geçersiz adres'}). "
            "Yalnızca resmi HTTPS sağlayıcı adresleri kullanılabilir."
        )
    if expected_host and host != expected_host.strip().lower():
        raise ValueError(
            f"Sağlayıcı alan adı uyuşmazlığı tespit edildi (beklenen: {expected_host}, gelen: {host})."
        )
    return cleaned


def _check_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ExternalReputationError(
                f"Harici servis JSON yanıtı maksimum derinlik sınırını ({max_depth}) aşıyor."
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _safe_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0
    if not math.isfinite(float(val)):
        return 0
    return max(0, int(val))


def _encode_vt_url_id(url_norm: str) -> str:
    """VirusTotal v3 GET /api/v3/urls/{id} identifier (unpadded base64url; read-only lookup)."""
    return base64.urlsafe_b64encode(url_norm.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotalAdapter:
    """Strict read-only GET adapter for VirusTotal API v3."""

    source_key = "virustotal"
    expected_host = "www.virustotal.com"
    supported_types = PROVIDER_SUPPORTED_IOC_TYPES["virustotal"]

    def build_request(
        self,
        ioc_type: IocType,
        value_norm: str,
        api_key: str,
    ) -> tuple[str, dict[str, str], dict[str, str]]:
        if ioc_type not in self.supported_types:
            raise ValueError(f"VirusTotal bu IOC türünü desteklemiyor: {ioc_type.value}")
        if ioc_type == IocType.IP:
            path = f"/api/v3/ip_addresses/{quote(value_norm, safe='')}"
        elif ioc_type == IocType.DOMAIN:
            path = f"/api/v3/domains/{quote(value_norm, safe='')}"
        elif ioc_type == IocType.URL:
            path = f"/api/v3/urls/{_encode_vt_url_id(value_norm)}"
        elif ioc_type == IocType.SHA256:
            path = f"/api/v3/files/{quote(value_norm, safe='')}"
        else:
            raise ValueError(f"VirusTotal bu IOC türünü desteklemiyor: {ioc_type.value}")

        url = validate_reputation_url(f"https://{self.expected_host}{path}", expected_host=self.expected_host)
        headers = {
            "x-apikey": api_key,
            "Accept": "application/json",
        }
        return url, headers, {}

    def parse_not_found(self) -> ExternalReputationResult:
        """HTTP 404 -> UNKNOWN cached for 1 hour; NEVER treated as proof of benignity."""
        return ExternalReputationResult(
            source_key=self.source_key,
            verdict="UNKNOWN",
            confidence=0.0,
            summary="VirusTotal veritabanında kayıt bulunamadı (zararsızlık kanıtı değildir).",
            details={"not_found": True, "provider": "virustotal"},
            ttl_hours_override=VIRUSTOTAL_404_TTL_HOURS,
            not_found=True,
        )

    def parse_response(self, payload: Any) -> ExternalReputationResult:
        if not isinstance(payload, dict):
            raise ExternalReputationError("VirusTotal yanıtı geçerli bir JSON nesnesi değil.")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ExternalReputationError("VirusTotal yanıtında 'data' alanı eksik veya bozuk.")
        attrs = data.get("attributes")
        if not isinstance(attrs, dict):
            raise ExternalReputationError("VirusTotal yanıtında 'attributes' alanı eksik veya bozuk.")
        stats = attrs.get("last_analysis_stats")
        if not isinstance(stats, dict):
            raise ExternalReputationError("VirusTotal yanıtında 'last_analysis_stats' alanı eksik veya bozuk.")

        malicious = _safe_nonneg_int(stats.get("malicious"))
        suspicious = _safe_nonneg_int(stats.get("suspicious"))
        harmless = _safe_nonneg_int(stats.get("harmless"))
        undetected = _safe_nonneg_int(stats.get("undetected"))
        timeout_cnt = _safe_nonneg_int(stats.get("timeout"))
        total = malicious + suspicious + harmless + undetected + timeout_cnt

        if malicious >= 3:
            verdict = "MALICIOUS"
            ratio = malicious / max(1, total)
            confidence = round(min(0.95, max(0.55, 0.55 + ratio * 0.45)), 2)
        elif malicious >= 1 or suspicious >= 2:
            verdict = "SUSPICIOUS"
            confidence = round(min(0.70, max(0.35, 0.35 + (malicious + suspicious) * 0.08)), 2)
        elif total >= 1:
            verdict = "BENIGN"
            confidence = round(min(0.75, max(0.40, 0.40 + (harmless / max(1, total)) * 0.35)), 2)
        else:
            verdict = "UNKNOWN"
            confidence = 0.0

        summary = redact_sensitive_preview(
            f"VT: {malicious} zararlı, {suspicious} şüpheli / {total} motor (ek kanıt; kesin karar değildir).",
            max_len=140,
        )
        details: dict[str, Any] = {
            "provider": "virustotal",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total,
        }
        for key in ("reputation", "country", "as_owner", "network"):
            val = attrs.get(key)
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                if isinstance(val, str):
                    details[key] = redact_sensitive_preview(val, max_len=64)
                elif math.isfinite(float(val)):
                    details[key] = val

        return ExternalReputationResult(
            source_key=self.source_key,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            details=details,
        )


class AbuseIpdbAdapter:
    """Strict read-only GET adapter for AbuseIPDB API v2 (IP addresses ONLY)."""

    source_key = "abuseipdb"
    expected_host = "api.abuseipdb.com"
    supported_types = PROVIDER_SUPPORTED_IOC_TYPES["abuseipdb"]

    def build_request(
        self,
        ioc_type: IocType,
        value_norm: str,
        api_key: str,
    ) -> tuple[str, dict[str, str], dict[str, str]]:
        if ioc_type != IocType.IP:
            raise ValueError(f"AbuseIPDB yalnızca IP adreslerini destekler (verilen: {ioc_type.value}).")
        url = validate_reputation_url(
            f"https://{self.expected_host}/api/v2/check",
            expected_host=self.expected_host,
        )
        headers = {
            "Key": api_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress": value_norm,
            "maxAgeInDays": "90",
        }
        return url, headers, params

    def parse_response(self, payload: Any) -> ExternalReputationResult:
        if not isinstance(payload, dict):
            raise ExternalReputationError("AbuseIPDB yanıtı geçerli bir JSON nesnesi değil.")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ExternalReputationError("AbuseIPDB yanıtında 'data' alanı eksik veya bozuk.")

        raw_score = data.get("abuseConfidenceScore")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not math.isfinite(float(raw_score)):
            raise ExternalReputationError("AbuseIPDB yanıtında 'abuseConfidenceScore' alanı geçersiz.")
        score = max(0, min(100, int(round(float(raw_score)))))
        total_reports = _safe_nonneg_int(data.get("totalReports"))
        distinct_users = _safe_nonneg_int(data.get("numDistinctUsers"))
        is_whitelisted = bool(data.get("isWhitelisted", False))

        if score >= 75 and total_reports >= 3:
            verdict = "MALICIOUS"
            confidence = round(min(0.92, max(0.55, score / 100.0)), 2)
        elif score >= 25 or total_reports >= 1:
            verdict = "SUSPICIOUS"
            confidence = round(min(0.75, max(0.30, max(score, 30) / 100.0)), 2)
        elif is_whitelisted:
            verdict = "BENIGN"
            confidence = 0.6
        else:
            verdict = "UNKNOWN"
            confidence = 0.0

        summary = redact_sensitive_preview(
            f"AbuseIPDB: güven skoru %{score}, {total_reports} rapor (ek kanıt; kesin karar değildir).",
            max_len=140,
        )
        details: dict[str, Any] = {
            "provider": "abuseipdb",
            "abuse_confidence_score": score,
            "total_reports": total_reports,
            "num_distinct_users": distinct_users,
            "is_whitelisted": is_whitelisted,
        }
        for src_k, dst_k in (("countryCode", "country_code"), ("isp", "isp"), ("usageType", "usage_type")):
            val = data.get(src_k)
            if isinstance(val, str) and val.strip():
                details[dst_k] = redact_sensitive_preview(val, max_len=64)

        return ExternalReputationResult(
            source_key=self.source_key,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            details=details,
        )


_ADAPTERS: dict[str, VirusTotalAdapter | AbuseIpdbAdapter] = {
    "virustotal": VirusTotalAdapter(),
    "abuseipdb": AbuseIpdbAdapter(),
}


class ExternalReputationClient:
    """Hardened, consent-gated, read-only HTTPS GET client for external IOC reputation providers."""

    def __init__(
        self,
        *,
        consent_broker: LookupConsentBroker,
        http_session: Any | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        min_interval_seconds: float = DEFAULT_MIN_INTERVAL_SECONDS,
        sleep_fn: Callable[[float], None] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ):
        if consent_broker is None or not isinstance(consent_broker, LookupConsentBroker):
            raise ValueError("ExternalReputationClient geçerli bir LookupConsentBroker olmadan oluşturulamaz.")
        self._consent_broker = consent_broker
        self._http_session = http_session
        self._default_session: requests.Session | None = None
        self.timeout = max(2.0, min(MAX_TIMEOUT_SECONDS, float(timeout)))
        self.max_retries = max(0, min(2, int(max_retries)))
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._sleep = sleep_fn or time.sleep
        self._clock = clock_fn or time.monotonic
        self._session_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_request_mono: dict[str, float] = {}

    @property
    def http(self) -> Any:
        if self._http_session is not None:
            return self._http_session
        with self._session_lock:
            if self._default_session is None:
                session = requests.Session()
                session.trust_env = False  # Never inherit ambient proxy/.netrc credentials implicitly
                session.headers.update({"User-Agent": "KalkanAI-SOC/2.0 (local read-only lookup)"})
                self._default_session = session
            return self._default_session

    def _enforce_rate_limit(self, source_key: str) -> None:
        if self.min_interval_seconds <= 0:
            return
        wait_needed = 0.0
        with self._rate_lock:
            now = self._clock()
            last = self._last_request_mono.get(source_key)
            if last is not None:
                elapsed = now - last
                if elapsed < self.min_interval_seconds:
                    wait_needed = self.min_interval_seconds - elapsed
            self._last_request_mono[source_key] = now + wait_needed
        if wait_needed > 0:
            self._sleep(wait_needed)

    @staticmethod
    def _safe_error(message: str, api_key: str) -> str:
        return redact_credentials(message, api_key)

    def _read_bounded_json(self, response: Any, api_key: str) -> Any:
        headers = getattr(response, "headers", None) or {}
        if hasattr(headers, "get"):
            cl_raw = headers.get("Content-Length") or headers.get("content-length")
            if cl_raw is not None:
                try:
                    if int(str(cl_raw).strip()) > MAX_RESPONSE_BYTES:
                        raise ExternalReputationError(
                            "Harici servis yanıtı izin verilen 2 MB boyut sınırını aşıyor."
                        )
                except ValueError:
                    pass

        chunks: list[bytes] = []
        total_len = 0
        iter_fn = getattr(response, "iter_content", None)
        if callable(iter_fn):
            for chunk in iter_fn(chunk_size=16_384):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                total_len += len(chunk)
                if total_len > MAX_RESPONSE_BYTES:
                    raise ExternalReputationError(
                        "Harici servis yanıtı izin verilen 2 MB boyut sınırını aşıyor."
                    )
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        else:
            raw_content = getattr(response, "content", None)
            if isinstance(raw_content, (bytes, bytearray)):
                if len(raw_content) > MAX_RESPONSE_BYTES:
                    raise ExternalReputationError(
                        "Harici servis yanıtı izin verilen 2 MB boyut sınırını aşıyor."
                    )
                raw_bytes = bytes(raw_content)
            else:
                try:
                    payload = response.json()
                except (ValueError, TypeError) as exc:
                    raise ExternalReputationError(
                        self._safe_error("Harici servis JSON yanıtı ayrıştırılamadı.", api_key)
                    ) from exc
                _check_json_depth(payload, MAX_JSON_DEPTH)
                return payload

        try:
            text = raw_bytes.decode("utf-8")
            payload = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ExternalReputationError(
                self._safe_error("Harici servis geçerli bir JSON yanıtı döndürmedi.", api_key)
            ) from exc

        _check_json_depth(payload, MAX_JSON_DEPTH)
        return payload

    def lookup(
        self,
        *,
        indicator_id: int,
        ioc_type: IocType,
        value_norm: str,
        source_key: str,
        consent_grant: ConsentGrant | None,
        api_key: str,
    ) -> ExternalReputationResult:
        """Execute a single read-only HTTPS GET reputation lookup ONLY after broker consent verification."""
        clean_src = (source_key or "").strip().lower()
        adapter = _ADAPTERS.get(clean_src)
        if adapter is None:
            raise ValueError(f"Desteklenmeyen harici itibar sağlayıcısı: {source_key!r}")

        if ioc_type not in adapter.supported_types:
            raise ValueError(f"{clean_src} sağlayıcısı '{ioc_type.value}' IOC türünü desteklemiyor.")

        norm_val = normalize_and_validate_ioc(ioc_type, value_norm)
        if norm_val is None:
            raise ValueError("Geçersiz veya desteklenmeyen IOC değeri.")

        clean_key = (api_key or "").strip()
        if not clean_key:
            raise ValueError("Harici sorgu için geçerli bir API anahtarı gereklidir.")

        # Validate URL and host allowlist BEFORE touching consent or network
        url, headers, params = adapter.build_request(ioc_type, norm_val, clean_key)
        validate_reputation_url(url, expected_host=adapter.expected_host)

        # MANDATORY single-use broker verification immediately prior to outbound network call
        self._consent_broker.consume_consent(
            grant=consent_grant,
            indicator_id=int(indicator_id),
            ioc_type=ioc_type,
            value_norm=norm_val,
            source_key=clean_src,
        )

        req_kwargs: dict[str, Any] = {
            "headers": headers,
            "timeout": self.timeout,
            "allow_redirects": False,
            "stream": True,
        }
        if params:
            req_kwargs["params"] = params

        last_err = ""
        for attempt in range(self.max_retries + 1):
            self._enforce_rate_limit(clean_src)
            response = None
            try:
                response = self.http.get(url, **req_kwargs)
                status_code = getattr(response, "status_code", 200)

                if isinstance(status_code, int) and 300 <= status_code < 400:
                    _logger.warning("%s beklenmedik HTTP %s yönlendirmesi güvenlik gereği engellendi.", clean_src, status_code)
                    raise ExternalReputationError(
                        f"{clean_src} beklenmedik yönlendirme yanıtı (HTTP {status_code}) güvenlik gereği reddedildi."
                    )

                if status_code == 404 and isinstance(adapter, VirusTotalAdapter):
                    return adapter.parse_not_found()

                if status_code in (401, 403):
                    _logger.warning("%s kimlik doğrulama/yetki hatası (HTTP %s).", clean_src, status_code)
                    raise ExternalReputationError(
                        f"{clean_src} API anahtarı reddedildi veya yetkisiz (HTTP {status_code})."
                    )

                if status_code == 429:
                    _logger.warning("%s hız sınırı aşıldı (HTTP 429).", clean_src)
                    raise ExternalReputationError(
                        f"{clean_src} API hız sınırı aşıldı (HTTP 429). Lütfen daha sonra tekrar deneyin."
                    )

                if isinstance(status_code, int) and status_code in _RETRYABLE_STATUS_CODES:
                    last_err = f"{clean_src} geçici sunucu hatası (HTTP {status_code})."
                    if attempt < self.max_retries:
                        self._sleep(1.0)
                        continue
                    raise ExternalReputationError(last_err)

                if isinstance(status_code, int) and status_code >= 400:
                    raise ExternalReputationError(f"{clean_src} servisi HTTP {status_code} hatası döndürdü.")

                payload = self._read_bounded_json(response, clean_key)
                return adapter.parse_response(payload)
            except ExternalReputationError:
                raise
            except requests.Timeout as exc:
                _logger.warning("%s zaman aşımı (%ss)", clean_src, self.timeout)
                last_err = f"{clean_src} isteği zaman aşımına uğradı ({int(self.timeout)} sn)."
                if attempt < self.max_retries:
                    self._sleep(1.0)
                    continue
                raise ExternalReputationError(last_err) from exc
            except requests.ConnectionError as exc:
                _logger.warning("%s bağlantı hatası: %s", clean_src, type(exc).__name__)
                last_err = f"{clean_src} sunucusuna bağlanılamadı (internet veya DNS erişimi yok)."
                if attempt < self.max_retries:
                    self._sleep(1.0)
                    continue
                raise ExternalReputationError(last_err) from exc
            except requests.RequestException as exc:
                _logger.warning("%s istek hatası: %s", clean_src, type(exc).__name__)
                raise ExternalReputationError(
                    self._safe_error(f"{clean_src} isteği ağ hatası nedeniyle tamamlanamadı.", clean_key)
                ) from exc
            finally:
                close_fn = getattr(response, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass

        raise ExternalReputationError(self._safe_error(last_err or f"{clean_src} isteği tamamlanamadı.", clean_key))


__all__ = [
    "ALLOWED_REPUTATION_HOSTS",
    "AbuseIpdbAdapter",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MIN_INTERVAL_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "ExternalReputationClient",
    "ExternalReputationError",
    "ExternalReputationResult",
    "MAX_JSON_DEPTH",
    "MAX_RESPONSE_BYTES",
    "PROVIDER_HOSTS",
    "PROVIDER_SUPPORTED_IOC_TYPES",
    "VIRUSTOTAL_404_TTL_HOURS",
    "VirusTotalAdapter",
    "validate_reputation_url",
]
