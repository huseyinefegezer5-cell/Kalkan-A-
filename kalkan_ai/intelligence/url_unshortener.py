"""SSRF-protected, DNS-rebinding-safe URL unshortener with read-only SSL certificate summary (PAKET 3C).

Security Invariants:
- Accepts strictly `http` (port 80) and `https` (port 443); rejects all other schemes, non-default ports,
  and any URL containing userinfo (`user:pass@host`) BEFORE opening any socket.
- Enforces `MAX_HOPS = 6`, per-hop timeout `5.0s`, total budget `15.0s`, and redirect loop detection.
- Resolves ALL A/AAAA records before every hop and rejects the hop if ANY address is loopback, private,
  link-local (including cloud metadata 169.254.169.254), multicast, reserved, unspecified, CGNAT
  (100.64.0.0/10), or IPv4-mapped IPv6 targeting any blocked IPv4 range (`::ffff:127.0.0.1`, etc.).
- Connects directly to the validated pinned IP (`socket.create_connection((pinned_ip, port))`) without
  reading OS/environment proxy settings (zero proxy leakage) and WITHOUT weakening TLS verification:
  HTTPS always uses `ssl.create_default_context()` (`check_hostname=True`, `CERT_REQUIRED`) with
  `server_hostname=original_host` and `Host: original_host`.
- Uses `HEAD` (at most one `GET` with `Range: bytes=0-0` on 405/501) and reads 0 body bytes.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from kalkan_ai.engines.url_analyzer import classify_ip_host

MAX_HOPS = 6
HOP_TIMEOUT_SECONDS = 5.0
TOTAL_BUDGET_SECONDS = 15.0
MAX_URL_LENGTH = 2048

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_USER_AGENT = "KalkanAI-SafeLinkInspector/1.2"


class UrlUnshortenError(Exception):
    """Base error raised when URL unshortening cannot safely proceed."""


class SsrfBlockedError(UrlUnshortenError):
    """Raised when a URL or resolved IP violates Kalkan AI SSRF / scheme / port boundaries."""


@dataclass(frozen=True)
class RedirectHop:
    """Single verified hop in a redirect chain."""

    hop_number: int
    url: str
    status_code: int
    method: str
    resolved_ip: str
    location: str = ""
    is_https: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop_number": self.hop_number,
            "url": self.url,
            "status_code": self.status_code,
            "method": self.method,
            "resolved_ip": self.resolved_ip,
            "location": self.location,
            "is_https": self.is_https,
        }


@dataclass(frozen=True)
class SslCertSummary:
    """Read-only summary parsed from a verified TLS socket's `getpeercert()`."""

    subject_cn: str
    issuer: str
    not_before: str
    not_after: str
    san_count: int
    is_expired: bool
    days_remaining: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_cn": self.subject_cn,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "san_count": self.san_count,
            "is_expired": self.is_expired,
            "days_remaining": self.days_remaining,
        }


@dataclass(frozen=True)
class UnshortenResult:
    """Complete result of safe URL unshortening with redirect chain and optional SSL summary."""

    initial_url: str
    final_url: str
    hops: tuple[RedirectHop, ...]
    ssl_summary: SslCertSummary | None
    loop_detected: bool = False
    max_hops_exceeded: bool = False
    budget_exceeded: bool = False
    stopped_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "initial_url": self.initial_url,
            "final_url": self.final_url,
            "hops": [h.to_dict() for h in self.hops],
            "ssl_summary": self.ssl_summary.to_dict() if self.ssl_summary is not None else None,
            "loop_detected": self.loop_detected,
            "max_hops_exceeded": self.max_hops_exceeded,
            "budget_exceeded": self.budget_exceeded,
            "stopped_reason": self.stopped_reason,
        }


def validate_ip_address(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Reject loopback, private, link-local, multicast, reserved, unspecified, CGNAT, and mapped-private IPs."""
    candidate = (raw_ip or "").strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        # Reject IPv6 zone indices (link-local scoped addresses like fe80::1%eth0)
        raise SsrfBlockedError(f"SSRF koruması: kapsamlı (zone-id) IP adresi engellendi ({candidate[:64]}).")

    ip_cls = classify_ip_host(candidate)
    if not ip_cls.is_valid_standard_ip or not ip_cls.canonical_ip:
        raise SsrfBlockedError(
            ip_cls.suspicious_reason or f"SSRF koruması: geçersiz veya gizlenmiş IP engellendi ({candidate[:64]})."
        )

    try:
        ip_obj = ipaddress.ip_address(ip_cls.canonical_ip)
    except ValueError as exc:
        raise SsrfBlockedError(f"SSRF koruması: geçersiz IP adresi ({candidate[:64]}).") from exc

    # Explicitly unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        validate_ip_address(str(ip_obj.ipv4_mapped))
        return ip_obj

    if ip_obj.is_loopback:
        raise SsrfBlockedError(f"SSRF koruması: loopback IP engellendi ({ip_obj}).")
    if ip_obj.is_link_local:
        raise SsrfBlockedError(f"SSRF koruması: link-local / bulut metadata IP engellendi ({ip_obj}).")
    if ip_obj.is_private:
        raise SsrfBlockedError(f"SSRF koruması: özel ağ (private) IP engellendi ({ip_obj}).")
    if ip_obj.is_multicast:
        raise SsrfBlockedError(f"SSRF koruması: multicast IP engellendi ({ip_obj}).")
    if ip_obj.is_unspecified:
        raise SsrfBlockedError(f"SSRF koruması: belirsiz (unspecified) IP engellendi ({ip_obj}).")
    if ip_obj.is_reserved:
        raise SsrfBlockedError(f"SSRF koruması: ayrılmış (reserved) IP engellendi ({ip_obj}).")
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        raise SsrfBlockedError(f"SSRF koruması: CGNAT (100.64.0.0/10) IP engellendi ({ip_obj}).")
    if ip_cls.scope != "public" or not ip_obj.is_global:
        raise SsrfBlockedError(f"SSRF koruması: genel (public) olmayan IP engellendi ({ip_obj}).")
    return ip_obj


def validate_target_url(raw_url: str) -> tuple[str, str, int, str]:
    """Validate URL scheme, port, userinfo, and host; returns `(scheme, ascii_host, port, request_target)`."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise SsrfBlockedError("URL boş olamaz.")
    if len(cleaned) > MAX_URL_LENGTH:
        raise SsrfBlockedError(f"URL izin verilen azami uzunluğu ({MAX_URL_LENGTH} karakter) aşıyor.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", "\t", " ")):
        raise SsrfBlockedError("URL içinde kontrol veya boşluk karakteri bulunamaz.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise SsrfBlockedError(f"Geçersiz URL sözdizimi: {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SsrfBlockedError(
            f"Yalnızca http ve https şemalarına izin verilir (reddedilen şema: '{scheme or 'yok'}')."
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfBlockedError("Güvenlik gereği kullanıcı bilgisi (user:pass@host) içeren URL'ler reddedilir.")

    raw_host = (parsed.hostname or "").strip().rstrip(".")
    if not raw_host:
        raise SsrfBlockedError("URL içinde geçerli bir ana bilgisayar (host) bulunamadı.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SsrfBlockedError(f"Geçersiz port numarası: {exc}") from exc

    default_port = DEFAULT_PORTS[scheme]
    if explicit_port is not None and explicit_port != default_port:
        raise SsrfBlockedError(
            f"Güvenlik gereği yalnızca standart portlara (http:80, https:443) izin verilir (reddedilen port: {explicit_port})."
        )
    port = default_port

    # Validate IP literals early before any DNS resolution
    ip_cls = classify_ip_host(raw_host)
    if ip_cls.is_ip_like:
        validated_ip = validate_ip_address(raw_host)
        ascii_host = str(validated_ip)
    else:
        if not raw_host.isascii():
            try:
                ascii_host = raw_host.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise SsrfBlockedError(f"Geçersiz IDN/Punycode alan adı: {raw_host[:80]}") from exc
        else:
            ascii_host = raw_host.lower()

    path = parsed.path or "/"
    request_target = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, ascii_host, port, request_target


def resolve_and_validate_host(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, list[str]]:
    """Resolve ALL A/AAAA records and verify every single returned IP is safe before connecting."""
    ip_cls = classify_ip_host(host)
    if ip_cls.is_ip_like:
        ip_obj = validate_ip_address(host)
        canonical = str(ip_obj)
        return canonical, [canonical]

    resolve_fn = resolver or socket.getaddrinfo
    try:
        infos = resolve_fn(host, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        raise UrlUnshortenError(f"DNS çözümlemesi başarısız ({host}): {exc}") from exc

    resolved_ips: list[str] = []
    seen: set[str] = set()
    for entry in infos or ():
        try:
            sockaddr = entry[4]
            ip_str = str(sockaddr[0])
        except (IndexError, TypeError):
            continue
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise UrlUnshortenError(f"DNS çözümlemesi herhangi bir IP adresi döndürmedi ({host}).")

    # Validate EVERY returned A/AAAA record — if even one is unsafe, reject the entire hop.
    validated_ips = [str(validate_ip_address(ip_str)) for ip_str in resolved_ips]
    return validated_ips[0], validated_ips


def _extract_rdn_field(rdn_seq: Any, target_key: str) -> str:
    if not isinstance(rdn_seq, (list, tuple)):
        return ""
    for rdn in rdn_seq:
        if not isinstance(rdn, (list, tuple)):
            continue
        for item in rdn:
            if isinstance(item, (list, tuple)) and len(item) == 2 and str(item[0]) == target_key:
                return str(item[1] or "").strip()
    return ""


def parse_ssl_peer_cert(cert: dict[str, Any] | None, *, now_utc: datetime | None = None) -> SslCertSummary | None:
    """Parse a read-only summary from `ssl.SSLSocket.getpeercert()`."""
    if not isinstance(cert, dict) or not cert:
        return None

    subject_cn = _extract_rdn_field(cert.get("subject"), "commonName")
    issuer_org = _extract_rdn_field(cert.get("issuer"), "organizationName")
    issuer_cn = _extract_rdn_field(cert.get("issuer"), "commonName")
    if issuer_org and issuer_cn and issuer_org.lower() != issuer_cn.lower():
        issuer = f"{issuer_org} ({issuer_cn})"
    else:
        issuer = issuer_org or issuer_cn or "—"

    not_before = str(cert.get("notBefore") or "").strip()
    not_after = str(cert.get("notAfter") or "").strip()
    san_entries = cert.get("subjectAltName")
    san_count = len(san_entries) if isinstance(san_entries, (list, tuple)) else 0

    is_expired = False
    days_remaining: int | None = None
    if not_after:
        try:
            exp_ts = ssl.cert_time_to_seconds(not_after)
            exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
            ref_dt = now_utc or datetime.now(timezone.utc)
            delta_seconds = (exp_dt - ref_dt).total_seconds()
            is_expired = delta_seconds < 0
            days_remaining = int(delta_seconds // 86_400)
        except (ValueError, OverflowError, OSError):
            days_remaining = None

    return SslCertSummary(
        subject_cn=subject_cn or "—",
        issuer=issuer,
        not_before=not_before or "—",
        not_after=not_after or "—",
        san_count=san_count,
        is_expired=is_expired,
        days_remaining=days_remaining,
    )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned directly to a pre-validated IP (zero proxy, zero DNS rebinding)."""

    def __init__(
        self,
        *,
        original_host: str,
        pinned_ip: str,
        port: int,
        timeout: float,
        connect_fn: Callable[..., Any] = socket.create_connection,
    ):
        super().__init__(host=original_host, port=port, timeout=timeout)
        self._original_host = original_host
        self._pinned_ip = pinned_ip
        self._connect_fn = connect_fn

    def connect(self) -> None:
        self.sock = self._connect_fn((self._pinned_ip, self.port), timeout=self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while preserving TLS SNI & hostname verification."""

    def __init__(
        self,
        *,
        original_host: str,
        pinned_ip: str,
        port: int,
        timeout: float,
        ssl_context: ssl.SSLContext,
        connect_fn: Callable[..., Any] = socket.create_connection,
    ):
        super().__init__(host=original_host, port=port, timeout=timeout, context=ssl_context)
        self._original_host = original_host
        self._pinned_ip = pinned_ip
        self._ssl_context = ssl_context
        self._connect_fn = connect_fn
        self.peer_cert: dict[str, Any] | None = None

    def connect(self) -> None:
        raw_sock = self._connect_fn((self._pinned_ip, self.port), timeout=self.timeout)
        try:
            wrapped = self._ssl_context.wrap_socket(raw_sock, server_hostname=self._original_host)
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise
        self.sock = wrapped
        try:
            self.peer_cert = wrapped.getpeercert()
        except Exception:
            self.peer_cert = None


class SafeUrlUnshortener:
    """Follows redirects manually with per-hop SSRF validation, IP pinning, TLS verification, and SSL summary."""

    def __init__(
        self,
        *,
        max_hops: int = MAX_HOPS,
        hop_timeout: float = HOP_TIMEOUT_SECONDS,
        total_budget: float = TOTAL_BUDGET_SECONDS,
        resolver: Callable[..., list[Any]] | None = None,
        connect_fn: Callable[..., Any] | None = None,
        ssl_context_factory: Callable[[], ssl.SSLContext] | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self.max_hops = max(1, min(MAX_HOPS, int(max_hops)))
        self.hop_timeout = max(0.5, min(HOP_TIMEOUT_SECONDS, float(hop_timeout)))
        self.total_budget = max(1.0, min(TOTAL_BUDGET_SECONDS, float(total_budget)))
        self._resolver = resolver or socket.getaddrinfo
        self._connect_fn = connect_fn or socket.create_connection
        self._ssl_context_factory = ssl_context_factory or self._default_ssl_context
        self._clock = clock or time.monotonic

    @staticmethod
    def _default_ssl_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def _send_single_request(
        self,
        *,
        scheme: str,
        original_host: str,
        pinned_ip: str,
        port: int,
        request_target: str,
        method: str,
        timeout: float,
    ) -> tuple[int, str, dict[str, Any] | None]:
        headers = {
            "Host": original_host,
            "User-Agent": _USER_AGENT,
            "Accept": "*/*",
            "Connection": "close",
        }
        if method == "GET":
            headers["Range"] = "bytes=0-0"

        conn: _PinnedHTTPConnection | _PinnedHTTPSConnection
        if scheme == "https":
            ctx = self._ssl_context_factory()
            conn = _PinnedHTTPSConnection(
                original_host=original_host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=timeout,
                ssl_context=ctx,
                connect_fn=self._connect_fn,
            )
        else:
            conn = _PinnedHTTPConnection(
                original_host=original_host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=timeout,
                connect_fn=self._connect_fn,
            )

        try:
            conn.request(method, request_target, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            location = str(resp.getheader("Location") or "").strip()
            peer_cert = conn.peer_cert if isinstance(conn, _PinnedHTTPSConnection) else None
            # Read 0 body bytes and close immediately.
            resp.close()
            return status, location, peer_cert
        except ssl.SSLError as exc:
            raise UrlUnshortenError(f"TLS/SSL doğrulama hatası ({original_host}): {exc}") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise UrlUnshortenError(f"Bağlantı hatası ({original_host}): {exc}") from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def unshorten(self, initial_url: str) -> UnshortenResult:
        """Safely follow HTTP/HTTPS redirects up to MAX_HOPS without downloading response bodies."""
        current_url = (initial_url or "").strip()
        validate_target_url(current_url)

        started = self._clock()
        visited_urls: set[str] = set()
        hops: list[RedirectHop] = []
        last_ssl_summary: SslCertSummary | None = None

        for hop_num in range(1, self.max_hops + 1):
            elapsed = self._clock() - started
            remaining = self.total_budget - elapsed
            if remaining <= 0.0:
                return UnshortenResult(
                    initial_url=initial_url,
                    final_url=current_url,
                    hops=tuple(hops),
                    ssl_summary=last_ssl_summary,
                    budget_exceeded=True,
                    stopped_reason=f"Toplam zaman bütçesi ({int(self.total_budget)} sn) aşıldı.",
                )

            if current_url in visited_urls:
                return UnshortenResult(
                    initial_url=initial_url,
                    final_url=current_url,
                    hops=tuple(hops),
                    ssl_summary=last_ssl_summary,
                    loop_detected=True,
                    stopped_reason="Yönlendirme döngüsü tespit edildi; takip durduruldu.",
                )
            visited_urls.add(current_url)

            scheme, original_host, port, request_target = validate_target_url(current_url)
            pinned_ip, _all_ips = resolve_and_validate_host(original_host, port, resolver=self._resolver)
            step_timeout = min(self.hop_timeout, max(0.5, remaining))

            method_used = "HEAD"
            status, location, peer_cert = self._send_single_request(
                scheme=scheme,
                original_host=original_host,
                pinned_ip=pinned_ip,
                port=port,
                request_target=request_target,
                method="HEAD",
                timeout=step_timeout,
            )

            # Fallback at most once to zero-body GET Range: bytes=0-0 if HEAD is rejected (405/501)
            if status in {405, 501}:
                remaining_after = self.total_budget - (self._clock() - started)
                if remaining_after > 0.0:
                    method_used = "GET"
                    status, location, peer_cert = self._send_single_request(
                        scheme=scheme,
                        original_host=original_host,
                        pinned_ip=pinned_ip,
                        port=port,
                        request_target=request_target,
                        method="GET",
                        timeout=min(self.hop_timeout, max(0.5, remaining_after)),
                    )

            if scheme == "https" and peer_cert:
                last_ssl_summary = parse_ssl_peer_cert(peer_cert)

            hops.append(
                RedirectHop(
                    hop_number=hop_num,
                    url=current_url,
                    status_code=status,
                    method=method_used,
                    resolved_ip=pinned_ip,
                    location=location,
                    is_https=(scheme == "https"),
                )
            )

            if status in REDIRECT_STATUS_CODES and location:
                next_url = urljoin(current_url, location)
                if next_url in visited_urls:
                    return UnshortenResult(
                        initial_url=initial_url,
                        final_url=next_url,
                        hops=tuple(hops),
                        ssl_summary=last_ssl_summary,
                        loop_detected=True,
                        stopped_reason="Yönlendirme döngüsü tespit edildi; takip durduruldu.",
                    )
                if hop_num >= self.max_hops:
                    return UnshortenResult(
                        initial_url=initial_url,
                        final_url=next_url,
                        hops=tuple(hops),
                        ssl_summary=last_ssl_summary,
                        max_hops_exceeded=True,
                        stopped_reason=f"Azami yönlendirme sınırı ({self.max_hops} adım) aşıldı.",
                    )
                current_url = next_url
                continue

            return UnshortenResult(
                initial_url=initial_url,
                final_url=current_url,
                hops=tuple(hops),
                ssl_summary=last_ssl_summary,
                stopped_reason="Son hedefe ulaşıldı.",
            )

        return UnshortenResult(
            initial_url=initial_url,
            final_url=current_url,
            hops=tuple(hops),
            ssl_summary=last_ssl_summary,
            max_hops_exceeded=True,
            stopped_reason=f"Azami yönlendirme sınırı ({self.max_hops} adım) aşıldı.",
        )


__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "HOP_TIMEOUT_SECONDS",
    "MAX_HOPS",
    "MAX_URL_LENGTH",
    "REDIRECT_STATUS_CODES",
    "RedirectHop",
    "SafeUrlUnshortener",
    "SslCertSummary",
    "SsrfBlockedError",
    "TOTAL_BUDGET_SECONDS",
    "UnshortenResult",
    "UrlUnshortenError",
    "parse_ssl_peer_cert",
    "resolve_and_validate_host",
    "validate_ip_address",
    "validate_target_url",
]
