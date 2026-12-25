"""Offline deterministic URL normalization, IP classification, and lookalike domain analyzer.

Security invariants:
- Strictly offline: zero DNS queries, zero HTTP/HTTPS requests, zero external connections.
- Never opens or resolves URLs.
- Standard IPv4/IPv6 validated via `ipaddress`; hexadecimal, decimal, octal, and malformed IP
  representations are NEVER converted into trusted IP IOCs and are flagged as suspicious formats.
- Trusted domain matching NEVER forces a SAFE verdict and never suppresses userinfo, punycode,
  homoglyph, or deceptive subdomain detections.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

MAX_URL_ANALYZE_CHARS = 50_000
MAX_URLS_EXTRACTED = 250

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad]")
_NUMERIC_IP_HOST_RE = re.compile(r"(?i)^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$")
_SCHEME_URL_EXPLICIT_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
_CYRILLIC_HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "і": "i", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "А": "a", "В": "b", "Е": "e", "І": "i", "К": "k", "М": "m", "Н": "h", "О": "o",
    "Р": "p", "С": "c", "Т": "t", "У": "y", "Х": "x",
})
_DEFANG_SCHEME_RE = re.compile(r"(?i)\b(?:hxxp(s?)\s*(?:\[:\]|\(:\)|:)|http(s?)\s*(?:\[:\]|\(:\)))\s*//")
_DEFANG_DOT_RE = re.compile(r"(?<=[a-zA-Z0-9-])(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))(?=[a-zA-Z0-9-])", re.I)
_DEFANG_COLON_PORT_RE = re.compile(r"(?<=[a-zA-Z0-9])\[:\](?=\d{2,5}\b|//)")
_DEFANG_SLASH_RE = re.compile(r"(?<=[a-zA-Z0-9])\[/\](?=[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-])")
_VISUAL_CHAR_MAP = str.maketrans({
    "0": "o", "ö": "o", "о": "o",
    "1": "i", "l": "i", "ı": "i", "і": "i", "!": "i", "|": "i",
    "3": "e", "е": "e",
    "4": "a", "а": "a",
    "5": "s", "ş": "s",
    "8": "b",
    "ğ": "g",
    "ü": "u",
    "ç": "c", "с": "c",
    "р": "p",
    "х": "x",
    "у": "y",
})
_MULTI_PART_PUBLIC_SUFFIXES = (
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "bel.tr",
    "gen.tr", "web.tr", "av.tr", "dr.tr", "pol.tr", "k12.tr",
    "biz.tr", "info.tr", "co.uk", "org.uk", "com.au", "co.jp",
)
_TRAILING_URL_PUNCT = ".,!?;:)]}"
_VALID_ASCII_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_IP_DECIMAL_QUAD_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def fold_turkish(text: str) -> tuple[str, str]:
    """Return standard and Turkish-dotless lowercase forms with Cyrillic homoglyph normalization."""
    norm = unicodedata.normalize("NFKC", _INVISIBLE_CHARS_RE.sub("", text)).translate(_CYRILLIC_HOMOGLYPH_MAP)
    std_lower = norm.replace("İ", "i").lower().replace("i\u0307", "i")
    tr_lower = norm.replace("İ", "i").replace("I", "ı").lower().replace("i\u0307", "i")
    return std_lower, tr_lower


def visual_skeleton(label: str) -> str:
    """Normalize visual homoglyphs/leetspeak (0->o, 1->l/i, rn->m, vv->w) for brand comparison."""
    lowered = label.lower().replace("rn", "m").replace("vv", "w")
    return lowered.translate(_VISUAL_CHAR_MAP)


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance supporting insertion, deletion, substitution, transposition."""
    len_a, len_b = len(a), len(b)
    if abs(len_a - len_b) > 3:
        return abs(len_a - len_b)
    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j
    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[len_a][len_b]


def split_host_parts(host: str) -> tuple[list[str], str, str]:
    """Return (sub_labels, registrable_sld, public_suffix) for a lowercase hostname."""
    for suffix in _MULTI_PART_PUBLIC_SUFFIXES:
        dot_suffix = "." + suffix
        if host.endswith(dot_suffix):
            prefix = host[: -len(dot_suffix)]
            parts = [p for p in prefix.split(".") if p]
            if parts:
                return parts[:-1], parts[-1], suffix
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        return parts[:-2], parts[-2], parts[-1]
    return [], host, ""


def _classify_ip_scope(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Return explicit IP scope distinguishing loopback, private, link-local, multicast, reserved, and public."""
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_unspecified:
        return "reserved"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_reserved:
        return "reserved"
    if ip_obj.is_global:
        return "public"
    return "reserved"


@dataclass(frozen=True)
class IpClassification:
    """Strict classification of a host/token as standard IP, obfuscated IP, invalid IP, or non-IP."""

    raw_host: str
    is_ip_like: bool = False
    is_valid_standard_ip: bool = False
    canonical_ip: str | None = None
    ip_version: int | None = None
    scope: str = "none"
    is_obfuscated_ip: bool = False
    is_invalid_ip: bool = False
    suspicious_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_host": self.raw_host,
            "is_ip_like": self.is_ip_like,
            "is_valid_standard_ip": self.is_valid_standard_ip,
            "canonical_ip": self.canonical_ip,
            "ip_version": self.ip_version,
            "scope": self.scope,
            "is_obfuscated_ip": self.is_obfuscated_ip,
            "is_invalid_ip": self.is_invalid_ip,
            "suspicious_reason": self.suspicious_reason,
        }


def classify_ip_host(host: str) -> IpClassification:
    """Validate standard IPv4/IPv6 with `ipaddress` and flag obfuscated (hex/dec/octal) or invalid forms.

    Never converts hex, decimal-integer, octal, or malformed inputs into valid/trusted IP IOCs.
    """
    raw = (host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        stripped = raw[1:-1]
    elif "[" in raw or "]" in raw:
        return IpClassification(
            raw_host=raw,
            is_ip_like=True,
            is_valid_standard_ip=False,
            scope="invalid",
            is_invalid_ip=True,
            suspicious_reason=f"Dengesiz köşeli parantezli geçersiz IP biçimi: {raw[:80]}",
        )
    else:
        stripped = raw
    if not stripped:
        return IpClassification(raw_host=raw)

    # IPv6 candidate (contains colon)
    if ":" in stripped:
        try:
            ip_obj = ipaddress.IPv6Address(stripped)
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=True,
                canonical_ip=str(ip_obj),
                ip_version=6,
                scope=_classify_ip_scope(ip_obj),
            )
        except ValueError:
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="invalid",
                is_invalid_ip=True,
                suspicious_reason=f"Geçersiz veya bozuk IPv6 adresi biçimi: {raw[:80]}",
            )

    # Numeric/hex/octal IPv4-like host candidate
    if _NUMERIC_IP_HOST_RE.fullmatch(stripped):
        parts = stripped.split(".")
        has_hex = any(p.lower().startswith("0x") for p in parts)
        has_leading_zero_octal = any(len(p) > 1 and p.startswith("0") and p.isdigit() for p in parts)
        if has_hex:
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="obfuscated",
                is_obfuscated_ip=True,
                suspicious_reason=f"Onaltılık (hexadecimal) gizlenmiş IP biçimi tespit edildi: {raw[:80]}",
            )
        if has_leading_zero_octal:
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="obfuscated",
                is_obfuscated_ip=True,
                suspicious_reason=f"Sekizlik (octal/ön sıfırlı) gizlenmiş IP biçimi tespit edildi: {raw[:80]}",
            )
        if len(parts) != 4:
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="obfuscated",
                is_obfuscated_ip=True,
                suspicious_reason=f"Onluk (decimal) veya kısaltılmış gizlenmiş IP biçimi tespit edildi: {raw[:80]}",
            )
        # Standard 4-part decimal dotted quad
        try:
            ip_obj = ipaddress.IPv4Address(stripped)
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=True,
                canonical_ip=str(ip_obj),
                ip_version=4,
                scope=_classify_ip_scope(ip_obj),
            )
        except ValueError:
            return IpClassification(
                raw_host=raw,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="invalid",
                is_invalid_ip=True,
                suspicious_reason=f"Geçersiz veya aralık dışı IPv4 adresi biçimi: {raw[:80]}",
            )

    # Catch malformed 5+ numeric dot sequences or bracketed non-IPs
    if raw.startswith("[") and raw.endswith("]"):
        return IpClassification(
            raw_host=raw,
            is_ip_like=True,
            is_valid_standard_ip=False,
            scope="invalid",
            is_invalid_ip=True,
            suspicious_reason=f"Geçersiz köşeli parantezli IP biçimi: {raw[:80]}",
        )
    if _IP_DECIMAL_QUAD_RE.fullmatch(stripped):
        return IpClassification(
            raw_host=raw,
            is_ip_like=True,
            is_valid_standard_ip=False,
            scope="invalid",
            is_invalid_ip=True,
            suspicious_reason=f"Geçersiz IPv4 adresi biçimi: {raw[:80]}",
        )
    return IpClassification(raw_host=raw)


def is_ip_literal(host: str) -> bool:
    """Detect valid, obfuscated (hex/decimal/octal), or malformed IP host literals without DNS lookups."""
    return classify_ip_host(host).is_ip_like


@dataclass(frozen=True)
class BrandSpec:
    """Precomputed protected brand comparison specification."""

    official: str
    brand: str
    brand_suffix: str
    brand_skel: str
    brand_plus_suffix: str
    brand_plus_first_suffix: str


@dataclass(frozen=True)
class UrlFinding:
    """Structured analysis result for a single extracted URL or domain reference."""

    raw: str
    canonical_url: str | None
    scheme: str
    had_scheme: bool
    host: str
    ascii_host: str
    port: int | None
    path: str
    has_userinfo: bool
    ip_info: IpClassification
    is_official: bool
    is_trusted_context: bool
    is_suspicious_tld: bool
    is_shortener: bool
    is_punycode: bool
    is_non_ascii: bool
    lookalike_target: str | None
    is_deceptive: bool
    is_suspicious_subdomain: bool = False
    flags: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "canonical_url": self.canonical_url,
            "scheme": self.scheme,
            "had_scheme": self.had_scheme,
            "host": self.host,
            "ascii_host": self.ascii_host,
            "port": self.port,
            "path": self.path,
            "has_userinfo": self.has_userinfo,
            "ip_info": self.ip_info.to_dict(),
            "is_official": self.is_official,
            "is_trusted_context": self.is_trusted_context,
            "is_suspicious_tld": self.is_suspicious_tld,
            "is_shortener": self.is_shortener,
            "is_punycode": self.is_punycode,
            "is_non_ascii": self.is_non_ascii,
            "lookalike_target": self.lookalike_target,
            "is_deceptive": self.is_deceptive,
            "is_suspicious_subdomain": self.is_suspicious_subdomain,
            "flags": list(self.flags),
        }


@dataclass(frozen=True)
class UrlAnalysisResult:
    """Aggregated offline URL analysis output for a message body."""

    normalized_text: str
    defanged_url: bool
    urls: tuple[str, ...]
    findings: tuple[UrlFinding, ...]
    flags: tuple[str, ...]
    suspicious_domain: bool
    deceptive_url: bool
    shortened_url: bool
    punycode_url: bool
    lookalike_domain: bool
    lookalike_matches: tuple[str, ...]
    untrusted_url_count: int
    obfuscated_ip_detected: bool
    invalid_ip_detected: bool
    suspicious_subdomain: bool = False


class UrlAnalyzer:
    """Offline URL extraction, canonicalization, IP validation, and lookalike detection engine."""

    URL_RE = re.compile(
        r"(?i)(?:https?://|www\.)[^\s<>\"']+"
        r"|(?<![@\w/])(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|v\.gd|shorturl\.at|ow\.ly|goo\.gl"
        r"|tiny\.cc|tr\.ee|s\.id|rebrand\.ly|t2m\.io|clck\.ru|l24\.im|short\.io|bl\.ink|qr\.ae|bit\.do)\b(?:/[^\s<>\"']*)?"
        r"|(?<![@\w/])(?:[^\W_](?:[^\W_]|-){0,61}(?<!-)\.)+(?:zip|mov)/[^\s<>\"']+"
        r"|(?<![@\w/])(?:[^\W_](?:[^\W_]|-){0,61}(?<!-)\.)+"
        r"(?:com\.tr|net\.tr|org\.tr|gov\.tr|edu\.tr|bel\.tr|gen\.tr|web\.tr|av\.tr|k12\.tr|tr"
        r"|com|net|org|xyz|top|club|click|shop|site|online|info|work|icu|cfd|sbs|buzz"
        r"|me|ly|io|app|link|live|store|pw|cc|tk|ru|cn)\b(?:/[^\s<>\"']*)?"
    )

    SUSPICIOUS_TLDS = {
        "xyz", "top", "club", "click", "shop", "site", "online", "work",
        "zip", "mov", "icu", "tk", "pw", "cc", "link", "live", "store", "cfd", "sbs", "buzz",
    }
    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "v.gd",
        "shorturl.at", "ow.ly", "goo.gl", "tiny.cc", "tr.ee", "s.id",
        "rebrand.ly", "t2m.io", "clck.ru", "l24.im", "short.io", "bl.ink", "qr.ae", "bit.do",
    }
    PROTECTED_BRAND_DOMAINS = (
        "turkiye.gov.tr", "gib.gov.tr", "uyap.gov.tr", "ptt.gov.tr",
        "garantibbva.com.tr", "isbank.com.tr", "ziraatbank.com.tr", "akbank.com",
        "yapikredi.com.tr", "vakifbank.com.tr", "halkbank.com.tr",
        "trendyol.com", "hepsiburada.com", "sahibinden.com", "turkcell.com.tr",
        "microsoft.com", "google.com", "apple.com", "paypal.com", "docusign.com", "binance.com",
    )
    TRUSTED_DOMAINS = {
        "python.org", "microsoft.com", "google.com", "apple.com", "github.com",
        "nist.gov", "cisa.gov", "nvd.nist.gov",
        *PROTECTED_BRAND_DOMAINS,
    }
    OFFICIAL_BRAND_SIBLINGS = {
        "akbank.com.tr", "garanti.com.tr", "ziraatbankasi.com.tr", "isbankasi.com.tr",
        "turkcell.com", "pttavm.com", "trbinance.com", "binance.tr",
        "sharepoint.com", "office.com", "live.com", "icloud.com",
    }

    SUBDOMAIN_LURE_TOKENS = frozenset({
        "login", "signin", "logon", "verify", "verification", "secure", "security",
        "account", "update", "auth", "authenticate", "billing", "payment", "support",
        "helpdesk", "webmail", "portal", "giris", "dogrulama", "onay", "guvenlik",
        "hesap", "odeme", "destek", "fatura", "kimlik", "sifre", "yenile", "kontrol",
    })
    SHORT_PROTECTED_SUBDOMAIN_BRANDS = frozenset({"gib", "uyap", "ptt"})

    # Precomputed once at module load to avoid per-URL skeleton recalculation.
    BRAND_SPECS: tuple[BrandSpec, ...] = tuple(
        BrandSpec(
            official=official,
            brand=split_host_parts(official)[1],
            brand_suffix=split_host_parts(official)[2],
            brand_skel=visual_skeleton(split_host_parts(official)[1]),
            brand_plus_suffix=split_host_parts(official)[1] + split_host_parts(official)[2].replace(".", ""),
            brand_plus_first_suffix=split_host_parts(official)[1] + split_host_parts(official)[2].split(".")[0],
        )
        for official in PROTECTED_BRAND_DOMAINS
    )

    @classmethod
    def normalize_defanged_text(cls, text: str) -> tuple[str, bool]:
        """Normalize defanged URL tokens (hxxps://, [.], (.), [:]) in memory without network access."""
        bounded = (text or "")[:MAX_URL_ANALYZE_CHARS]
        normalized = _INVISIBLE_CHARS_RE.sub("", bounded)
        changed = False

        def _replace_scheme(match: re.Match[str]) -> str:
            nonlocal changed
            changed = True
            suffix_s = match.group(1) or match.group(2) or ""
            return f"http{suffix_s.lower()}://"

        normalized = _DEFANG_SCHEME_RE.sub(_replace_scheme, normalized)
        for pattern, repl in (
            (_DEFANG_DOT_RE, "."),
            (_DEFANG_COLON_PORT_RE, ":"),
            (_DEFANG_SLASH_RE, "/"),
        ):
            updated = pattern.sub(repl, normalized)
            if updated != normalized:
                changed = True
                normalized = updated
        return normalized, changed

    @classmethod
    def normalize_domain(cls, host: str) -> tuple[str, bool]:
        """Normalize a hostname to lowercase ASCII/Punycode without leading www. or trailing dot.

        Returns (canonical_domain, is_valid_domain). Rejects IP literals and malformed labels.
        """
        cleaned = (host or "").strip().rstrip(".").lower()
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        if not cleaned or classify_ip_host(cleaned).is_ip_like:
            return "", False
        ascii_domain = cleaned
        if not cleaned.isascii():
            try:
                ascii_domain = cleaned.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return "", False
        if len(ascii_domain) > 253 or not _VALID_ASCII_DOMAIN_RE.fullmatch(ascii_domain):
            return "", False
        return ascii_domain, True

    @classmethod
    def is_official_domain(cls, host: str) -> bool:
        """Check whether the strictly parsed host matches or is a subdomain of an official domain.

        Note: Never implies a SAFE verdict on its own; callers must still evaluate userinfo,
        punycode, homoglyphs, content, headers, and attachments.
        """
        cleaned = (host or "").strip().rstrip(".").lower()
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        if not cleaned or not cleaned.isascii():
            return False
        return any(
            cleaned == domain or cleaned.endswith("." + domain)
            for domain in (cls.TRUSTED_DOMAINS | cls.OFFICIAL_BRAND_SIBLINGS)
        )

    @classmethod
    def detect_lookalike_brand(cls, host: str) -> str | None:
        """Detect typosquatting, homoglyph/leetspeak, deceptive subdomains, or combo-squatting."""
        cleaned = (host or "").strip().rstrip(".").lower()
        if cleaned.startswith("www."):
            cleaned = cleaned[4:]
        if not cleaned or cleaned in cls.URL_SHORTENERS or cls.is_official_domain(cleaned):
            return None

        decoded_host = cleaned
        if "xn--" in cleaned:
            try:
                decoded_host = cleaned.encode("ascii").decode("idna").lower()
            except UnicodeError:
                decoded_host = cleaned

        sub_labels, sld, suffix = split_host_parts(decoded_host)
        if not sld:
            return None
        clean_sld = sld[4:] if sld.startswith("xn--") else sld
        sld_tokens = [tok for tok in clean_sld.split("-") if tok]
        sub_tokens = [tok for lbl in sub_labels for tok in lbl.split("-") if tok]
        all_tokens = sld_tokens + sub_tokens

        if not suffix.endswith("gov.tr") and (
            "edevlet" in all_tokens
            or ("e" in sld_tokens and "devlet" in sld_tokens)
            or ("e" in sub_tokens and "devlet" in sub_tokens)
        ):
            return "turkiye.gov.tr"
        if "ziraat" in all_tokens:
            return "ziraatbank.com.tr"
        if "garanti" in all_tokens and any(
            t in all_tokens for t in ("bbva", "guvenlik", "onay", "giris", "iade", "bank", "mobil", "kart", "hesap")
        ):
            return "garantibbva.com.tr"
        if "vakif" in all_tokens and any(
            t in all_tokens for t in ("bank", "puan", "onay", "giris", "iade", "mobil", "kart", "hesap")
        ):
            return "vakifbank.com.tr"

        collapsed_sld = clean_sld.replace("-", "")
        for spec in cls.BRAND_SPECS:
            brand = spec.brand
            if spec.official in decoded_host:
                return spec.official
            if clean_sld == brand or collapsed_sld in {spec.brand_plus_suffix, spec.brand_plus_first_suffix}:
                return spec.official
            if (
                brand in sld_tokens
                or (len(brand) >= 5 and brand in sub_tokens)
                or (brand in cls.SHORT_PROTECTED_SUBDOMAIN_BRANDS and brand in sub_tokens)
            ):
                return spec.official
            if len(brand) >= 6 and (clean_sld.startswith(brand) or clean_sld.endswith(brand)):
                return spec.official
            if brand in {"ptt", "uyap", "gib"} and any(
                clean_sld.startswith(brand + lure)
                for lure in ("kargo", "teslimat", "takip", "odeme", "sorgu", "dosya", "iade", "vergi", "giris", "onay")
            ):
                return spec.official

            candidates = [clean_sld] + [tok for tok in all_tokens if len(tok) >= max(3, len(brand) - 1)]
            for cand in candidates:
                if len(cand) < 4 and cand != clean_sld and len(sld_tokens) < 2:
                    continue
                if cand != brand and visual_skeleton(cand) == spec.brand_skel:
                    return spec.official

            for cand in candidates:
                if cand == brand:
                    continue
                best_dist = min(
                    damerau_levenshtein(cand, brand),
                    damerau_levenshtein(visual_skeleton(cand), spec.brand_skel),
                )
                if len(brand) <= 4:
                    if suffix == spec.brand_suffix and best_dist == 1 and len(cand) >= 3:
                        return spec.official
                elif len(brand) == 5:
                    if cand not in {"apply"} and best_dist == 1 and len(cand) >= 4:
                        return spec.official
                elif len(brand) <= 8:
                    if best_dist == 1 and len(cand) >= len(brand) - 1:
                        return spec.official
                else:
                    if best_dist <= 2 and len(cand) >= len(brand) - 1:
                        return spec.official
        return None

    @classmethod
    def _build_canonical_url(
        cls,
        *,
        scheme: str,
        ascii_host: str,
        ip_info: IpClassification,
        port: int | None,
        path: str,
        query: str,
    ) -> str | None:
        """Build a canonical, userinfo-free, fragment-free URL string for valid hosts only."""
        if ip_info.is_obfuscated_ip or ip_info.is_invalid_ip:
            return None
        if ip_info.is_valid_standard_ip and ip_info.canonical_ip:
            host_part = f"[{ip_info.canonical_ip}]" if ip_info.ip_version == 6 else ip_info.canonical_ip
        else:
            norm_dom, ok = cls.normalize_domain(ascii_host)
            if not ok:
                return None
            host_part = norm_dom

        scheme_l = scheme.lower() if scheme.lower() in {"http", "https"} else "https"
        port_part = ""
        if port is not None and not ((scheme_l == "http" and port == 80) or (scheme_l == "https" and port == 443)):
            port_part = f":{port}"

        norm_path = path or ""
        if norm_path == "/":
            norm_path = ""
        query_part = f"?{query}" if query else ""
        return f"{scheme_l}://{host_part}{port_part}{norm_path}{query_part}"

    @classmethod
    def analyze_url(cls, raw_url: str) -> UrlFinding | None:
        """Parse and evaluate a single URL or bare domain reference completely offline."""
        candidate = (raw_url or "").strip().rstrip(_TRAILING_URL_PUNCT)
        if not candidate:
            return None
        has_scheme = bool(re.match(r"(?i)^https?://", candidate))
        try:
            parsed = urlsplit(candidate if has_scheme else "https://" + candidate)
        except ValueError:
            # Malformed IPv6/netloc in URL (e.g. http://[::ggg]/login)
            netloc_match = re.match(r"(?i)^https?://([^/?#]+)", candidate)
            bad_host = netloc_match.group(1) if netloc_match else candidate[:80]
            ip_info = IpClassification(
                raw_host=bad_host,
                is_ip_like=True,
                is_valid_standard_ip=False,
                scope="invalid",
                is_invalid_ip=True,
                suspicious_reason=f"Bozuk veya geçersiz URL/IP sözdizimi: {bad_host[:80]}",
            )
            return UrlFinding(
                raw=raw_url,
                canonical_url=None,
                scheme="https",
                had_scheme=has_scheme,
                host=bad_host.lower(),
                ascii_host=bad_host.lower(),
                port=None,
                path="",
                has_userinfo="@" in bad_host,
                ip_info=ip_info,
                is_official=False,
                is_trusted_context=False,
                is_suspicious_tld=False,
                is_shortener=False,
                is_punycode=False,
                is_non_ascii=not bad_host.isascii(),
                lookalike_target=None,
                is_deceptive=True,
                flags=(f"URL içinde yanıltıcı kullanıcı bilgisi/IP: {candidate[:120]}", ip_info.suspicious_reason),
            )

        raw_hostname = (parsed.hostname or "").rstrip(".").lower()
        if not raw_hostname:
            return None

        # Preserve raw netloc host segment before urlsplit lowercasing/stripping for bracketed check.
        host = raw_hostname[4:] if raw_hostname.startswith("www.") else raw_hostname
        first_label = host.split(".")[0]
        if not has_scheme and host not in cls.URL_SHORTENERS and len(first_label) < 2 and host.count(".") < 2:
            return None

        try:
            port = parsed.port
        except ValueError:
            port = None

        has_userinfo = parsed.username is not None
        ip_info = classify_ip_host(raw_hostname)
        is_non_ascii_host = not host.isascii()
        ascii_host = host
        if is_non_ascii_host:
            try:
                ascii_host = host.encode("idna").decode("ascii").lower()
            except UnicodeError:
                ascii_host = host

        finding_flags: list[str] = []
        is_deceptive = False
        is_punycode = False
        is_suspicious_tld = False
        is_shortener = False
        is_suspicious_subdomain = False
        lookalike_target: str | None = None

        if has_userinfo or ip_info.is_ip_like:
            finding_flags.append(f"URL içinde yanıltıcı kullanıcı bilgisi/IP: {candidate[:120]}")
            if ip_info.suspicious_reason:
                finding_flags.append(ip_info.suspicious_reason)
            is_deceptive = True

        if is_non_ascii_host:
            finding_flags.append(f"Unicode/IDN homoglyph alan adı şüphesi: {host[:120]}")
            is_punycode = True
            is_deceptive = True

        is_official = cls.is_official_domain(host) and not ip_info.is_ip_like
        is_trusted_context = bool(is_official and not has_userinfo and not is_non_ascii_host and not is_deceptive)

        if not is_official:
            matched_brand = cls.detect_lookalike_brand(host) or (
                cls.detect_lookalike_brand(ascii_host) if ascii_host != host else None
            )
            if matched_brand:
                lookalike_target = matched_brand
                finding_flags.append(
                    f"Marka taklidi (lookalike/typosquatting) alan adı şüphesi: {host[:100]} (hedef: {matched_brand})"
                )

            tld = ascii_host.rsplit(".", 1)[-1].lower() if "." in ascii_host else ""
            if tld in cls.SUSPICIOUS_TLDS and not ip_info.is_ip_like:
                finding_flags.append(f"Şüpheli alan adı uzantısı: .{tld}")
                is_suspicious_tld = True

            if not is_non_ascii_host and any(label.startswith("xn--") for label in host.split(".") if label):
                finding_flags.append(f"Punycode/IDN benzer alan adı şüphesi: {host[:120]}")
                is_punycode = True
                is_deceptive = True

            if host in cls.URL_SHORTENERS or ascii_host in cls.URL_SHORTENERS:
                finding_flags.append(f"Kısaltılmış URL (gerçek hedef gizli): {host}")
                is_shortener = True

            if not ip_info.is_ip_like and not is_shortener:
                sub_labels, _sld, _suffix = split_host_parts(ascii_host)
                if sub_labels:
                    sub_tokens = {
                        tok
                        for lbl in sub_labels
                        for tok in lbl.split("-")
                        if tok
                    }
                    matched_lures = sub_tokens & cls.SUBDOMAIN_LURE_TOKENS
                    if len(matched_lures) >= 2 or (len(sub_labels) >= 3 and len(matched_lures) >= 1):
                        is_suspicious_subdomain = True
                        finding_flags.append(
                            f"Şüpheli çoklu giriş/doğrulama alt alan adı yapısı: {host[:100]}"
                        )

        canonical_url = cls._build_canonical_url(
            scheme=parsed.scheme or "https",
            ascii_host=ascii_host,
            ip_info=ip_info,
            port=port,
            path=parsed.path,
            query=parsed.query,
        )

        return UrlFinding(
            raw=raw_url,
            canonical_url=canonical_url,
            scheme=(parsed.scheme or "https").lower(),
            had_scheme=has_scheme,
            host=host,
            ascii_host=ascii_host,
            port=port,
            path=parsed.path or "",
            has_userinfo=has_userinfo,
            ip_info=ip_info,
            is_official=is_official,
            is_trusted_context=is_trusted_context,
            is_suspicious_tld=is_suspicious_tld,
            is_shortener=is_shortener,
            is_punycode=is_punycode,
            is_non_ascii=is_non_ascii_host,
            lookalike_target=lookalike_target,
            is_deceptive=is_deceptive,
            is_suspicious_subdomain=is_suspicious_subdomain,
            flags=tuple(finding_flags),
        )

    def analyze_text(self, text: str) -> UrlAnalysisResult:
        """Normalize defanged patterns and analyze all URLs/domains in text offline."""
        normalized_body, defanged_url = self.normalize_defanged_text(text)
        raw_urls = self.URL_RE.findall(normalized_body)[:MAX_URLS_EXTRACTED]

        urls: list[str] = []
        findings: list[UrlFinding] = []
        flags: list[str] = []
        suspicious_domain = False
        deceptive_url = False
        shortened_url = False
        punycode_url = False
        lookalike_domain = False
        lookalike_matches: list[str] = []
        untrusted_url_count = 0
        obfuscated_ip_detected = False
        invalid_ip_detected = False
        suspicious_subdomain = False

        for raw_url in raw_urls:
            finding = self.analyze_url(raw_url)
            if finding is None:
                continue
            urls.append(raw_url)
            findings.append(finding)
            flags.extend(finding.flags)

            if finding.is_deceptive:
                deceptive_url = True
            if finding.is_punycode:
                punycode_url = True
            if finding.is_suspicious_tld:
                suspicious_domain = True
            if finding.is_shortener:
                shortened_url = True
            if finding.ip_info.is_obfuscated_ip:
                obfuscated_ip_detected = True
            if finding.ip_info.is_invalid_ip:
                invalid_ip_detected = True
            if finding.is_suspicious_subdomain:
                suspicious_subdomain = True
            if finding.lookalike_target:
                lookalike_domain = True
                match_desc = f"{finding.host} -> {finding.lookalike_target}"
                if match_desc not in lookalike_matches:
                    lookalike_matches.append(match_desc)
            if not finding.is_trusted_context:
                untrusted_url_count += 1

        if defanged_url and untrusted_url_count > 0:
            flags.append("Etkisizleştirilmiş (defanged) bağlantı kalıbı normalize edilerek analiz edildi")

        return UrlAnalysisResult(
            normalized_text=normalized_body,
            defanged_url=defanged_url,
            urls=tuple(urls),
            findings=tuple(findings),
            flags=tuple(flags),
            suspicious_domain=suspicious_domain,
            deceptive_url=deceptive_url,
            shortened_url=shortened_url,
            punycode_url=punycode_url,
            lookalike_domain=lookalike_domain,
            lookalike_matches=tuple(lookalike_matches),
            untrusted_url_count=untrusted_url_count,
            obfuscated_ip_detected=obfuscated_ip_detected,
            invalid_ip_detected=invalid_ip_detected,
            suspicious_subdomain=suspicious_subdomain,
        )


__all__ = [
    "MAX_URL_ANALYZE_CHARS",
    "MAX_URLS_EXTRACTED",
    "BrandSpec",
    "IpClassification",
    "UrlFinding",
    "UrlAnalysisResult",
    "UrlAnalyzer",
    "classify_ip_host",
    "damerau_levenshtein",
    "fold_turkish",
    "is_ip_literal",
    "split_host_parts",
    "visual_skeleton",
]
