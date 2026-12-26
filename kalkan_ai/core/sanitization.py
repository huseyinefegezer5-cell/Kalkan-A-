"""Single-source sanitization, CSV safety, credential redaction, and PII preview helpers."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_BIDI_AND_ZERO_WIDTH_RE = re.compile(
    r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)
_CTRL_NON_WS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")

_ALLOWLIST_ENTRY_RE = re.compile(
    r"^(?:[a-z0-9_.+-]+@)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_IBAN_RE = re.compile(r"\bTR\d{2}[\s-]?(?:\d[\s-]?){20,24}\b", re.IGNORECASE)
_CARD_RE = re.compile(r"(?<![0-9a-fA-F])(?:\d{4}[\s-]?){3}\d{4}(?![0-9a-fA-F])")
_TCKN_RE = re.compile(r"(?<![0-9a-fA-F])[1-9]\d{10}(?![0-9a-fA-F])")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?90[\s.-]*)?0?5\d{2}[\s.-]*\d{3}[\s.-]*\d{2}[\s.-]*\d{2}(?!\d)")
_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9_.+-]{1,64})@([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+)\b")

_URL_IN_TEXT_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"'`]+")
_TRAILING_URL_PUNCT = ".,!?;:)]}"
_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "session_id",
    "jwt",
    "sig",
    "signature",
})

_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!\[SECRET-MASKED\])[A-Za-z0-9._~+/=-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bsk-(?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
)
_JSON_SECRET_KV_RE = re.compile(
    r'(?i)("(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|'
    r'secret(?:[_-]?key)?|client[_-]?secret|token|password|passwd|'
    r'parola(?:nız|niz|nı|ni|m)?|şifre(?:niz|ni|m)?|sifre(?:niz|ni|m)?)"\s*:\s*")'
    r'(?!\[(?:SECRET|OTP|USERINFO)-MASKED\])([^"\r\n]{3,})(")'
)
_APIKEY_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|secret[_-]?key|client[_-]?secret|auth[_-]?token)"
    r"\s*([:=])\s*(?!\[(?:SECRET|OTP|USERINFO)-MASKED\])([^\s,;\"'<>\]\}]{4,})"
)
_PASSWORD_KV_RE = re.compile(
    r"(?i)\b(password|passwd|app\s+password|parola(?:nız|niz|nı|ni|mız|miz|sı|si|m)?|"
    r"şifre(?:niz|ni|miz|si|m)?|sifre(?:niz|ni|miz|si|m)?)"
    r"\s*[:=]\s*(?!\[(?:SECRET|OTP|USERINFO)-MASKED\])([^\s,;\"'<>\]\}]{3,})"
)
_OTP_AFTER_RE = re.compile(
    r"(?i)\b(otp(?:\s+kodu(?:nuz|nu)?)?|doğrulama\s+kodu(?:nuz|nu)?|dogrulama\s+kodu(?:nuz|nu)?|"
    r"sms\s+kodu(?:nuz|nu)?|onay\s+kodu(?:nuz|nu)?|verification\s+code|one[- ]time\s+(?:code|passcode)|"
    r"tek\s+kullanımlık\s+(?:kod(?:unuz|unu)?|şifre(?:niz|ni)?|sifre(?:niz|ni)?))"
    r"\s*[:=\-]?\s*(\d{4,8})\b"
)
_OTP_BEFORE_RE = re.compile(
    r"(?i)\b(\d{4,8})(\s+(?:sayılı\s+|nolu\s+)?(?:tek\s+kullanımlık\s+)?"
    r"(?:otp(?:\s+kodu(?:nuz|nu)?)?|doğrulama\s+kodu(?:nuz|nu)?|dogrulama\s+kodu(?:nuz|nu)?|"
    r"sms\s+kodu(?:nuz|nu)?|onay\s+kodu(?:nuz|nu)?|verification\s+code|one[- ]time\s+(?:code|passcode)))\b"
)


def strip_bidi_controls(value: object) -> str:
    """Remove Unicode BiDi override/isolate, zero-width, and non-printable control characters."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    cleaned = _BIDI_AND_ZERO_WIDTH_RE.sub("", text)
    return _CTRL_NON_WS_RE.sub("", cleaned)


def sanitize_csv_cell(value: object) -> str:
    """Neutralize BiDi spoofing and CSV Formula Injection (DDE/Excel) on exported table cells."""
    text = strip_bidi_controls(value)
    if not text:
        return ""
    if text.startswith(CSV_FORMULA_PREFIXES) or text.lstrip(" \t\r\n").startswith(CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def redact_credentials(message: str, *secrets: str) -> str:
    """Mask any secret/password occurrences in error messages or logs."""
    redacted = str(message)
    for secret in secrets:
        if not secret:
            continue
        variants = {secret, repr(secret)[1:-1]}
        for candidate in sorted(variants, key=len, reverse=True):
            if candidate and candidate in redacted:
                redacted = redacted.replace(candidate, "***")
    return redacted


def content_sha256(text: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text for deduplication without storing raw payloads."""
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


def _mask_single_url(raw_url: str) -> str:
    """Mask URL userinfo and sensitive query parameter values while preserving percent-encoding."""
    trailing = ""
    core = raw_url
    while core and core[-1] in _TRAILING_URL_PUNCT:
        if core[-1] == "]" and core.endswith("[SECRET-MASKED]"):
            break
        trailing = core[-1] + trailing
        core = core[:-1]
    if not core:
        return raw_url

    try:
        parsed = urlsplit(core)
    except ValueError:
        return raw_url

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if userinfo and userinfo != "[USERINFO-MASKED]":
            netloc = f"[USERINFO-MASKED]@{hostport}"

    query = parsed.query
    if query:
        masked_parts: list[str] = []
        for segment in query.split("&"):
            if "=" in segment:
                key, val = segment.split("=", 1)
                if key.strip().lower() in _SENSITIVE_QUERY_KEYS and val and val != "[SECRET-MASKED]":
                    masked_parts.append(f"{key}=[SECRET-MASKED]")
                else:
                    masked_parts.append(segment)
            else:
                masked_parts.append(segment)
        query = "&".join(masked_parts)

    rebuilt = f"{parsed.scheme}://{netloc}{parsed.path}"
    if query:
        rebuilt += f"?{query}"
    if parsed.fragment:
        rebuilt += f"#{parsed.fragment}"
    return rebuilt + trailing


def redact_url_secrets(text: str) -> str:
    """Mask URL userinfo (user:pass@ or user@) and sensitive query params without altering percent-encoding."""
    if not text:
        return ""
    return _URL_IN_TEXT_RE.sub(lambda m: _mask_single_url(m.group(0)), text)


def redact_sensitive_text(text: str) -> str:
    """Idempotently mask secrets, tokens, OTPs, URL credentials, and PII while preserving technical IOCs."""
    if not text:
        return ""
    masked = redact_url_secrets(text)
    masked = _BEARER_RE.sub("Bearer [SECRET-MASKED]", masked)
    masked = _JWT_RE.sub("[SECRET-MASKED]", masked)
    masked = _PREFIX_TOKEN_RE.sub("[SECRET-MASKED]", masked)
    masked = _JSON_SECRET_KV_RE.sub(lambda m: f"{m.group(1)}[SECRET-MASKED]{m.group(3)}", masked)
    masked = _APIKEY_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[SECRET-MASKED]", masked)
    masked = _PASSWORD_KV_RE.sub(lambda m: f"{m.group(1)}: [SECRET-MASKED]", masked)
    masked = _OTP_AFTER_RE.sub(lambda m: f"{m.group(1)}: [OTP-MASKED]", masked)
    masked = _OTP_BEFORE_RE.sub(lambda m: f"[OTP-MASKED]{m.group(2)}", masked)
    masked = _IBAN_RE.sub("[IBAN-MASKED]", masked)
    masked = _CARD_RE.sub("[CARD-MASKED]", masked)
    masked = _PHONE_RE.sub("[PHONE-MASKED]", masked)
    masked = _TCKN_RE.sub("[ID-MASKED]", masked)
    masked = _EMAIL_RE.sub(lambda m: f"{m.group(1)[:1]}***@{m.group(2)}", masked)
    return masked


def redact_sensitive_preview(text: str, max_len: int = 140) -> str:
    """Produce a bounded, PII- and secret-masked preview suitable for SQLite logs without storing full bodies."""
    collapsed = " ".join((text or "").split())
    if not collapsed:
        return ""
    masked = redact_sensitive_text(collapsed)
    if len(masked) > max_len:
        return masked[: max(0, max_len - 1)].rstrip() + "…"
    return masked


def normalize_allowlist_entry(raw_entry: str) -> str:
    """Normalize and validate an allowlist email address or domain in lowercase."""
    cleaned = (raw_entry or "").strip().strip("\"'<>").strip().lower()
    if cleaned.startswith("@"):
        cleaned = cleaned[1:].strip()
    if not cleaned:
        raise ValueError("Beyaz liste kaydı boş olamaz.")
    if not _ALLOWLIST_ENTRY_RE.match(cleaned):
        raise ValueError("Geçerli bir e-posta adresi (ornek@kurum.com.tr) veya alan adı (kurum.com.tr) girin.")
    return cleaned
