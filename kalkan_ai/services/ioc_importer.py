"""Offline STIX 2.1 JSON & CSV IOC Importer with normalization and quarantine reporting (PAKET 5B).

Security & Reliability Invariants:
- Python stdlib ONLY — zero network, zero OS execution, zero schema DDL inside `kalkan_ai/services/`.
- Strict resource caps checked BEFORE parsing:
  * MAX_IMPORT_FILE_BYTES = 10 MB
  * MAX_IMPORT_RECORDS = 5,000
  * MAX_JSON_DEPTH = 12
- Supports IPv4, IPv6, domain, URL, MD5, SHA-1, and SHA-256 normalization.
- Poisoned, malformed, or unsupported rows NEVER crash the importer; they are isolated into
  `quarantined` and `errors` with clear reasons.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kalkan_ai.core.sanitization import redact_sensitive_preview, redact_url_secrets

MAX_IMPORT_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_IMPORT_RECORDS = 5_000
MAX_JSON_DEPTH = 12
MAX_IOC_VALUE_LEN = 2048

VALID_IOC_TYPES: frozenset[str] = frozenset({
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
})

_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_CTRL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@")

_STIX_PATTERN_MATCHERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ipv4", re.compile(r"^\[\s*ipv4-addr:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("ipv6", re.compile(r"^\[\s*ipv6-addr:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("domain", re.compile(r"^\[\s*domain-name:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("url", re.compile(r"^\[\s*url:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("md5", re.compile(r"^\[\s*file:hashes\.(?:'MD5'|MD5)\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("sha1", re.compile(r"^\[\s*file:hashes\.(?:'SHA-1'|SHA-1)\s*=\s*'([^'\r\n]+)'\s*\]$")),
    ("sha256", re.compile(r"^\[\s*file:hashes\.(?:'SHA-256'|SHA-256)\s*=\s*'([^'\r\n]+)'\s*\]$")),
)

_TYPE_ALIASES: dict[str, str] = {
    "ip": "ip",
    "ipv4": "ipv4",
    "ipv4-addr": "ipv4",
    "ipv6": "ipv6",
    "ipv6-addr": "ipv6",
    "domain": "domain",
    "domain-name": "domain",
    "hostname": "domain",
    "url": "url",
    "uri": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "hash": "hash",
}


class IocImportLimitError(ValueError):
    """Raised when an IOC import file exceeds safety size, depth, or record count limits."""


@dataclass(frozen=True)
class NormalizedIocRecord:
    """Single validated, normalized IOC record."""

    ioc_type: str  # ipv4 | ipv6 | domain | url | md5 | sha1 | sha256
    value_norm: str
    source_format: str  # "stix21" | "csv"
    verdict: str = "MALICIOUS"
    description: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class QuarantinedIocRecord:
    """Malformed, unsupported, or poisoned row isolated during import without crashing."""

    index: int
    raw_preview: str
    reason: str


@dataclass(frozen=True)
class IocImportResult:
    """Structured result of parsing a STIX 2.1 or CSV IOC source."""

    source_name: str
    source_format: str
    file_sha256: str
    size_bytes: int
    total_seen: int
    valid_records: tuple[NormalizedIocRecord, ...]
    quarantined: tuple[QuarantinedIocRecord, ...] = ()
    errors: tuple[str, ...] = ()
    duplicate_count: int = 0

    @property
    def valid_count(self) -> int:
        return len(self.valid_records)

    @property
    def quarantined_count(self) -> int:
        return len(self.quarantined)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "source_format": self.source_format,
            "file_sha256": self.file_sha256,
            "size_bytes": self.size_bytes,
            "total_seen": self.total_seen,
            "valid_count": self.valid_count,
            "quarantined_count": self.quarantined_count,
            "duplicate_count": self.duplicate_count,
            "errors": list(self.errors[:25]),
        }


def _check_json_depth(obj: Any, *, max_depth: int = MAX_JSON_DEPTH, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise IocImportLimitError(f"JSON derinlik sınırı ({max_depth}) aşıldı.")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_json_depth(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_depth(item, max_depth=max_depth, _depth=_depth + 1)


def _sanitize_metadata_text(raw: str, *, max_len: int = 160) -> str:
    """Strip BiDi/control chars and neutralize CSV formula prefixes on imported metadata."""
    cleaned = _CTRL_OR_BIDI_RE.sub("", str(raw or "")).strip()
    while cleaned and cleaned[0] in _CSV_DANGEROUS_PREFIXES:
        cleaned = cleaned[1:].lstrip()
    return redact_sensitive_preview(cleaned, max_len=max_len)


def _refang_value(raw: str) -> str:
    text = str(raw or "").strip()
    text = text.replace("[.]", ".").replace("(.)", ".")
    text = re.sub(r"(?i)^hxxps://", "https://", text)
    text = re.sub(r"(?i)^hxxp://", "http://", text)
    return text.strip()


def normalize_ioc(raw_value: str, *, hinted_type: str = "") -> tuple[str, str]:
    """Validate and normalize an IOC value into `(ioc_type, value_norm)` or raise `ValueError`."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError("Boş IOC değeri.")
    if _CTRL_OR_BIDI_RE.search(raw_value):
        raise ValueError("Kontrol veya görünmez BiDi karakteri içeren IOC reddedildi.")
    cleaned = _refang_value(raw_value)
    if len(cleaned) > MAX_IOC_VALUE_LEN:
        raise ValueError(f"IOC uzunluğu {MAX_IOC_VALUE_LEN} karakter sınırını aşıyor.")
    if cleaned.startswith(_CSV_DANGEROUS_PREFIXES):
        raise ValueError("Potansiyel CSV formül enjeksiyonu öneki içeren kayıt karantinaya alındı.")

    hint = _TYPE_ALIASES.get((hinted_type or "").strip().lower(), "")

    # 1. Explicit or auto-detected IPv4 / IPv6
    if hint in {"ip", "ipv4", "ipv6"} or not hint:
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            kind = "ipv6" if ip_obj.version == 6 else "ipv4"
            if hint in {"ipv4", "ipv6"} and kind != hint:
                raise ValueError(f"IP türü uyuşmazlığı: beklenen={hint}, gerçek={kind}")
            return kind, ip_obj.compressed
        except ValueError:
            if hint in {"ip", "ipv4", "ipv6"}:
                raise ValueError(f"Geçersiz IP adresi: {cleaned[:64]}")

    # 2. Hashes: MD5 / SHA-1 / SHA-256
    if hint in {"md5", "sha1", "sha256", "hash"} or not hint:
        if _SHA256_RE.fullmatch(cleaned) and hint in {"", "hash", "sha256"}:
            return "sha256", cleaned.lower()
        if _SHA1_RE.fullmatch(cleaned) and hint in {"", "hash", "sha1"}:
            return "sha1", cleaned.lower()
        if _MD5_RE.fullmatch(cleaned) and hint in {"", "hash", "md5"}:
            return "md5", cleaned.lower()
        if hint in {"md5", "sha1", "sha256", "hash"}:
            raise ValueError(f"Geçersiz {hint.upper()} hash biçimi.")

    # 3. URL
    if hint == "url" or (not hint and cleaned.lower().startswith(("http://", "https://"))):
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Geçersiz URL biçimi (yalnızca http/https kabul edilir).")
        safe_url = redact_url_secrets(cleaned)
        return "url", safe_url

    # 4. Domain
    if hint == "domain" or not hint:
        dom = cleaned.lower().rstrip(".")
        if _DOMAIN_RE.fullmatch(dom):
            return "domain", dom
        raise ValueError(f"Geçersiz alan adı: {dom[:64]}")

    raise ValueError(f"Desteklenmeyen IOC türü: {hinted_type!r}")


class IocImporter:
    """Parses, validates, normalizes, and quarantines STIX 2.1 JSON and CSV IOC lists."""

    def __init__(
        self,
        *,
        max_file_bytes: int = MAX_IMPORT_FILE_BYTES,
        max_records: int = MAX_IMPORT_RECORDS,
    ):
        self.max_file_bytes = max(1024, int(max_file_bytes))
        self.max_records = max(1, int(max_records))

    def parse_csv_text(self, csv_text: str, *, source_name: str = "inline.csv") -> IocImportResult:
        raw_bytes = (csv_text or "").encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_file_bytes:
            raise IocImportLimitError(
                f"CSV boyutu güvenlik sınırını aşıyor ({len(raw_bytes)} > {self.max_file_bytes} bayt)."
            )
        file_sha = hashlib.sha256(raw_bytes).hexdigest()

        reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff"), newline=""))
        valid: list[NormalizedIocRecord] = []
        quarantined: list[QuarantinedIocRecord] = []
        errors: list[str] = []
        seen_keys: set[tuple[str, str]] = set()
        duplicates = 0
        total_seen = 0

        try:
            row_iter = enumerate(reader, start=1)
            for row_idx, row in row_iter:
                total_seen += 1
                if total_seen > self.max_records:
                    raise IocImportLimitError(
                        f"CSV kayıt sayısı üst sınırı ({self.max_records}) aşıldı."
                    )
                if not isinstance(row, dict):
                    continue
                norm_row = {str(k or "").strip().lower(): str(v or "").strip() for k, v in row.items()}
                raw_val = norm_row.get("value") or norm_row.get("indicator") or norm_row.get("ioc") or ""
                hint_type = norm_row.get("type") or norm_row.get("ioc_type") or ""
                verdict = _sanitize_metadata_text(norm_row.get("verdict") or "MALICIOUS", max_len=24).upper() or "MALICIOUS"
                desc = _sanitize_metadata_text(norm_row.get("description") or norm_row.get("summary") or "", max_len=160)
                raw_tags = norm_row.get("tags") or ""
                tags = tuple(
                    t for t in (_sanitize_metadata_text(x, max_len=32).lower() for x in re.split(r"[;,|]", raw_tags))
                    if t
                )[:8]

                try:
                    ioc_type, val_norm = normalize_ioc(raw_val, hinted_type=hint_type)
                except ValueError as exc:
                    reason = str(exc)
                    quarantined.append(
                        QuarantinedIocRecord(
                            index=row_idx,
                            raw_preview=redact_sensitive_preview(raw_val or str(row), max_len=96),
                            reason=reason,
                        )
                    )
                    errors.append(f"Satır {row_idx}: {reason}")
                    continue

                key = (ioc_type, val_norm)
                if key in seen_keys:
                    duplicates += 1
                    continue
                seen_keys.add(key)
                valid.append(
                    NormalizedIocRecord(
                        ioc_type=ioc_type,
                        value_norm=val_norm,
                        source_format="csv",
                        verdict=verdict,
                        description=desc,
                        tags=tags,
                    )
                )
        except csv.Error as exc:
            reason = f"Geçersiz CSV sözdizimi: {exc}"
            quarantined.append(
                QuarantinedIocRecord(
                    index=max(1, total_seen + 1),
                    raw_preview=redact_sensitive_preview(csv_text, max_len=96),
                    reason=reason,
                )
            )
            errors.append(reason)

        return IocImportResult(
            source_name=source_name,
            source_format="csv",
            file_sha256=file_sha,
            size_bytes=len(raw_bytes),
            total_seen=total_seen,
            valid_records=tuple(valid),
            quarantined=tuple(quarantined),
            errors=tuple(errors),
            duplicate_count=duplicates,
        )

    def parse_stix_json_text(self, json_text: str, *, source_name: str = "inline.json") -> IocImportResult:
        raw_bytes = (json_text or "").encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_file_bytes:
            raise IocImportLimitError(
                f"STIX JSON boyutu güvenlik sınırını aşıyor ({len(raw_bytes)} > {self.max_file_bytes} bayt)."
            )
        file_sha = hashlib.sha256(raw_bytes).hexdigest()

        try:
            payload = json.loads(json_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Geçersiz STIX 2.1 JSON sözdizimi: {exc}") from exc

        _check_json_depth(payload, max_depth=MAX_JSON_DEPTH)

        if isinstance(payload, dict) and payload.get("type") == "bundle":
            objects = payload.get("objects")
            if not isinstance(objects, list):
                raise ValueError("STIX 2.1 bundle 'objects' alanı liste olmalıdır.")
        elif isinstance(payload, dict) and payload.get("type") == "indicator":
            objects = [payload]
        elif isinstance(payload, list):
            objects = payload
        else:
            raise ValueError("Desteklenmeyen STIX 2.1 JSON yapısı (bundle veya indicator bekleniyor).")

        if len(objects) > self.max_records:
            raise IocImportLimitError(
                f"STIX 2.1 nesne sayısı üst sınırı ({self.max_records}) aşıldı."
            )

        valid: list[NormalizedIocRecord] = []
        quarantined: list[QuarantinedIocRecord] = []
        errors: list[str] = []
        seen_keys: set[tuple[str, str]] = set()
        duplicates = 0
        total_seen = 0

        for idx, obj in enumerate(objects, start=1):
            if not isinstance(obj, dict):
                total_seen += 1
                reason = "STIX nesnesi JSON sözlüğü değil."
                quarantined.append(QuarantinedIocRecord(index=idx, raw_preview=str(obj)[:80], reason=reason))
                errors.append(f"Nesne {idx}: {reason}")
                continue
            if str(obj.get("type") or "").lower() != "indicator":
                continue

            total_seen += 1
            pattern = str(obj.get("pattern") or "").strip()
            matched_kind = ""
            extracted_val = ""
            for kind, regex in _STIX_PATTERN_MATCHERS:
                m = regex.fullmatch(pattern)
                if m:
                    matched_kind = kind
                    extracted_val = m.group(1).replace("\\'", "'").replace("\\\\", "\\")
                    break

            if not matched_kind:
                reason = "Desteklenmeyen veya geçersiz STIX 2.1 indicator pattern."
                quarantined.append(
                    QuarantinedIocRecord(
                        index=idx,
                        raw_preview=redact_sensitive_preview(pattern, max_len=96),
                        reason=reason,
                    )
                )
                errors.append(f"Nesne {idx}: {reason}")
                continue

            try:
                ioc_type, val_norm = normalize_ioc(extracted_val, hinted_type=matched_kind)
            except ValueError as exc:
                reason = str(exc)
                quarantined.append(
                    QuarantinedIocRecord(
                        index=idx,
                        raw_preview=redact_sensitive_preview(extracted_val, max_len=96),
                        reason=reason,
                    )
                )
                errors.append(f"Nesne {idx}: {reason}")
                continue

            key = (ioc_type, val_norm)
            if key in seen_keys:
                duplicates += 1
                continue
            seen_keys.add(key)
            desc = _sanitize_metadata_text(str(obj.get("description") or obj.get("name") or ""), max_len=160)
            raw_labels = obj.get("labels") or obj.get("indicator_types") or []
            tags = (
                tuple(
                    t for t in (_sanitize_metadata_text(str(x), max_len=32).lower() for x in raw_labels)
                    if t
                )[:8]
                if isinstance(raw_labels, list)
                else ()
            )
            valid.append(
                NormalizedIocRecord(
                    ioc_type=ioc_type,
                    value_norm=val_norm,
                    source_format="stix21",
                    verdict="MALICIOUS",
                    description=desc,
                    tags=tags,
                )
            )

        return IocImportResult(
            source_name=source_name,
            source_format="stix21",
            file_sha256=file_sha,
            size_bytes=len(raw_bytes),
            total_seen=total_seen,
            valid_records=tuple(valid),
            quarantined=tuple(quarantined),
            errors=tuple(errors),
            duplicate_count=duplicates,
        )

    def import_file(self, file_path: str | Path, *, fmt: str = "auto") -> IocImportResult:
        """Read and parse a local STIX 2.1 JSON or CSV file with strict pre-read size validation."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"IOC dosyası bulunamadı: {path}")
        size = path.stat().st_size
        if size > self.max_file_bytes:
            raise IocImportLimitError(
                f"Dosya boyutu güvenlik sınırını aşıyor ({size} > {self.max_file_bytes} bayt)."
            )
        text = path.read_text(encoding="utf-8", errors="replace")
        chosen = (fmt or "auto").strip().lower()
        if chosen == "auto":
            if path.suffix.lower() in {".json", ".stix"} or text.lstrip().startswith(("{", "[")):
                chosen = "stix21"
            else:
                chosen = "csv"
        if chosen in {"stix", "stix21", "json"}:
            return self.parse_stix_json_text(text, source_name=path.name)
        if chosen == "csv":
            return self.parse_csv_text(text, source_name=path.name)
        raise ValueError(f"Desteklenmeyen IOC içe aktarma biçimi: {fmt!r}")


__all__ = [
    "IocImportLimitError",
    "IocImportResult",
    "IocImporter",
    "MAX_IMPORT_FILE_BYTES",
    "MAX_IMPORT_RECORDS",
    "MAX_JSON_DEPTH",
    "NormalizedIocRecord",
    "QuarantinedIocRecord",
    "VALID_IOC_TYPES",
    "normalize_ioc",
]
