"""Offline Threat Feed Importer supporting CSV and STIX 2.1 bundles (PAKET 2A).

Security & Reliability Invariants:
- Strictly offline: zero network requests, zero URL visits, zero file execution.
- Strict resource limits checked BEFORE parsing / DB transactions:
  - MAX_FEED_FILE_BYTES = 10 MB
  - MAX_FEED_RECORDS = 5,000
  - MAX_JSON_DEPTH = 12
  - MAX_STIX_OBJECTS = 10,000
- STIX 2.1 pattern parsing is strictly allowlist regex-based (no eval / dynamic execution).
- Full file validation runs in memory BEFORE opening any SQLite transaction.
- Import executes inside a single atomic `db.transaction()` with audit logging;
  any failure rolls back completely with zero partial records.
- Error messages never expose raw IOC lists or credentials.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kalkan_ai.core.sanitization import redact_credentials, redact_sensitive_text
from kalkan_ai.core.schemas import IocType
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import (
    VALID_FEED_FORMATS as ALLOWED_FEED_FORMATS,
    VALID_VERDICTS as ALLOWED_VERDICTS,
    ThreatIntelRepository,
)
from kalkan_ai.engines.url_analyzer import UrlAnalyzer, classify_ip_host

MAX_FEED_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_FEED_RECORDS = 5_000
MAX_JSON_DEPTH = 12
MAX_STIX_OBJECTS = 10_000

MAX_FEED_NAME_LEN = 80
MAX_SUMMARY_LEN = 140
MAX_TAGS_PER_ENTRY = 10
MAX_TAG_LEN = 32
MAX_IOC_VALUE_LEN = 2048

_SHA256_FULL_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# Strict allowlist regexes for STIX 2.1 Indicator patterns (NO eval, NO compound OR/AND execution)
_STIX_PATTERN_RULES: tuple[tuple[IocType, re.Pattern[str]], ...] = (
    (IocType.IP, re.compile(r"^\[\s*ipv4-addr:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    (IocType.IP, re.compile(r"^\[\s*ipv6-addr:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    (IocType.DOMAIN, re.compile(r"^\[\s*domain-name:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    (IocType.URL, re.compile(r"^\[\s*url:value\s*=\s*'([^'\r\n]+)'\s*\]$")),
    (IocType.SHA256, re.compile(r"^\[\s*file:hashes\.(?:'SHA-256'|SHA-256)\s*=\s*'([^'\r\n]+)'\s*\]$")),
)

_CSV_TYPE_ALIASES: dict[str, IocType] = {
    "ip": IocType.IP,
    "ipv4": IocType.IP,
    "ipv6": IocType.IP,
    "domain": IocType.DOMAIN,
    "domain-name": IocType.DOMAIN,
    "url": IocType.URL,
    "sha256": IocType.SHA256,
    "sha-256": IocType.SHA256,
    "hash": IocType.SHA256,
}


@dataclass(frozen=True)
class ValidatedFeedEntry:
    """Single validated, canonicalized offline threat feed entry ready for DB insertion."""

    ioc_type: IocType
    value_norm: str
    verdict: str = "MALICIOUS"
    confidence: float = 0.7
    summary: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class FeedValidationResult:
    """Pre-import validation result computed entirely in memory before any DB write."""

    file_name: str
    feed_format: str
    file_sha256: str
    file_size_bytes: int
    total_records: int
    valid_entries: tuple[ValidatedFeedEntry, ...]
    skipped_count: int
    duplicate_count: int
    invalid_count: int
    unsupported_pattern_count: int
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def valid_count(self) -> int:
        return len(self.valid_entries)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "feed_format": self.feed_format,
            "file_sha256": self.file_sha256,
            "file_size_bytes": self.file_size_bytes,
            "total_records": self.total_records,
            "valid_count": self.valid_count,
            "skipped_count": self.skipped_count,
            "duplicate_count": self.duplicate_count,
            "invalid_count": self.invalid_count,
            "unsupported_pattern_count": self.unsupported_pattern_count,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class FeedImportOutcome:
    """Result of an atomic offline threat feed import."""

    feed_import: dict[str, Any]
    validation: FeedValidationResult
    inserted_count: int


def _sanitize_feed_name(raw_name: str, fallback: str) -> str:
    base = Path((raw_name or "").strip() or fallback).name
    cleaned = _CONTROL_CHAR_RE.sub(" ", redact_credentials(base)).strip()
    return (cleaned or "offline_feed")[:MAX_FEED_NAME_LEN]


def _sanitize_summary(raw: str) -> str:
    if not raw:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub(" ", str(raw))
    cleaned = redact_sensitive_text(redact_credentials(cleaned)).strip()
    return cleaned[:MAX_SUMMARY_LEN]


def _parse_confidence(raw: Any, *, default: float = 0.7) -> float:
    """Safely parse CSV/STIX confidence into [0.0, 1.0]; reject bool/NaN/inf/out-of-range to default."""
    if raw is None or isinstance(raw, bool):
        return default
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned or cleaned.lower() in {"true", "false"}:
            return default
        try:
            val = float(cleaned)
        except ValueError:
            return default
    elif isinstance(raw, (int, float)):
        val = float(raw)
    else:
        return default

    if not math.isfinite(val) or val < 0.0 or val > 100.0:
        return default
    if val > 1.0:
        val = val / 100.0
    return max(0.0, min(1.0, val))


def _sanitize_tags(raw_tags: list[str] | str | None) -> tuple[str, ...]:
    if not raw_tags:
        return ()
    if isinstance(raw_tags, str):
        tokens = re.split(r"[;|,]", raw_tags)
    else:
        tokens = [str(t) for t in raw_tags]
    seen: set[str] = set()
    out: list[str] = []
    for tok in tokens:
        cleaned = _CONTROL_CHAR_RE.sub("", redact_sensitive_text(redact_credentials(tok))).strip().lower()
        if not cleaned:
            continue
        cleaned = cleaned[:MAX_TAG_LEN]
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
            if len(out) >= MAX_TAGS_PER_ENTRY:
                break
    return tuple(out)


def _check_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iterative JSON nesting depth check preventing deep recursion DoS."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(
                f"JSON dosyası izin verilen maksimum derinlik sınırını ({max_depth}) aşıyor."
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def normalize_and_validate_ioc(ioc_type: IocType, raw_value: str) -> str | None:
    """Validate and canonicalize a single IOC strictly offline using Kalkan AI rules.

    Returns canonical value_norm or None if invalid/obfuscated.
    """
    raw = (raw_value or "").strip()
    if not raw or len(raw) > MAX_IOC_VALUE_LEN or _CONTROL_CHAR_RE.search(raw):
        return None

    if ioc_type == IocType.IP:
        ip_info = classify_ip_host(raw)
        if ip_info.is_valid_standard_ip and ip_info.canonical_ip:
            return ip_info.canonical_ip
        return None

    if ioc_type == IocType.DOMAIN:
        if "://" in raw or "/" in raw or any(ch.isspace() for ch in raw):
            return None
        if classify_ip_host(raw).is_ip_like:
            return None
        norm_domain, is_valid = UrlAnalyzer.normalize_domain(raw)
        return norm_domain if is_valid else None

    if ioc_type == IocType.URL:
        if any(ch.isspace() for ch in raw):
            return None
        try:
            parts = urlsplit(raw)
        except ValueError:
            return None
        scheme = (parts.scheme or "").lower()
        if scheme not in {"http", "https"} or not parts.hostname:
            return None
        host_raw = parts.hostname.strip()
        ip_info = classify_ip_host(host_raw)
        if ip_info.is_ip_like:
            if not (ip_info.is_valid_standard_ip and ip_info.canonical_ip):
                return None
            host_norm = f"[{ip_info.canonical_ip}]" if ip_info.ip_version == 6 else ip_info.canonical_ip
        else:
            host_norm, is_valid = UrlAnalyzer.normalize_domain(host_raw)
            if not is_valid:
                return None
        port_part = ""
        try:
            if parts.port is not None:
                port_part = f":{parts.port}"
        except ValueError:
            return None
        path_part = parts.path or ""
        query_part = f"?{parts.query}" if parts.query else ""
        return f"{scheme}://{host_norm}{port_part}{path_part}{query_part}".lower()[:MAX_IOC_VALUE_LEN]

    if ioc_type == IocType.SHA256:
        if _SHA256_FULL_RE.fullmatch(raw):
            return raw.lower()
        return None

    return None


def parse_stix_pattern(pattern: str) -> tuple[IocType, str] | None:
    """Parse a STIX 2.1 indicator pattern using strict allowlist regexes ONLY (no eval)."""
    cleaned = (pattern or "").strip()
    if not cleaned:
        return None
    for ioc_type, regex in _STIX_PATTERN_RULES:
        match = regex.fullmatch(cleaned)
        if match:
            return ioc_type, match.group(1).strip()
    return None


class OfflineFeedImporter:
    """Validates and atomically imports CSV and STIX 2.1 offline threat feeds into SQLite."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        ioc_repo: IocRepository,
        threat_intel_repo: ThreatIntelRepository,
        analysis_repo: AnalysisRepository,
    ):
        self.db = db
        self.ioc_repo = ioc_repo
        self.threat_intel_repo = threat_intel_repo
        self.analysis_repo = analysis_repo

    @staticmethod
    def _detect_format(path: Path, explicit_format: str | None = None) -> str:
        if explicit_format:
            fmt = explicit_format.strip().upper()
            if fmt not in ALLOWED_FEED_FORMATS:
                raise ValueError(f"Desteklenmeyen feed formatı: {explicit_format}")
            return fmt
        suffix = path.suffix.lower()
        if suffix == ".csv":
            return "CSV"
        if suffix in {".json", ".stix", ".stix2"}:
            return "STIX_2_1"
        raise ValueError("Desteklenmeyen dosya uzantısı. Yalnızca .csv veya .json (STIX 2.1) desteklenir.")

    def validate_file(
        self,
        path: str | Path,
        *,
        feed_format: str | None = None,
    ) -> FeedValidationResult:
        """Validate an offline CSV or STIX 2.1 feed file completely in memory (zero DB writes)."""
        file_path = Path(path)
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError("Seçilen feed dosyası bulunamadı veya okunamıyor.")

        size_bytes = file_path.stat().st_size
        if size_bytes <= 0:
            raise ValueError("Seçilen feed dosyası boş.")
        if size_bytes > MAX_FEED_FILE_BYTES:
            raise ValueError(
                f"Feed dosyası izin verilen maksimum boyut sınırını (10 MB) aşıyor."
            )

        fmt = self._detect_format(file_path, feed_format)
        with file_path.open("rb") as fh:
            raw_bytes = fh.read(MAX_FEED_FILE_BYTES + 1)
        if not raw_bytes:
            raise ValueError("Seçilen feed dosyası boş.")
        if len(raw_bytes) > MAX_FEED_FILE_BYTES:
            raise ValueError("Feed dosyası izin verilen maksimum boyut sınırını (10 MB) aşıyor.")
        file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError("Feed dosyası geçerli UTF-8 metin kodlamasına sahip değil.") from exc

        if fmt == "CSV":
            return self._validate_csv(file_path.name, file_sha256, len(raw_bytes), text)
        return self._validate_stix(file_path.name, file_sha256, len(raw_bytes), text)

    def _validate_csv(
        self,
        file_name: str,
        file_sha256: str,
        size_bytes: int,
        text: str,
    ) -> FeedValidationResult:
        if "\x00" in text:
            raise ValueError("CSV dosyası geçersiz NUL karakteri içeriyor ve güvenlik gereği reddedildi.")
        reader = csv.DictReader(io.StringIO(text))
        try:
            fieldnames = reader.fieldnames
        except csv.Error as exc:
            raise ValueError(
                "CSV dosyası bozuk veya geçersiz biçim içeriyor (ör. NUL karakteri veya hatalı tırnak)."
            ) from exc
        if not fieldnames:
            raise ValueError("CSV dosyasında başlık satırı bulunamadı.")
        header_map = {str(h or "").strip().lower(): h for h in fieldnames if h is not None}
        if "ioc_type" not in header_map or "value" not in header_map:
            raise ValueError("CSV dosyası zorunlu 'ioc_type' ve 'value' sütunlarını içermelidir.")

        valid_entries: list[ValidatedFeedEntry] = []
        seen_keys: set[tuple[str, str]] = set()
        total_records = 0
        duplicate_count = 0
        invalid_count = 0

        try:
            for row in reader:
                if not row or all(not str(v or "").strip() for v in row.values()):
                    continue
                total_records += 1
                if total_records > MAX_FEED_RECORDS:
                    raise ValueError(
                        f"CSV dosyası izin verilen maksimum kayıt sınırını ({MAX_FEED_RECORDS}) aşıyor."
                    )

                raw_type = str(row.get(header_map["ioc_type"], "") or "").strip().lower()
                raw_val = str(row.get(header_map["value"], "") or "").strip()
                ioc_type = _CSV_TYPE_ALIASES.get(raw_type)
                if ioc_type is None:
                    invalid_count += 1
                    continue
                norm_val = normalize_and_validate_ioc(ioc_type, raw_val)
                if norm_val is None:
                    invalid_count += 1
                    continue

                key = (ioc_type.value, norm_val)
                if key in seen_keys:
                    duplicate_count += 1
                    continue
                seen_keys.add(key)

                raw_verdict = (
                    str(row.get(header_map["verdict"], "") or "").strip().upper()
                    if "verdict" in header_map
                    else "MALICIOUS"
                )
                verdict = raw_verdict if raw_verdict in ALLOWED_VERDICTS else "MALICIOUS"

                conf = (
                    _parse_confidence(row.get(header_map["confidence"]), default=0.7)
                    if "confidence" in header_map
                    else 0.7
                )

                summary = _sanitize_summary(
                    str(row.get(header_map["summary"], "") or "") if "summary" in header_map else ""
                )
                tags = _sanitize_tags(
                    str(row.get(header_map["tags"], "") or "") if "tags" in header_map else ""
                )
                valid_entries.append(
                    ValidatedFeedEntry(
                        ioc_type=ioc_type,
                        value_norm=norm_val,
                        verdict=verdict,
                        confidence=conf,
                        summary=summary,
                        tags=tags,
                    )
                )
        except csv.Error as exc:
            raise ValueError(
                "CSV dosyası bozuk veya geçersiz biçim içeriyor (ör. NUL karakteri veya hatalı tırnak)."
            ) from exc

        warnings: list[str] = []
        if duplicate_count > 0:
            warnings.append(f"Dosya içinde {duplicate_count} yinelenen IOC kaydı tekilleştirildi.")
        if invalid_count > 0:
            warnings.append(f"{invalid_count} geçersiz veya desteklenmeyen satır atlandı.")

        return FeedValidationResult(
            file_name=_sanitize_feed_name(file_name, "feed.csv"),
            feed_format="CSV",
            file_sha256=file_sha256,
            file_size_bytes=size_bytes,
            total_records=total_records,
            valid_entries=tuple(valid_entries),
            skipped_count=duplicate_count + invalid_count,
            duplicate_count=duplicate_count,
            invalid_count=invalid_count,
            unsupported_pattern_count=0,
            warnings=tuple(warnings),
        )

    def _validate_stix(
        self,
        file_name: str,
        file_sha256: str,
        size_bytes: int,
        text: str,
    ) -> FeedValidationResult:
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ValueError("STIX 2.1 dosyası geçerli bir JSON belgesi değil veya derinlik sınırını aşıyor.") from exc

        _check_json_depth(payload, MAX_JSON_DEPTH)

        if not isinstance(payload, dict) or payload.get("type") != "bundle":
            raise ValueError("STIX 2.1 dosyası geçerli bir 'bundle' nesnesi içermelidir.")
        objects = payload.get("objects")
        if not isinstance(objects, list):
            raise ValueError("STIX 2.1 bundle içinde geçerli 'objects' listesi bulunamadı.")
        if len(objects) > MAX_STIX_OBJECTS:
            raise ValueError(
                f"STIX 2.1 bundle izin verilen maksimum nesne sınırını ({MAX_STIX_OBJECTS}) aşıyor."
            )

        valid_entries: list[ValidatedFeedEntry] = []
        seen_keys: set[tuple[str, str]] = set()
        total_indicators = 0
        duplicate_count = 0
        invalid_count = 0
        unsupported_pattern_count = 0

        for obj in objects:
            if not isinstance(obj, dict) or obj.get("type") != "indicator":
                continue
            total_indicators += 1
            if total_indicators > MAX_FEED_RECORDS:
                raise ValueError(
                    f"STIX 2.1 bundle izin verilen maksimum gösterge sınırını ({MAX_FEED_RECORDS}) aşıyor."
                )

            pattern_type = str(obj.get("pattern_type") or "stix").strip().lower()
            if pattern_type != "stix":
                unsupported_pattern_count += 1
                continue

            raw_pattern = obj.get("pattern")
            if not isinstance(raw_pattern, str):
                unsupported_pattern_count += 1
                continue

            parsed = parse_stix_pattern(raw_pattern)
            if parsed is None:
                unsupported_pattern_count += 1
                continue

            ioc_type, raw_value = parsed
            norm_val = normalize_and_validate_ioc(ioc_type, raw_value)
            if norm_val is None:
                invalid_count += 1
                continue

            key = (ioc_type.value, norm_val)
            if key in seen_keys:
                duplicate_count += 1
                continue
            seen_keys.add(key)

            raw_labels = []
            for field_name in ("indicator_types", "labels"):
                val = obj.get(field_name)
                if isinstance(val, list):
                    raw_labels.extend(str(item) for item in val if isinstance(item, str))
            tags = _sanitize_tags(raw_labels)

            lower_tags = set(tags)
            if "benign" in lower_tags:
                verdict = "BENIGN"
            elif "anomalous-activity" in lower_tags or "suspicious" in lower_tags:
                verdict = "SUSPICIOUS"
            else:
                verdict = "MALICIOUS"

            conf = _parse_confidence(obj.get("confidence"), default=0.7)

            summary = _sanitize_summary(str(obj.get("name") or obj.get("description") or ""))
            valid_entries.append(
                ValidatedFeedEntry(
                    ioc_type=ioc_type,
                    value_norm=norm_val,
                    verdict=verdict,
                    confidence=conf,
                    summary=summary,
                    tags=tags,
                )
            )

        warnings: list[str] = []
        if unsupported_pattern_count > 0:
            warnings.append(
                f"{unsupported_pattern_count} desteklenmeyen STIX pattern kaydı güvenli biçimde atlandı."
            )
        if duplicate_count > 0:
            warnings.append(f"Dosya içinde {duplicate_count} yinelenen IOC kaydı tekilleştirildi.")
        if invalid_count > 0:
            warnings.append(f"{invalid_count} geçersiz IOC değeri atlandı.")

        return FeedValidationResult(
            file_name=_sanitize_feed_name(file_name, "feed.json"),
            feed_format="STIX_2_1",
            file_sha256=file_sha256,
            file_size_bytes=size_bytes,
            total_records=total_indicators,
            valid_entries=tuple(valid_entries),
            skipped_count=duplicate_count + invalid_count + unsupported_pattern_count,
            duplicate_count=duplicate_count,
            invalid_count=invalid_count,
            unsupported_pattern_count=unsupported_pattern_count,
            warnings=tuple(warnings),
        )

    def import_file(
        self,
        path: str | Path,
        *,
        feed_name: str = "",
        feed_format: str | None = None,
        actor: str = "desktop_user",
    ) -> FeedImportOutcome:
        """Validate the entire file first, then atomically persist feed provenance, entries, and audit log."""
        source = self.threat_intel_repo.get_source("offline_feed")
        if source is not None and not source.get("enabled", True):
            raise PermissionError(
                "Çevrimdışı Feed kaynağı devre dışı bırakılmış. İçe aktarma için önce kaynağı etkinleştirin."
            )

        # Phase 1: Full in-memory validation outside any DB transaction
        validation = self.validate_file(path, feed_format=feed_format)
        if validation.valid_count == 0:
            raise ValueError("Dosyada içe aktarılabilir geçerli IOC kaydı bulunamadı.")

        clean_feed_name = _sanitize_feed_name(feed_name, validation.file_name)
        safe_actor = (redact_credentials(str(actor or "desktop_user")).strip() or "desktop_user")[:40]

        # Phase 2: Single atomic transaction for feed_import + indicators + entries + source status + audit
        with self.db.transaction():
            feed_import = self.threat_intel_repo.create_feed_import(
                feed_name=clean_feed_name,
                feed_format=validation.feed_format,
                file_sha256=validation.file_sha256,
                record_count=validation.valid_count,
                skipped_count=validation.skipped_count,
                imported_by=safe_actor,
            )
            feed_import_id = int(feed_import["id"])
            inserted_count = 0
            for entry in validation.valid_entries:
                indicator = self.ioc_repo.ensure_indicator(
                    ioc_type=entry.ioc_type,
                    value_norm=entry.value_norm,
                )
                self.threat_intel_repo.add_feed_entry(
                    feed_import_id=feed_import_id,
                    indicator_id=int(indicator.id),
                    verdict=entry.verdict,
                    confidence=entry.confidence,
                    summary=entry.summary,
                    tags=list(entry.tags),
                )
                inserted_count += 1

            self.threat_intel_repo.record_source_success("offline_feed")
            self.analysis_repo.log_audit(
                action="threat_feed_imported",
                actor=safe_actor,
                target_type="threat_feed",
                target_id=str(feed_import_id),
                details={
                    "feed_name": clean_feed_name,
                    "feed_format": validation.feed_format,
                    "file_sha256": validation.file_sha256[:16],
                    "record_count": inserted_count,
                    "skipped_count": validation.skipped_count,
                    "duplicate_count": validation.duplicate_count,
                    "unsupported_pattern_count": validation.unsupported_pattern_count,
                },
            )

        return FeedImportOutcome(
            feed_import=feed_import,
            validation=validation,
            inserted_count=inserted_count,
        )
