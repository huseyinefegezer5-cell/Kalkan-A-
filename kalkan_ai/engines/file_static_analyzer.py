"""100% offline, strictly read-only static file & .eml analyzer with local IOC cross-check (PAKET 3D).

Security & Resource Invariants:
- Hard file size ceiling `MAX_FILE_SIZE_BYTES = 25 MB` checked via `os.stat()` BEFORE opening.
- Strictly read-only (`rb`) 64 KB chunked streaming; never executes, launches, or extracts archives.
- Bounded rule scanning (`2 MB`) and bounded ASCII/UTF-16LE string extraction (`512 KB`).
- Zero external network calls; local IOC / offline feed / cache cross-check is strictly read-only.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any

from kalkan_ai.core.schemas import IocType
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.engines.attachment_analyzer import (
    DANGEROUS_ATTACHMENT_EXTENSIONS,
    DECOY_ATTACHMENT_EXTENSIONS,
    audit_mime_attachment,
    parse_attachment_audits,
)
from kalkan_ai.engines.ioc_engine import IocEngine
from kalkan_ai.engines.local_rule_engine import (
    MAX_RULE_SCAN_BYTES,
    LocalRuleEngine,
    RuleMatch,
)
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine

MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB hard ceiling
CHUNK_SIZE_BYTES = 64 * 1024  # 64 KB chunked streaming
MAX_STRING_SAMPLE_BYTES = 512 * 1024  # 512 KB bounded string scan
MAX_UNIQUE_IOCS = 50
HIGH_ENTROPY_THRESHOLD = 7.2

_ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{6,512}")
_UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,512}")
_AUTH_TOKEN_RE = re.compile(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)")
_EML_HEADER_HINT_RE = re.compile(rb"(?im)^(?:from|return-path|received|mime-version)\s*:")

_MAGIC_EXPECTED_EXTS: dict[str, frozenset[str]] = {
    "pe_executable": frozenset({".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl", ".drv", ".efi", ".com"}),
    "elf_executable": frozenset({".elf", ".so", ".bin", ".out", ""}),
    "pdf": frozenset({".pdf"}),
    "zip_ooxml": frozenset({
        ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
        ".jar", ".apk", ".odt", ".ods", ".odp", ".epub", ".vsix", ".whl",
    }),
    "ole2_office": frozenset({".doc", ".xls", ".ppt", ".msi", ".msg", ".dot", ".xlt", ".pps"}),
    "gzip": frozenset({".gz", ".tgz", ".gzip"}),
    "png": frozenset({".png"}),
    "jpeg": frozenset({".jpg", ".jpeg", ".jfif"}),
}

_NATURALLY_COMPRESSED_MAGICS: frozenset[str] = frozenset({
    "zip_ooxml", "gzip", "pdf", "png", "jpeg",
})

_NATURALLY_COMPRESSED_EXTS: frozenset[str] = frozenset({
    ".zip", ".docx", ".xlsx", ".pptx", ".pdf", ".gz", ".tgz", ".7z", ".rar", ".png", ".jpg", ".jpeg", ".webp",
})


@dataclass(frozen=True)
class EmlAttachmentAudit:
    """In-memory static audit of a single MIME attachment inside an .eml file."""

    filename: str
    ext: str
    size_bytes: int
    sha256: str
    dangerous: bool
    double_extension: bool
    bidi_spoof: bool
    rule_matches: tuple[RuleMatch, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "ext": self.ext,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "dangerous": self.dangerous,
            "double_extension": self.double_extension,
            "bidi_spoof": self.bidi_spoof,
            "rule_matches": [m.to_dict() for m in self.rule_matches],
        }


@dataclass(frozen=True)
class EmlStaticSummary:
    """Header, authentication, and in-memory attachment summary for an .eml file."""

    from_header: str
    reply_to: str
    return_path: str
    subject: str
    date: str
    reply_to_mismatch: bool
    spf_status: str
    dkim_status: str
    dmarc_status: str
    auth_results_raw: str
    attachments: tuple[EmlAttachmentAudit, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_header": self.from_header,
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "subject": self.subject,
            "date": self.date,
            "reply_to_mismatch": self.reply_to_mismatch,
            "spf_status": self.spf_status,
            "dkim_status": self.dkim_status,
            "dmarc_status": self.dmarc_status,
            "auth_results_raw": self.auth_results_raw,
            "attachments": [a.to_dict() for a in self.attachments],
        }


@dataclass(frozen=True)
class ExtractedFileIoc:
    """Unique normalized IOC extracted offline from file strings or .eml content."""

    ioc_type: str  # "url" | "domain" | "ip" | "sha256"
    value_norm: str
    source: str  # "file_strings" | "eml_body" | "file_hash" | "eml_attachment"

    def to_dict(self) -> dict[str, str]:
        return {
            "ioc_type": self.ioc_type,
            "value_norm": self.value_norm,
            "source": self.source,
        }


@dataclass(frozen=True)
class LocalIntelMatch:
    """Read-only match against local SQLite indicators, offline threat feeds, and external cache."""

    indicator_id: int
    ioc_type: str
    value_norm: str
    seen_count: int
    max_risk_level: str
    feed_verdicts: tuple[str, ...]
    enrichment_verdicts: tuple[str, ...]
    feed_count: int
    enrichment_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator_id": self.indicator_id,
            "ioc_type": self.ioc_type,
            "value_norm": self.value_norm,
            "seen_count": self.seen_count,
            "max_risk_level": self.max_risk_level,
            "feed_verdicts": list(self.feed_verdicts),
            "enrichment_verdicts": list(self.enrichment_verdicts),
            "feed_count": self.feed_count,
            "enrichment_count": self.enrichment_count,
        }


@dataclass(frozen=True)
class FileStaticAnalysisReport:
    """Complete offline static analysis output for a local file or .eml message."""

    file_path: str
    file_name: str
    file_extension: str
    size_bytes: int
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    magic_type: str = "unknown"
    extension_mismatch: bool = False
    double_extension: bool = False
    shannon_entropy: float = 0.0
    high_entropy: bool = False
    naturally_compressed: bool = False
    rule_matches: tuple[RuleMatch, ...] = ()
    extracted_iocs: tuple[ExtractedFileIoc, ...] = ()
    local_intel_matches: tuple[LocalIntelMatch, ...] = ()
    eml_details: EmlStaticSummary | None = None
    risk_level: str = "SAFE"
    warnings: tuple[str, ...] = ()
    error: str = ""
    error_code: str = ""  # "" | "not_found" | "not_regular_file" | "too_large" | "permission_denied" | "os_error"

    @property
    def ok(self) -> bool:
        return not bool(self.error)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "file_name": self.file_name,
            "file_extension": self.file_extension,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "magic_type": self.magic_type,
            "extension_mismatch": self.extension_mismatch,
            "double_extension": self.double_extension,
            "shannon_entropy": self.shannon_entropy,
            "high_entropy": self.high_entropy,
            "naturally_compressed": self.naturally_compressed,
            "rule_matches": [m.to_dict() for m in self.rule_matches],
            "extracted_iocs": [i.to_dict() for i in self.extracted_iocs],
            "local_intel_matches": [m.to_dict() for m in self.local_intel_matches],
            "eml_details": self.eml_details.to_dict() if self.eml_details is not None else None,
            "risk_level": self.risk_level,
            "warnings": list(self.warnings),
            "error": self.error,
            "error_code": self.error_code,
        }


def compute_shannon_entropy(byte_counts: list[int] | Counter[int], total_bytes: int) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0) using math.log2."""
    if total_bytes <= 0:
        return 0.0
    counts = byte_counts.values() if isinstance(byte_counts, Counter) else byte_counts
    entropy = 0.0
    inv_total = 1.0 / float(total_bytes)
    for cnt in counts:
        if cnt > 0:
            p = cnt * inv_total
            entropy -= p * math.log2(p)
    return round(max(0.0, min(8.0, entropy)), 3)


def detect_magic_type(header_bytes: bytes, *, extension: str = "") -> str:
    """Identify coarse file type from leading magic bytes without executing or unpacking content."""
    if not header_bytes:
        return "empty"
    if header_bytes.startswith(b"MZ"):
        return "pe_executable"
    if header_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip_ooxml"
    if header_bytes.startswith(b"%PDF-"):
        return "pdf"
    if header_bytes.startswith(b"\x7fELF"):
        return "elf_executable"
    if header_bytes.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_office"
    if header_bytes.startswith(b"\x1f\x8b"):
        return "gzip"
    if header_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header_bytes.startswith(b"\xff\xd8\xff"):
        return "jpeg"

    head_strip = header_bytes[:4096].lstrip()
    head_low = head_strip.lower()
    if extension.lower() == ".eml" or (
        len(_EML_HEADER_HINT_RE.findall(header_bytes[:2048])) >= 2 and b"subject:" in head_low
    ):
        return "eml_message"
    if head_low.startswith((b"<!doctype", b"<html", b"<?xml", b"<script", b"#!", b"@echo")):
        return "script_or_markup"
    if b"\x00" not in header_bytes[:512]:
        try:
            header_bytes[:512].decode("utf-8")
            return "plain_text"
        except UnicodeDecodeError:
            pass
    return "binary_unknown"


def detect_double_extension(filename: str) -> bool:
    """Check for deceptive double extensions like invoice.pdf.exe or report.docx.js."""
    segments = [seg.strip().lower() for seg in (filename or "").split(".") if seg.strip()]
    if len(segments) < 3:
        return False
    final_ext = f".{segments[-1]}"
    if final_ext not in DANGEROUS_ATTACHMENT_EXTENSIONS:
        return False
    return any(
        f".{seg}" in DECOY_ATTACHMENT_EXTENSIONS or f".{seg}" in DANGEROUS_ATTACHMENT_EXTENSIONS
        for seg in segments[1:-1]
    )


def detect_extension_mismatch(magic_type: str, extension: str) -> bool:
    """Return True when file magic bytes strongly contradict the declared file extension."""
    ext = (extension or "").strip().lower()
    if not ext or magic_type not in _MAGIC_EXPECTED_EXTS:
        return False
    allowed = _MAGIC_EXPECTED_EXTS[magic_type]
    if ext in allowed:
        return False
    # Treat PE/ELF masquerading as non-executable or binary formats pretending to be something else as mismatch
    if magic_type in {"pe_executable", "elf_executable"}:
        return True
    if ext in {".pdf", ".exe", ".dll", ".jpg", ".jpeg", ".png", ".txt", ".doc", ".docx", ".xls", ".xlsx"}:
        return True
    return False


def _extract_bounded_strings_text(sample: bytes) -> str:
    """Extract bounded printable ASCII and UTF-16LE strings from up to 512 KB sample."""
    bounded = sample[:MAX_STRING_SAMPLE_BYTES]
    chunks: list[str] = []
    total_chars = 0
    char_budget = 48_000

    for match in _ASCII_STRING_RE.finditer(bounded):
        s = match.group(0).decode("ascii", errors="ignore")
        chunks.append(s)
        total_chars += len(s) + 1
        if total_chars >= char_budget:
            break

    if total_chars < char_budget:
        for match in _UTF16LE_STRING_RE.finditer(bounded):
            s = match.group(0).decode("utf-16le", errors="ignore")
            chunks.append(s)
            total_chars += len(s) + 1
            if total_chars >= char_budget:
                break

    return "\n".join(chunks)


def _extract_email_domain(header_value: str) -> str:
    _name, addr = parseaddr(header_value or "")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(">")


def _parse_eml_static(raw_bytes: bytes, rule_engine: LocalRuleEngine) -> tuple[EmlStaticSummary, str]:
    """Parse .eml headers, SPF/DKIM/DMARC summary, body text, and in-memory attachments."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    from_hdr = str(msg.get("From", "") or "").strip()
    reply_to = str(msg.get("Reply-To", "") or "").strip()
    return_path = str(msg.get("Return-Path", "") or "").strip()
    subject = str(msg.get("Subject", "") or "").strip()
    date_hdr = str(msg.get("Date", "") or "").strip()

    from_dom = _extract_email_domain(from_hdr)
    reply_dom = _extract_email_domain(reply_to)
    reply_mismatch = bool(from_dom and reply_dom and from_dom != reply_dom)

    auth_headers = [str(v).strip() for v in (msg.get_all("Authentication-Results") or []) if str(v).strip()]
    spf_headers = [str(v).strip() for v in (msg.get_all("Received-SPF") or []) if str(v).strip()]
    auth_raw = " ; ".join(auth_headers)[:400]

    auth_map: dict[str, str] = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    for key, val in _AUTH_TOKEN_RE.findall(auth_raw):
        k_low = key.lower()
        if auth_map.get(k_low) == "unknown":
            auth_map[k_low] = val.lower()
    if auth_map["spf"] == "unknown" and spf_headers:
        first_tok = spf_headers[0].split()[0].strip().lower() if spf_headers[0].split() else ""
        if first_tok in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
            auth_map["spf"] = first_tok

    # In-memory MIME attachment audit reusing attachment_analyzer.py + LocalRuleEngine
    from kalkan_ai.email.message_ingestion import MAX_ATTACHMENTS_AUDITED, extract_email_text

    attachments: list[EmlAttachmentAudit] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "").lower()
        if disposition == "attachment" or filename or ctype not in {"text/plain", "text/html"}:
            if len(attachments) >= MAX_ATTACHMENTS_AUDITED:
                break
            audit_line = audit_mime_attachment(part)
            _body, parsed_list, _flags, _is_dang, _is_double = parse_attachment_audits(audit_line)
            meta = parsed_list[0] if parsed_list else None
            raw_payload = part.get_payload(decode=True)
            payload_bytes = bytes(raw_payload) if isinstance(raw_payload, (bytes, bytearray, memoryview)) else b""
            att_scan = rule_engine.scan_bytes(payload_bytes)
            if meta is not None:
                attachments.append(
                    EmlAttachmentAudit(
                        filename=str(meta["filename"]),
                        ext=str(meta["ext"]),
                        size_bytes=int(meta["size_bytes"]),
                        sha256=str(meta["sha256"]),
                        dangerous=bool(meta["dangerous"]),
                        double_extension=bool(meta["double_extension"]),
                        bidi_spoof=bool(meta["bidi_spoof"]),
                        rule_matches=att_scan.matches,
                    )
                )

    extracted_body_text = extract_email_text(msg)
    summary = EmlStaticSummary(
        from_header=from_hdr,
        reply_to=reply_to,
        return_path=return_path,
        subject=subject,
        date=date_hdr,
        reply_to_mismatch=reply_mismatch,
        spf_status=auth_map["spf"],
        dkim_status=auth_map["dkim"],
        dmarc_status=auth_map["dmarc"],
        auth_results_raw=auth_raw or (" ; ".join(spf_headers)[:300]),
        attachments=tuple(attachments),
    )
    return summary, extracted_body_text


class FileStaticAnalyzer:
    """Strictly read-only, offline static analyzer for arbitrary files and .eml messages."""

    def __init__(
        self,
        *,
        rule_engine: LocalRuleEngine | None = None,
        custom_rule_engine: CustomRuleEngine | None = None,
        ioc_engine: IocEngine | None = None,
        ioc_repo: IocRepository | None = None,
        threat_intel_repo: ThreatIntelRepository | None = None,
        max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
    ):
        self.rule_engine = rule_engine or LocalRuleEngine()
        self.custom_rule_engine = custom_rule_engine
        self.ioc_engine = ioc_engine or IocEngine()
        self.ioc_repo = ioc_repo
        self.threat_intel_repo = threat_intel_repo
        self.max_file_size_bytes = max(1024, min(MAX_FILE_SIZE_BYTES, int(max_file_size_bytes)))

    def _cross_check_local_intel(
        self,
        *,
        file_sha256: str,
        extracted_iocs: list[ExtractedFileIoc],
        eml_details: EmlStaticSummary | None,
    ) -> tuple[LocalIntelMatch, ...]:
        if self.ioc_repo is None:
            return ()

        lookup_pairs: list[tuple[IocType, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(ioc_type: IocType, val: str) -> None:
            norm = (val or "").strip().lower()
            key = (ioc_type.value, norm)
            if norm and key not in seen:
                seen.add(key)
                lookup_pairs.append((ioc_type, norm))

        _add(IocType.SHA256, file_sha256)
        if eml_details is not None:
            for att in eml_details.attachments:
                _add(IocType.SHA256, att.sha256)
        for item in extracted_iocs:
            try:
                _add(IocType(item.ioc_type), item.value_norm)
            except ValueError:
                continue

        matched_records = self.ioc_repo.lookup_indicators(lookup_pairs)
        results: list[LocalIntelMatch] = []
        for rec in matched_records:
            ind_id = int(rec.id or 0)
            feed_entries = (
                self.threat_intel_repo.list_feed_entries_for_indicator(ind_id, limit=20)
                if (self.threat_intel_repo is not None and ind_id > 0)
                else []
            )
            enrichments = (
                self.threat_intel_repo.list_enrichments_for_indicator(ind_id, limit=10)
                if (self.threat_intel_repo is not None and ind_id > 0)
                else []
            )
            feed_verdicts = tuple(dict.fromkeys(str(e.get("verdict") or "UNKNOWN") for e in feed_entries))
            enr_verdicts = tuple(dict.fromkeys(str(e.get("verdict") or "UNKNOWN") for e in enrichments))
            results.append(
                LocalIntelMatch(
                    indicator_id=ind_id,
                    ioc_type=rec.ioc_type.value,
                    value_norm=rec.value_norm,
                    seen_count=int(rec.seen_count),
                    max_risk_level=rec.max_risk_level.value,
                    feed_verdicts=feed_verdicts,
                    enrichment_verdicts=enr_verdicts,
                    feed_count=len(feed_entries),
                    enrichment_count=len(enrichments),
                )
            )
        return tuple(results)

    def analyze(self, path: str | Path) -> FileStaticAnalysisReport:
        """Analyze a single local file strictly read-only and offline."""
        file_path = Path(path)
        file_name = file_path.name or str(file_path)
        file_ext = file_path.suffix.lower()

        # 1. Pre-open stat & regular-file & 25 MB ceiling validation (NEVER opens oversized files or dirs)
        try:
            st = os.stat(file_path)
        except FileNotFoundError:
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=0,
                error=f"Dosya bulunamadı: {file_name}",
                error_code="not_found",
            )
        except PermissionError:
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=0,
                error=f"Dosyaya okuma izni reddedildi: {file_name}",
                error_code="permission_denied",
            )
        except OSError as exc:
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=0,
                error=f"Dosya okunamadı ({file_name}): {exc}",
                error_code="os_error",
            )

        if not stat.S_ISREG(st.st_mode):
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=0,
                error="Yalnızca düzenli dosyalar analiz edilebilir (dizinler kabul edilmez).",
                error_code="not_regular_file",
            )

        if st.st_size > self.max_file_size_bytes:
            limit_mb = self.max_file_size_bytes // (1024 * 1024)
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=int(st.st_size),
                error=f"Dosya boyutu {limit_mb} MB üst sınırını aşıyor; bellek güvenliği nedeniyle analiz reddedildi.",
                error_code="too_large",
            )

        # 2. Single-pass read-only chunked streaming: hashes + byte histogram + bounded 2 MB sample
        sha256_h = hashlib.sha256()
        sha1_h = hashlib.sha1(usedforsecurity=False)
        md5_h = hashlib.md5(usedforsecurity=False)
        byte_counts: Counter[int] = Counter()
        total_read = 0
        bounded_chunks: list[bytes] = []
        bounded_len = 0

        try:
            with file_path.open("rb") as handle:
                while True:
                    chunk = handle.read(CHUNK_SIZE_BYTES)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > self.max_file_size_bytes:
                        limit_mb = self.max_file_size_bytes // (1024 * 1024)
                        return FileStaticAnalysisReport(
                            file_path=str(file_path),
                            file_name=file_name,
                            file_extension=file_ext,
                            size_bytes=total_read,
                            error=f"Dosya boyutu okuma sırasında {limit_mb} MB üst sınırını aştı.",
                            error_code="too_large",
                        )
                    sha256_h.update(chunk)
                    sha1_h.update(chunk)
                    md5_h.update(chunk)
                    byte_counts.update(chunk)
                    if bounded_len < MAX_RULE_SCAN_BYTES:
                        take = min(len(chunk), MAX_RULE_SCAN_BYTES - bounded_len)
                        bounded_chunks.append(chunk[:take])
                        bounded_len += take
        except PermissionError:
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=int(st.st_size),
                error=f"Dosyaya okuma izni reddedildi: {file_name}",
                error_code="permission_denied",
            )
        except OSError as exc:
            return FileStaticAnalysisReport(
                file_path=str(file_path),
                file_name=file_name,
                file_extension=file_ext,
                size_bytes=int(st.st_size),
                error=f"Dosya okunurken hata oluştu ({file_name}): {exc}",
                error_code="os_error",
            )

        sha256_hex = sha256_h.hexdigest()
        sha1_hex = sha1_h.hexdigest()
        md5_hex = md5_h.hexdigest()
        sample_bytes = b"".join(bounded_chunks)

        # 3. Magic bytes, masquerading, double extension & Shannon entropy
        magic_type = detect_magic_type(sample_bytes[:4096], extension=file_ext)
        ext_mismatch = detect_extension_mismatch(magic_type, file_ext)
        double_ext = detect_double_extension(file_name)
        entropy = compute_shannon_entropy(byte_counts, total_read)
        naturally_compressed = (magic_type in _NATURALLY_COMPRESSED_MAGICS) or (file_ext in _NATURALLY_COMPRESSED_EXTS)
        high_entropy = entropy > HIGH_ENTROPY_THRESHOLD

        # 4. Local static rule scan (bounded 2 MB) + optional Sigma-Lite `file` rules
        rule_scan = self.rule_engine.scan_bytes(sample_bytes)
        rule_matches = list(rule_scan.matches)
        if self.custom_rule_engine is not None:
            sample_preview = sample_bytes[:65_536].decode("utf-8", errors="ignore")
            sigma_hits = self.custom_rule_engine.evaluate(f"{file_name}\n{sample_preview}", target="file")
            for h in sigma_hits:
                rule_matches.append(
                    RuleMatch(
                        rule_id=h.rule_id,
                        name=h.title,
                        severity=h.severity.lower(),
                        category="sigma_lite",
                        tags=("sigma-lite",),
                        mitre_id=h.mitre_technique,
                        description_tr=h.title,
                        description_en=h.title,
                        matched_patterns=h.matched_patterns,
                    )
                )

        # 5. Optional .eml static analysis (reusing message_ingestion & attachment_analyzer)
        eml_details: EmlStaticSummary | None = None
        eml_body_text = ""
        if file_ext == ".eml" or magic_type == "eml_message":
            try:
                eml_details, eml_body_text = _parse_eml_static(sample_bytes, self.rule_engine)
            except Exception:
                eml_details = None

        # 6. Bounded string & embedded IOC extraction via IocEngine (max 50 unique IOCs)
        extracted_list: list[ExtractedFileIoc] = []
        seen_iocs: set[tuple[str, str]] = set()

        def _collect_from_text(text: str, source_tag: str) -> None:
            if not text or len(extracted_list) >= MAX_UNIQUE_IOCS:
                return
            res = self.ioc_engine.extract(text)
            for item in res.all_iocs:
                key = (item.ioc_type.value, item.value_norm)
                if key not in seen_iocs and len(extracted_list) < MAX_UNIQUE_IOCS:
                    seen_iocs.add(key)
                    extracted_list.append(
                        ExtractedFileIoc(
                            ioc_type=item.ioc_type.value,
                            value_norm=item.value_norm,
                            source=source_tag,
                        )
                    )

        if eml_body_text:
            _collect_from_text(eml_body_text, "eml_body")
        strings_text = _extract_bounded_strings_text(sample_bytes)
        _collect_from_text(strings_text, "file_strings")

        # 7. Read-only local IOC & Threat Intelligence cross-check
        local_matches = self._cross_check_local_intel(
            file_sha256=sha256_hex,
            extracted_iocs=extracted_list,
            eml_details=eml_details,
        )

        # 8. Aggregate descriptive warnings and risk level (strictly separate from PhishingEngine)
        warnings: list[str] = []
        if rule_scan.load_warning:
            warnings.append(rule_scan.load_warning)
        if ext_mismatch:
            warnings.append(
                f"Uzantı uyuşmazlığı (masquerading): dosya uzantısı '{file_ext}' ancak gerçek başlık '{magic_type}'."
            )
        if double_ext:
            warnings.append(f"Tehlikeli çift uzantı tespit edildi: {file_name}")
        if high_entropy:
            if naturally_compressed:
                warnings.append(
                    f"Yüksek entropi ({entropy:.2f}/8.0): bu format doğal olarak sıkıştırılmış olabilir."
                )
            else:
                warnings.append(
                    f"Yüksek entropi ({entropy:.2f}/8.0 > {HIGH_ENTROPY_THRESHOLD}): paketlenmiş, şifrelenmiş veya gizlenmiş içerik şüphesi."
                )
        if eml_details is not None:
            if eml_details.reply_to_mismatch:
                warnings.append("E-posta From ve Reply-To alan adları uyuşmuyor.")
            failed_auth = [
                k.upper()
                for k, v in (
                    ("spf", eml_details.spf_status),
                    ("dkim", eml_details.dkim_status),
                    ("dmarc", eml_details.dmarc_status),
                )
                if v in {"fail", "softfail", "permerror"}
            ]
            if failed_auth:
                warnings.append(f"E-posta kimlik doğrulama başarısız: {', '.join(failed_auth)}.")
            if any(a.dangerous for a in eml_details.attachments):
                warnings.append("E-posta içinde tehlikeli uzantılı veya gizlenmiş ek tespit edildi.")

        all_att_rules = [m for a in (eml_details.attachments if eml_details else ()) for m in a.rule_matches]
        combined_rules = rule_matches + all_att_rules

        has_malicious_intel = any(
            "MALICIOUS" in m.feed_verdicts or "MALICIOUS" in m.enrichment_verdicts or m.max_risk_level == "CRITICAL"
            for m in local_matches
        )
        has_suspicious_intel = bool(local_matches) and not has_malicious_intel
        has_crit_rule = any(m.severity == "critical" for m in combined_rules)
        has_high_rule = any(m.severity == "high" for m in combined_rules)
        has_med_rule = any(m.severity == "medium" for m in combined_rules)
        has_dang_att = bool(eml_details and any(a.dangerous for a in eml_details.attachments))
        has_auth_fail = bool(
            eml_details
            and any(
                v in {"fail", "softfail", "permerror"}
                for v in (eml_details.spf_status, eml_details.dkim_status, eml_details.dmarc_status)
            )
        )

        if has_malicious_intel or has_crit_rule or double_ext or (ext_mismatch and magic_type in {"pe_executable", "elf_executable"}):
            risk_level = "CRITICAL"
        elif has_high_rule or has_dang_att or has_suspicious_intel or (high_entropy and not naturally_compressed):
            risk_level = "HIGH"
        elif has_med_rule or ext_mismatch or (eml_details and eml_details.reply_to_mismatch) or has_auth_fail:
            risk_level = "MEDIUM"
        elif combined_rules:
            risk_level = "LOW"
        else:
            risk_level = "SAFE"

        return FileStaticAnalysisReport(
            file_path=str(file_path),
            file_name=file_name,
            file_extension=file_ext,
            size_bytes=total_read,
            sha256=sha256_hex,
            sha1=sha1_hex,
            md5=md5_hex,
            magic_type=magic_type,
            extension_mismatch=ext_mismatch,
            double_extension=double_ext,
            shannon_entropy=entropy,
            high_entropy=high_entropy,
            naturally_compressed=naturally_compressed,
            rule_matches=tuple(rule_matches),
            extracted_iocs=tuple(extracted_list),
            local_intel_matches=local_matches,
            eml_details=eml_details,
            risk_level=risk_level,
            warnings=tuple(warnings),
        )


__all__ = [
    "CHUNK_SIZE_BYTES",
    "EmlAttachmentAudit",
    "EmlStaticSummary",
    "ExtractedFileIoc",
    "FileStaticAnalysisReport",
    "FileStaticAnalyzer",
    "HIGH_ENTROPY_THRESHOLD",
    "LocalIntelMatch",
    "MAX_FILE_SIZE_BYTES",
    "MAX_STRING_SAMPLE_BYTES",
    "MAX_UNIQUE_IOCS",
    "compute_shannon_entropy",
    "detect_double_extension",
    "detect_extension_mismatch",
    "detect_magic_type",
]
