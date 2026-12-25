"""Single-source in-memory attachment metadata, extension, and SHA-256 analyzer.

Never writes attachments to disk and never executes or opens attachment content.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

DANGEROUS_ATTACHMENT_EXTENSIONS = frozenset({
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta",
    ".iso", ".img", ".lnk", ".dll", ".msi", ".xlsm", ".docm",
    ".jse", ".vbe", ".wsf", ".wsh", ".jar", ".reg", ".cpl", ".pif", ".pptm", ".dotm",
})

DECOY_ATTACHMENT_EXTENSIONS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".csv", ".jpg", ".jpeg", ".png", ".gif",
    ".webp", ".bmp", ".html", ".htm", ".xml", ".zip", ".rar", ".7z",
})

DANGEROUS_ATTACHMENT_MIMES = frozenset({
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-msdos-program",
    "application/x-executable",
    "application/hta",
    "application/x-msi",
    "application/vnd.ms-excel.sheet.macroenabled.12",
    "application/vnd.ms-word.document.macroenabled.12",
})

_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_UNSAFE_FILENAME_CHARS_RE = re.compile(r"[\x00-\x1f\x7f<>|\"';]+")

ATTACHMENT_AUDIT_LINE_RE = re.compile(
    r"^\[Attachment-Audit\]\s*filename=(?P<filename>[^|\r\n]+?)\s*\|\s*ext=(?P<ext>[^|\r\n]+?)\s*\|\s*"
    r"size=(?P<size>\d+)B\s*\|\s*sha256=(?P<sha256>[0-9a-fA-F]{64})\s*\|\s*risk=(?P<risk>[A-Z_,]+)\s*$"
)


def audit_mime_attachment(part) -> str:
    """Compute bounded metadata and in-memory SHA-256 for a MIME part without disk writes."""
    raw_name = str(part.get_filename() or "").strip()
    has_bidi = bool(_BIDI_OVERRIDE_RE.search(raw_name))
    cleaned_name = _BIDI_OVERRIDE_RE.sub("", raw_name)
    cleaned_name = _UNSAFE_FILENAME_CHARS_RE.sub("_", cleaned_name)
    basename = re.split(r"[/\\]", cleaned_name)[-1].strip().rstrip(" .")
    if not basename:
        basename = "(adsiz-ek)"

    segments = [seg.strip() for seg in basename.split(".") if seg.strip()]
    ext = f".{segments[-1].lower()}" if len(segments) >= 2 else "(yok)"
    ctype = (part.get_content_type() or "").lower()

    is_dangerous_ext = ext in DANGEROUS_ATTACHMENT_EXTENSIONS or ctype in DANGEROUS_ATTACHMENT_MIMES
    prev_segments = segments[1:-1]
    has_decoy_middle = any(
        f".{seg.lower()}" in DECOY_ATTACHMENT_EXTENSIONS
        or f".{seg.lower()}" in DANGEROUS_ATTACHMENT_EXTENSIONS
        or bool(re.fullmatch(r"[a-z]{2,5}", seg, flags=re.I))
        for seg in prev_segments
    )
    is_double_ext = len(segments) >= 3 and is_dangerous_ext and has_decoy_middle

    display_name = basename if len(basename) <= 115 else f"{basename[:70]}...{basename[-40:]}"

    raw_payload = part.get_payload(decode=True)
    if isinstance(raw_payload, str):
        payload_bytes = raw_payload.encode("utf-8", errors="replace")
    elif isinstance(raw_payload, (bytes, bytearray, memoryview)):
        payload_bytes = bytes(raw_payload)
    else:
        payload_bytes = b""

    size_bytes = len(payload_bytes)
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()

    risk_flags: list[str] = []
    if is_dangerous_ext:
        risk_flags.append("DANGEROUS_EXT")
    if is_double_ext:
        risk_flags.append("DOUBLE_EXT")
    if has_bidi:
        risk_flags.append("BIDI_SPOOF")
    risk_tag = ",".join(risk_flags) if risk_flags else "INFO"

    return (
        f"[Attachment-Audit] filename={display_name} | ext={ext} | "
        f"size={size_bytes}B | sha256={sha256_hex} | risk={risk_tag}"
    )


def parse_attachment_audits(text: str) -> tuple[str, list[dict[str, Any]], list[str], bool, bool]:
    """Separate [Attachment-Audit] lines from message body and return structured findings."""
    findings: list[dict[str, Any]] = []
    flags: list[str] = []
    body_lines: list[str] = []
    dangerous_attachment = False
    double_extension_attachment = False

    for raw_line in text.splitlines():
        match = ATTACHMENT_AUDIT_LINE_RE.match(raw_line.strip())
        if not match:
            body_lines.append(raw_line)
            continue
        fname = match.group("filename").strip()
        ext = match.group("ext").strip().lower()
        size_b = int(match.group("size"))
        sha256_val = match.group("sha256").lower()
        risk_tokens = {tok.strip() for tok in match.group("risk").split(",") if tok.strip()}
        is_double = "DOUBLE_EXT" in risk_tokens
        is_bidi = "BIDI_SPOOF" in risk_tokens
        is_dang = (
            "DANGEROUS_EXT" in risk_tokens
            or is_double
            or is_bidi
            or ext in DANGEROUS_ATTACHMENT_EXTENSIONS
        )
        findings.append({
            "filename": fname,
            "ext": ext,
            "size_bytes": size_b,
            "sha256": sha256_val,
            "dangerous": is_dang,
            "double_extension": is_double,
            "bidi_spoof": is_bidi,
        })
        if is_dang:
            dangerous_attachment = True
            if is_double:
                double_extension_attachment = True
                flags.append(
                    f"Tehlikeli çift uzantılı e-posta eki: {fname} ({ext}, {size_b}B, sha256:{sha256_val[:12]}…)"
                )
            else:
                flags.append(
                    f"Tehlikeli uzantılı e-posta eki: {fname} ({ext}, {size_b}B, sha256:{sha256_val[:12]}…)"
                )

    return "\n".join(body_lines), findings, flags, dangerous_attachment, double_extension_attachment
