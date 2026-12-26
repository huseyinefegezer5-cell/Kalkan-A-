"""Strictly read-only, stdlib-only PowerShell deobfuscation & indicator analyzer (PAKET 4A).

Security Invariants:
- 100% static/read-only analysis using Python standard library only (`base64`, `re`, `dataclasses`).
- NEVER executes PowerShell, `subprocess`, `eval`, or `exec`.
- Bounded input size (`MAX_INPUT_BYTES = 64 KB`), bounded decode depth (`MAX_DECODE_DEPTH = 2`),
  and linear-time ReDoS-safe regular expressions.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from kalkan_ai.engines.clickfix_normalizer import normalize_clickfix_text

MAX_INPUT_BYTES = 65_536
MAX_DECODE_DEPTH = 2
MAX_DECODED_CHARS = 8_192
MAX_B64_TOKEN_CHARS = 16_384

_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")

# ReDoS-safe patterns (bounded quantifiers, non-overlapping character classes)
_ENCODED_CMD_RE = re.compile(
    r"(?i)(?:^|[\s;|&])-(?:encodedcommand|enc|ec|e)\s+([\"']?)([A-Za-z0-9+/=]{16,16384})\1(?=$|[\s;|&])"
)
_FROM_B64_RE = re.compile(
    r"(?i)(?:\[(?:system\.)?convert\]::)?frombase64string\(\s*([\"'])([A-Za-z0-9+/=]{16,16384})\1\s*\)"
)
# Backtick inserted inside alphabetic/hyphen identifier (e.g. I`E`X, Down`load`String, Inv`oke-Expr`ession)
_BACKTICK_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,40}`[A-Za-z0-9_`-]{1,40}")

# Simple adjacent single-quoted or double-quoted string concatenation: 'i'+'ex' or "Down"+"load"+"String"
_SINGLE_CONCAT_RE = re.compile(r"'([^'\r\n]{1,64})'(?:\s*\+\s*'([^'\r\n]{1,64})'){1,12}")
_DOUBLE_CONCAT_RE = re.compile(r'"([^"\r\n]{1,64})"(?:\s*\+\s*"([^"\r\n]{1,64})"){1,12}')
_SINGLE_PART_RE = re.compile(r"'([^'\r\n]{1,64})'")
_DOUBLE_PART_RE = re.compile(r'"([^"\r\n]{1,64})"')

_INDICATOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Invoke-Expression/IEX", re.compile(r"(?i)(?:\bInvoke-Expression\b|\bIEX\b)")),
    ("DownloadString", re.compile(r"(?i)\bDownloadString\b")),
    ("DownloadFile", re.compile(r"(?i)\bDownloadFile\b")),
    ("WebClient", re.compile(r"(?i)\bWebClient\b")),
    ("Invoke-WebRequest", re.compile(r"(?i)(?:\bInvoke-WebRequest\b|\biwr\b)")),
    ("Net.Sockets", re.compile(r"(?i)\bNet\.Sockets\b")),
    ("ExecutionPolicy Bypass", re.compile(r"(?i)(?:-ExecutionPolicy|-ep)\s+Bypass\b")),
    ("-WindowStyle Hidden", re.compile(r"(?i)(?:-WindowStyle|-w)\s+Hidden\b")),
    ("Add-MpPreference", re.compile(r"(?i)\bAdd-MpPreference\b")),
    ("AMSI", re.compile(r"(?i)\bamsi[a-z0-9_.-]{0,24}")),
)

HIGH_RISK_INDICATORS: frozenset[str] = frozenset(
    {
        "Invoke-Expression/IEX",
        "DownloadString",
        "DownloadFile",
        "WebClient",
        "Invoke-WebRequest",
        "Net.Sockets",
        "Add-MpPreference",
        "AMSI",
    }
)


@dataclass(frozen=True)
class PowerShellDeobfuscationResult:
    """Structured read-only result of PowerShell deobfuscation and indicator extraction."""

    is_obfuscated: bool
    techniques: tuple[str, ...] = ()
    decoded_text: str = ""
    indicators: tuple[str, ...] = ()
    risk_boost_reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "is_obfuscated": self.is_obfuscated,
            "techniques": list(self.techniques),
            "decoded_text": self.decoded_text,
            "indicators": list(self.indicators),
            "risk_boost_reason": self.risk_boost_reason,
        }


def _sanitize_decoded(raw: str, *, max_len: int = MAX_DECODED_CHARS) -> str:
    text = _ZERO_WIDTH_BIDI_RE.sub("", raw or "")
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        return text[:max_len]
    return text


def _is_plausible_text(text: str) -> bool:
    """Verify decoded bytes look like readable text/script rather than binary noise."""
    if not text or len(text) < 2:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
    ratio = printable / len(text)
    if ratio < 0.85:
        return False
    # Reject strings with excessive replacement characters or CJK/non-ASCII binary artifacts from wrong encoding
    if text.count("\ufffd") > max(1, len(text) // 10):
        return False
    ascii_like = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\t\r\n")
    return (ascii_like / len(text)) >= 0.70


def _decode_base64_payload(token: str, *, prefer_utf16le: bool = True) -> str:
    """Safely decode Base64 payload to UTF-16LE or UTF-8 without raising on malformed input."""
    cleaned = token.strip()
    if not cleaned or len(cleaned) > MAX_B64_TOKEN_CHARS:
        return ""
    # Fix missing padding up to 3 '=' chars
    rem = len(cleaned) % 4
    if rem == 1:
        return ""
    if rem:
        cleaned = cleaned + ("=" * (4 - rem))
    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
    except Exception:
        return ""
    if not raw_bytes or len(raw_bytes) > MAX_INPUT_BYTES:
        return ""

    encodings = ("utf-16-le", "utf-8") if prefer_utf16le else ("utf-8", "utf-16-le")
    for enc in encodings:
        if enc == "utf-16-le" and (len(raw_bytes) % 2 != 0):
            continue
        try:
            decoded = raw_bytes.decode(enc, errors="strict")
        except UnicodeDecodeError:
            continue
        # Reject UTF-16LE interpretation if raw_bytes had no null bytes at all and UTF-8 is cleaner
        if enc == "utf-16-le" and prefer_utf16le and b"\x00" not in raw_bytes:
            # Pure ASCII UTF-8 decoded as UTF-16LE turns into CJK chars; _is_plausible_text filters it out
            pass
        if _is_plausible_text(decoded):
            return _sanitize_decoded(decoded)
    return ""


def _strip_backtick_obfuscation(text: str) -> tuple[str, bool]:
    """Remove backticks injected inside PowerShell identifiers (e.g. I`E`X -> IEX)."""
    found = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal found
        token = match.group(0)
        # Ignore legitimate PowerShell escape sequences only if token is just a single escape
        stripped = token.replace("`", "")
        if stripped != token:
            found = True
        return stripped

    result = _BACKTICK_WORD_RE.sub(_repl, text)
    return result, found


def _fold_string_concatenation(text: str) -> tuple[str, bool]:
    """Fold adjacent quoted string concatenations ('i'+'ex' -> 'iex') when obfuscation-like."""
    changed = False

    def _fold_match(match: re.Match[str], part_re: re.Pattern[str]) -> str:
        nonlocal changed
        parts = part_re.findall(match.group(0))
        if len(parts) < 2:
            return match.group(0)
        joined = "".join(parts)
        # Trigger obfuscation flag when splitting short fragments (<= 6 chars) or revealing an indicator
        has_short_fragments = any(len(p.strip()) <= 6 for p in parts)
        reveals_indicator = any(pat.search(joined) for _, pat in _INDICATOR_PATTERNS)
        if has_short_fragments or reveals_indicator:
            changed = True
            return joined
        return match.group(0)

    step1 = _SINGLE_CONCAT_RE.sub(lambda m: _fold_match(m, _SINGLE_PART_RE), text)
    step2 = _DOUBLE_CONCAT_RE.sub(lambda m: _fold_match(m, _DOUBLE_PART_RE), step1)
    return step2, changed


def _extract_indicators(text: str) -> tuple[str, ...]:
    found: list[str] = []
    for name, pattern in _INDICATOR_PATTERNS:
        if pattern.search(text):
            found.append(name)
    return tuple(found)


def deobfuscate_powershell(command_text: str, *, max_depth: int = MAX_DECODE_DEPTH) -> PowerShellDeobfuscationResult:
    """Statically detect and deobfuscate PowerShell obfuscation patterns safely (read-only)."""
    if not isinstance(command_text, str) or not command_text.strip():
        return PowerShellDeobfuscationResult(is_obfuscated=False)

    # Hard 64 KB input cap
    raw_bytes = command_text.encode("utf-8", errors="ignore")
    if len(raw_bytes) > MAX_INPUT_BYTES:
        bounded = raw_bytes[:MAX_INPUT_BYTES].decode("utf-8", errors="ignore")
    else:
        bounded = command_text

    depth_limit = max(1, min(MAX_DECODE_DEPTH, int(max_depth)))
    techniques: list[str] = []
    decoded_fragments: list[str] = []
    working = bounded

    # 0. Unicode NFKC / homoglyph / mixed-slash / whitespace normalization pre-pass
    norm_res = normalize_clickfix_text(working)
    if norm_res.nfkc_changed or norm_res.homoglyph_folded or norm_res.mixed_slash_fixed or norm_res.bidi_or_zw_removed:
        working = norm_res.normalized_text
        if "unicode_homoglyph_norm" not in techniques:
            techniques.append("unicode_homoglyph_norm")
    elif norm_res.caret_or_quote_deobfuscated or norm_res.msi_whitespace_padded:
        working = norm_res.normalized_text
        if "cmd_token_deobfuscation" not in techniques:
            techniques.append("cmd_token_deobfuscation")

    for _layer in range(depth_limit):
        layer_changed = False

        # 1. -EncodedCommand / -enc / -ec / -e (UTF-16LE preferred, UTF-8 fallback)
        for m in _ENCODED_CMD_RE.finditer(working):
            decoded = _decode_base64_payload(m.group(2), prefer_utf16le=True)
            if decoded:
                if "encoded_command" not in techniques:
                    techniques.append("encoded_command")
                decoded_fragments.append(decoded)
                working = f"{working}\n{decoded}"
                layer_changed = True

        # 2. [Convert]::FromBase64String('...')
        for m in _FROM_B64_RE.finditer(working):
            decoded = _decode_base64_payload(m.group(2), prefer_utf16le=False)
            if decoded:
                if "from_base64_string" not in techniques:
                    techniques.append("from_base64_string")
                decoded_fragments.append(decoded)
                working = f"{working}\n{decoded}"
                layer_changed = True

        # 3. Backtick obfuscation (e.g. I`E`X, Down`load`String)
        unbackticked, bt_changed = _strip_backtick_obfuscation(working)
        if bt_changed:
            if "backtick_obfuscation" not in techniques:
                techniques.append("backtick_obfuscation")
            working = unbackticked
            layer_changed = True

        # 4. Simple quoted string concatenation ('i'+'ex')
        folded, concat_changed = _fold_string_concatenation(working)
        if concat_changed:
            if "string_concat" not in techniques:
                techniques.append("string_concat")
            working = folded
            layer_changed = True

        if not layer_changed:
            break

    is_obfuscated = bool(techniques)
    # Build clean decoded_text: prefer decoded Base64 fragments (also normalized), else normalized working text
    if decoded_fragments:
        combined_decoded = " | ".join(decoded_fragments)
        # Also apply backtick/concat cleanup to decoded fragments for clean analyst preview
        combined_decoded, _ = _strip_backtick_obfuscation(combined_decoded)
        combined_decoded, _ = _fold_string_concatenation(combined_decoded)
        decoded_text = _sanitize_decoded(combined_decoded)
    elif is_obfuscated:
        decoded_text = _sanitize_decoded(working)
    else:
        decoded_text = ""

    indicators = _extract_indicators(f"{working}\n{decoded_text}" if decoded_text else working)

    risk_boost_reason = ""
    if is_obfuscated and indicators:
        risk_boost_reason = (
            f"Gizlenmiş PowerShell ({', '.join(techniques)}) çözüldü; şüpheli göstergeler: {', '.join(indicators)}"
        )
    elif is_obfuscated:
        risk_boost_reason = f"Gizlenmiş PowerShell komutu tespit edildi ({', '.join(techniques)})"

    return PowerShellDeobfuscationResult(
        is_obfuscated=is_obfuscated,
        techniques=tuple(techniques),
        decoded_text=decoded_text,
        indicators=indicators,
        risk_boost_reason=risk_boost_reason,
    )


__all__ = [
    "HIGH_RISK_INDICATORS",
    "MAX_DECODED_CHARS",
    "MAX_DECODE_DEPTH",
    "MAX_INPUT_BYTES",
    "PowerShellDeobfuscationResult",
    "deobfuscate_powershell",
]
