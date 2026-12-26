"""ClickFix, Unicode/Homoglyph, MSIExec & EtherHiding deobfuscation and detection engine (PAKET 7A).

Security & Reliability Invariants:
- 100% static, read-only, Python standard library only (`dataclasses`, `re`, `unicodedata`).
- Zero network calls, zero subprocess/OS execution, zero disk writes.
- Hard input cap (`MAX_CLICKFIX_INPUT_BYTES = 64 KB`) and linear-time ReDoS-safe patterns.
- All user-facing outputs strip Unicode BiDi / zero-width control characters.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from kalkan_ai.core.sanitization import strip_bidi_controls

MAX_CLICKFIX_INPUT_BYTES = 65_536

_BIDI_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")

# Cyrillic, Greek, and common Latin confusable homoglyphs mapped to ASCII equivalents.
# Turkish letters (ç, ğ, ı, İ, ö, ş, ü) are intentionally NOT altered.
_HOMOGLYPH_TO_ASCII: dict[str, str] = {
    # Cyrillic lowercase & uppercase lookalikes
    "\u0430": "a", "\u0410": "A",  # а / А
    "\u0432": "b", "\u0412": "B",  # в / В
    "\u0441": "c", "\u0421": "C",  # с / С
    "\u0435": "e", "\u0415": "E",  # е / Е
    "\u0455": "s", "\u0405": "S",  # ѕ / Ѕ
    "\u0456": "i", "\u0406": "I",  # і / І
    "\u0458": "j", "\u0408": "J",  # ј / Ј
    "\u043a": "k", "\u041a": "K",  # к / К
    "\u043c": "m", "\u041c": "M",  # м / М
    "\u043d": "h", "\u041d": "H",  # н / Н
    "\u043e": "o", "\u041e": "O",  # о / О
    "\u0440": "p", "\u0420": "P",  # р / Р
    "\u0442": "t", "\u0422": "T",  # т / Т
    "\u0443": "y", "\u0423": "Y",  # у / У
    "\u0445": "x", "\u0425": "X",  # х / Х
    "\u04bb": "h", "\u04ba": "H",  # һ / Һ
    "\u0501": "d", "\u051b": "q", "\u051d": "w",
    # Greek lookalikes
    "\u03b1": "a", "\u0391": "A",  # α / Α
    "\u03b2": "b", "\u0392": "B",  # β / Β
    "\u03b5": "e", "\u0395": "E",  # ε / Ε
    "\u03b6": "z", "\u0396": "Z",  # ζ / Ζ
    "\u03b7": "n", "\u0397": "H",  # η / Η
    "\u03b9": "i", "\u0399": "I",  # ι / Ι
    "\u03ba": "k", "\u039a": "K",  # κ / Κ
    "\u03bc": "u", "\u039c": "M",  # μ / Μ
    "\u03bd": "v", "\u039d": "N",  # ν / Ν
    "\u03bf": "o", "\u039f": "O",  # ο / Ο
    "\u03c1": "p", "\u03a1": "P",  # ρ / Ρ
    "\u03c2": "c", "\u03f2": "c", "\u03f9": "C",  # ς / ϲ / Ϲ
    "\u03c4": "t", "\u03a4": "T",  # τ / Τ
    "\u03c5": "u", "\u03a5": "Y",  # υ / Υ
    "\u03c7": "x", "\u03a7": "X",  # χ / Χ
    # Unicode slash / dash / plus lookalikes
    "\u2215": "/", "\u2044": "/", "\uff0f": "/",
    "\u29f5": "\\", "\uff3c": "\\",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    "\uff0b": "+",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPH_TO_ASCII)

# Mixed-slash URL scheme & path obfuscation (e.g. http:\/, https:\/\/, http:/\, hxxp:\/)
_MIXED_SCHEME_SLASH_RE = re.compile(r"(?i)\b(h(?:tt|xx)ps?)\s*:\s*(?:\\+/|/+\\|\\{2,})")
_ESCAPED_PATH_SLASH_RE = re.compile(r"(?i)(https?://[^\s<>\"'`]{1,512})")

# CMD caret / empty-quote token obfuscation (e.g. m^s^i^e^x^e^c, ms""iexec, p^o^w^e^r^s^h^e^l^l)
_CARET_TOKEN_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9._-]{0,20}\^[A-Za-z0-9._^-]{1,40}\b")
_EMPTY_QUOTE_TOKEN_RE = re.compile(r'\b[A-Za-z]{1,12}""[A-Za-z]{1,20}(?:""[A-Za-z]{1,12}){0,4}\b')

# Whitespace-padded MSI / LOLBin parameters (e.g. msiexec /i          http://evil/a.msi)
_MSI_WS_PAD_RE = re.compile(
    r"(?i)\bmsiexec(?:\.exe)?\b[^\r\n]{0,64}[ \t]{8,}(?:/[iqp]|https?://|\\\\|[^\s]{1,64}\.msi\b)"
)
_MSI_FLAG_WS_PAD_RE = re.compile(
    r"(?i)\bmsiexec(?:\.exe)?\b[^\r\n]{0,40}/(?:i|q[n]?|quiet|package|x)\b[ \t]{6,}"
)
_MULTI_HSPACE_RE = re.compile(r"[ \t]{2,}")

# --- ClickFix & Threat Pattern Detectors (ReDoS-safe, linear-time) ---

# 1. Win+X / Win+R social engineering
_WIN_KEY_COMBO_RE = re.compile(
    r"(?i)(?:\bwin(?:dows)?(?:\s+(?:key|tu[sş]u))?\s*\+\s*[xr]\b|\b⊞\s*\+\s*[xr]\b)"
)
_CLICKFIX_ACTION_RE = re.compile(
    r"(?i)(?:\bctrl\s*\+\s*v\b|\bterminal\b|\bpowershell\b|\bcommand\s+prompt\b|\bkomut\s+istemi\b"
    r"|\bwindows\s+run\b|\b[cç]al[iı][sş]t[iı]r\b|\bpress\s+enter\b|\benter'?a\s+bas|\byap[iı][sş]t[iı]r\b"
    r"|\bpaste\b|\bmsiexec\b|\bmshta\b|\bcmd(?:\.exe)?\s*/[ck]\b|\bcurl\b|\biwr\b|\biex\b)"
)

# 2. msiexec / msieXeC.exe obfuscation & remote execution
_MSIEXEC_ANY_RE = re.compile(r"(?i)\bmsiexec(?:\.exe)?\b")
_MSIEXEC_MIXED_CASE_RE = re.compile(r"\b(?=[A-Za-z]*[a-z])(?=[A-Za-z]*[A-Z])[mM][sS][iI][eE][xX][eE][cC](?:\.[eE][xX][eE])?\b")
_MSIEXEC_REMOTE_RE = re.compile(
    r"(?i)\bmsiexec(?:\.exe)?\b[^\r\n]{0,160}(?:https?://|\\\\[A-Za-z0-9_.-]+\\|/[iq](?:n|uiet)?\b[^\r\n]{0,120}(?:https?://|\.msi\b))"
)

# 3. Fake CAPTCHA ClickFix lures (EN & TR)
_FAKE_CAPTCHA_LURE_RE = re.compile(
    r"(?i)(?:\bi\s+am\s+not\s+a\s+robot\b|\bben\s+robot\s+de[gğ]ilim\b"
    r"|\bverify\s+you\s+are\s+human\b|\binsan\s+oldu[gğ]unuzu\s+do[gğ]rulay[iı]n\b"
    r"|\bhuman\s+verification\b|\bverification\s+steps\b|\bdo[gğ]rulama\s+ad[iı]mlar[iı]\b"
    r"|\b(?:cloudflare|recaptcha|hcaptcha)\b[^\r\n]{0,80}\b(?:verify|verification|do[gğ]rula|ray\s+id|robot)\b)"
)
_FAKE_CAPTCHA_EXEC_RE = re.compile(
    r"(?i)(?:\bwin(?:dows)?(?:\s+(?:key|tu[sş]u))?\s*\+\s*[xr]\b|\b⊞\s*\+\s*[xr]\b"
    r"|\bctrl\s*\+\s*v\b|\bpowershell\b|\bmshta\b|\bmsiexec\b|\bcmd(?:\.exe)?\s*/[ck]\b"
    r"|\bterminal\b|\bcopy\s*(?:&|and)\s*paste\b|\bkopyal[aı]y[iı]p\s+yap[iı][sş]t[iı]r\b)"
)

# 4. EtherHiding / Smart-Contract RPC IOC patterns
_ETH_RPC_METHOD_RE = re.compile(
    r"(?i)\b(?:eth_call|eth_getCode|eth_getStorageAt|eth_getTransactionByHash)\b"
)
_ETH_CONTRACT_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_ETH_RPC_HOST_RE = re.compile(
    r"(?i)\b(?:bsc-dataseed\d*\.binance\.org|bsc-dataseed\d*\.defibit\.io|bsc-dataseed\d*\.ninicoin\.io"
    r"|mainnet\.infura\.io|rpc\.ankr\.com|cloudflare-eth\.com|polygon-rpc\.com|eth-mainnet\.g\.alchemy\.com"
    r"|data-seed-prebsc|jsonrpc)\b"
)
_ETH_LOADER_CONTEXT_RE = re.compile(
    r"(?i)(?:\bjsonrpc\b|\bcurl\b|\binvoke-restmethod\b|\binvoke-webrequest\b|\bpowershell\b|\biex\b"
    r"|\bnode\b|\bweb3\b|\bethers\b|\bfetch\s*\(|\beval\s*\(|\b0x[0-9a-fA-F]{40}\b)"
)

# Suspicious command keywords used to flag Unicode/homoglyph obfuscation specifically on security-relevant tokens
_SENSITIVE_CMD_TOKEN_RE = re.compile(
    r"(?i)\b(?:msiexec|powershell|pwsh|mshta|certutil|bitsadmin|cmd\.exe|win\+x|win\+r|eth_call|https?://)\b"
)


@dataclass(frozen=True)
class ClickFixNormalizationResult:
    """Result of Unicode/NFKC, homoglyph, mixed-slash, and MSI whitespace normalization."""

    original_bounded: str
    normalized_text: str
    changed: bool
    techniques: tuple[str, ...] = ()
    bidi_or_zw_removed: bool = False
    nfkc_changed: bool = False
    homoglyph_folded: bool = False
    mixed_slash_fixed: bool = False
    caret_or_quote_deobfuscated: bool = False
    msi_whitespace_padded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "normalized_text": strip_bidi_controls(self.normalized_text),
            "changed": self.changed,
            "techniques": list(self.techniques),
            "bidi_or_zw_removed": self.bidi_or_zw_removed,
            "nfkc_changed": self.nfkc_changed,
            "homoglyph_folded": self.homoglyph_folded,
            "mixed_slash_fixed": self.mixed_slash_fixed,
            "caret_or_quote_deobfuscated": self.caret_or_quote_deobfuscated,
            "msi_whitespace_padded": self.msi_whitespace_padded,
        }


@dataclass(frozen=True)
class ClickFixAnalysisResult:
    """Structured ClickFix / Unicode / MSIExec / Fake CAPTCHA / EtherHiding detection result."""

    detected: bool
    categories: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    indicators: tuple[str, ...] = ()
    flags_tr: tuple[str, ...] = ()
    mitre_techniques: tuple[str, ...] = ()
    risk_points: int = 0
    normalized_text: str = ""
    normalization: ClickFixNormalizationResult | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected": self.detected,
            "categories": list(self.categories),
            "techniques": list(self.techniques),
            "indicators": [strip_bidi_controls(i) for i in self.indicators],
            "flags_tr": [strip_bidi_controls(f) for f in self.flags_tr],
            "mitre_techniques": list(self.mitre_techniques),
            "risk_points": self.risk_points,
            "normalized_text": strip_bidi_controls(self.normalized_text),
        }


def _bound_text(text: str) -> str:
    if not isinstance(text, str) or not text:
        return ""
    raw = text.encode("utf-8", errors="ignore")
    if len(raw) > MAX_CLICKFIX_INPUT_BYTES:
        return raw[:MAX_CLICKFIX_INPUT_BYTES].decode("utf-8", errors="ignore")
    return text


def normalize_clickfix_text(text: str) -> ClickFixNormalizationResult:
    """Normalize NFKC/mathematical Unicode, homoglyphs, mixed slashes, and whitespace-padded MSI args."""
    bounded = _bound_text(text)
    if not bounded:
        return ClickFixNormalizationResult(original_bounded="", normalized_text="", changed=False)

    techniques: list[str] = []
    working = bounded

    # 1. Strip BiDi & zero-width control chars
    after_bidi = _BIDI_ZW_RE.sub("", working)
    after_bidi = _CTRL_RE.sub(" ", after_bidi)
    bidi_removed = after_bidi != working
    if bidi_removed:
        techniques.append("bidi_zero_width_strip")
    working = after_bidi

    # 2. Unicode NFKC normalization (Mathematical Alphanumeric Symbols, fullwidth, ligatures)
    after_nfkc = unicodedata.normalize("NFKC", working)
    nfkc_changed = after_nfkc != working
    if nfkc_changed:
        techniques.append("unicode_nfkc")
    working = after_nfkc

    # 3. Cyrillic / Greek / confusable homoglyph folding
    after_homo = working.translate(_HOMOGLYPH_TABLE)
    homoglyph_folded = after_homo != working
    if homoglyph_folded:
        techniques.append("homoglyph_fold")
    working = after_homo

    # 4. Mixed-slash URL obfuscation (http:\/ -> http://, https:\/\/evil\/a -> https://evil/a)
    after_scheme = _MIXED_SCHEME_SLASH_RE.sub(
        lambda m: f"{m.group(1).lower().replace('hxxp', 'http')}://",
        working,
    )

    def _fix_url_slashes(match: re.Match[str]) -> str:
        url = match.group(1)
        if "\\/" in url or "/\\" in url:
            return url.replace("\\/", "/").replace("/\\", "/")
        return url

    after_slashes = _ESCAPED_PATH_SLASH_RE.sub(_fix_url_slashes, after_scheme)
    mixed_slash_fixed = after_slashes != working
    if mixed_slash_fixed:
        techniques.append("mixed_slash_url")
    working = after_slashes

    # 5. Caret / empty-quote token deobfuscation (m^s^i^e^x^e^c, ms""iexec)
    after_caret = _CARET_TOKEN_RE.sub(lambda m: m.group(0).replace("^", ""), working)
    after_quote = _EMPTY_QUOTE_TOKEN_RE.sub(lambda m: m.group(0).replace('""', ""), after_caret)
    caret_or_quote = after_quote != working
    if caret_or_quote:
        techniques.append("caret_quote_deobfuscation")
    working = after_quote

    # 6. Whitespace-padded MSI parameters detection & horizontal whitespace collapse
    msi_ws_padded = bool(_MSI_WS_PAD_RE.search(working) or _MSI_FLAG_WS_PAD_RE.search(working))
    if msi_ws_padded:
        techniques.append("msi_whitespace_padding")
    collapsed = _MULTI_HSPACE_RE.sub(" ", working)
    working = collapsed

    changed = (working != bounded) or bool(techniques)
    return ClickFixNormalizationResult(
        original_bounded=bounded,
        normalized_text=working,
        changed=changed,
        techniques=tuple(techniques),
        bidi_or_zw_removed=bidi_removed,
        nfkc_changed=nfkc_changed,
        homoglyph_folded=homoglyph_folded,
        mixed_slash_fixed=mixed_slash_fixed,
        caret_or_quote_deobfuscated=caret_or_quote,
        msi_whitespace_padded=msi_ws_padded,
    )


def analyze_clickfix(text: str) -> ClickFixAnalysisResult:
    """Detect ClickFix (Win+X/Win+R), fake CAPTCHA, obfuscated msiexec, and EtherHiding RPC IOCs."""
    norm = normalize_clickfix_text(text)
    if not norm.normalized_text.strip():
        return ClickFixAnalysisResult(detected=False, normalized_text="", normalization=norm)

    working = norm.normalized_text
    categories: list[str] = []
    indicators: list[str] = []
    flags_tr: list[str] = []
    mitre: list[str] = []
    risk_points = 0

    # 1. Win+X / Win+R ClickFix social engineering
    has_win_combo = bool(_WIN_KEY_COMBO_RE.search(working))
    has_clickfix_action = bool(_CLICKFIX_ACTION_RE.search(working))
    if has_win_combo and has_clickfix_action:
        categories.append("clickfix_win_x")
        indicators.append("Win+X/Win+R + command/paste instruction")
        flags_tr.append("ClickFix sosyal mühendislik kalıbı (Win+X / Win+R ile komut çalıştırma yönlendirmesi)")
        mitre.append("T1204.004")
        risk_points += 55

    # 2. Fake CAPTCHA ClickFix lure
    has_fake_captcha = bool(_FAKE_CAPTCHA_LURE_RE.search(working))
    has_captcha_exec = bool(_FAKE_CAPTCHA_EXEC_RE.search(working))
    if has_fake_captcha and has_captcha_exec:
        categories.append("fake_captcha_clickfix")
        indicators.append("Fake CAPTCHA verification + clipboard/shell execution")
        flags_tr.append("Sahte CAPTCHA doğrulaması üzerinden komut/pano çalıştırma (ClickFix) tuzağı")
        if "T1204.004" not in mitre:
            mitre.append("T1204.004")
        risk_points += 50

    # 3. msiexec / msieXeC.exe obfuscation & remote package execution
    has_msiexec = bool(_MSIEXEC_ANY_RE.search(working))
    has_msiexec_remote = bool(_MSIEXEC_REMOTE_RE.search(working))
    has_msiexec_mixed_case = bool(_MSIEXEC_MIXED_CASE_RE.search(norm.original_bounded))
    has_msiexec_obf = has_msiexec and (
        norm.msi_whitespace_padded
        or norm.mixed_slash_fixed
        or norm.caret_or_quote_deobfuscated
        or norm.nfkc_changed
        or norm.homoglyph_folded
        or has_msiexec_mixed_case
    )
    if has_msiexec_remote or has_msiexec_obf:
        categories.append("msiexec_obfuscation")
        detail_bits: list[str] = []
        if has_msiexec_remote:
            detail_bits.append("remote_msi")
        if norm.msi_whitespace_padded:
            detail_bits.append("whitespace_padded_args")
        if norm.mixed_slash_fixed:
            detail_bits.append("mixed_slash_url")
        if has_msiexec_mixed_case or norm.caret_or_quote_deobfuscated or norm.nfkc_changed or norm.homoglyph_folded:
            detail_bits.append("obfuscated_binary_name")
        indicators.append("msiexec (" + ", ".join(detail_bits) + ")")
        flags_tr.append(
            "Gizlenmiş veya uzak paket çalıştıran msiexec.exe komutu tespit edildi ("
            + ", ".join(detail_bits)
            + ")"
        )
        mitre.append("T1218.007")
        risk_points += 55 if has_msiexec_remote else 45

    # 4. EtherHiding / Smart-Contract RPC IOC
    has_eth_method = bool(_ETH_RPC_METHOD_RE.search(working))
    has_eth_addr = bool(_ETH_CONTRACT_ADDR_RE.search(working))
    has_eth_host = bool(_ETH_RPC_HOST_RE.search(working))
    has_eth_loader = bool(_ETH_LOADER_CONTEXT_RE.search(working))
    if (has_eth_method and (has_eth_addr or has_eth_host or has_eth_loader)) or (
        has_eth_host and has_eth_addr and has_eth_loader
    ):
        categories.append("etherhiding_rpc_ioc")
        eth_bits: list[str] = []
        m_method = _ETH_RPC_METHOD_RE.search(working)
        if m_method:
            eth_bits.append(m_method.group(0))
        m_host = _ETH_RPC_HOST_RE.search(working)
        if m_host:
            eth_bits.append(m_host.group(0))
        m_addr = _ETH_CONTRACT_ADDR_RE.search(working)
        if m_addr:
            eth_bits.append(m_addr.group(0)[:14] + "...")
        indicators.append("EtherHiding RPC: " + ", ".join(eth_bits))
        flags_tr.append(
            "EtherHiding / akıllı kontrat JSON-RPC üzerinden zararlı yük çağırma göstergesi ("
            + ", ".join(eth_bits)
            + ")"
        )
        mitre.append("T1102")
        risk_points += 50

    # 5. Unicode / homoglyph / mixed-slash obfuscation applied specifically to a sensitive command/URL
    had_unicode_trick = (
        norm.nfkc_changed or norm.homoglyph_folded or norm.bidi_or_zw_removed or norm.mixed_slash_fixed
    )
    if had_unicode_trick and _SENSITIVE_CMD_TOKEN_RE.search(working):
        # Verify the sensitive token was actually hidden in the raw text OR paired with a detected category
        if categories or not _SENSITIVE_CMD_TOKEN_RE.search(norm.original_bounded):
            if "unicode_command_obfuscation" not in categories:
                categories.append("unicode_command_obfuscation")
            indicators.append("Unicode/NFKC/homoglyph/mixed-slash obfuscation")
            flags_tr.append(
                "Unicode (NFKC/homoglyph/BiDi) veya karışık eğik çizgi ile komut/URL gizleme tespit edildi"
            )
            if "T1027" not in mitre:
                mitre.append("T1027")
            risk_points += 20

    detected = bool(categories)
    return ClickFixAnalysisResult(
        detected=detected,
        categories=tuple(categories),
        techniques=norm.techniques,
        indicators=tuple(indicators),
        flags_tr=tuple(flags_tr),
        mitre_techniques=tuple(mitre),
        risk_points=min(85, risk_points),
        normalized_text=working,
        normalization=norm,
    )


__all__ = [
    "ClickFixAnalysisResult",
    "ClickFixNormalizationResult",
    "MAX_CLICKFIX_INPUT_BYTES",
    "analyze_clickfix",
    "normalize_clickfix_text",
]
