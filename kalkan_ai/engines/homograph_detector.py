"""100% offline Punycode, Cyrillic/Greek homograph, and visual-skeleton brand spoofing detector (PAKET 3C).

Security & Architecture Invariants:
- Strictly offline: zero DNS lookups, zero HTTP/HTTPS requests, zero external I/O.
- Reuses `_CYRILLIC_HOMOGLYPH_MAP`, `visual_skeleton()`, `damerau_levenshtein()`, `split_host_parts()`,
  and `UrlAnalyzer.BRAND_SPECS` from `url_analyzer.py` without modifying deterministic scoring rules.
- Never raises on malformed Punycode (`xn--...`) or untrusted Unicode inputs; flags them cleanly.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from kalkan_ai.engines.url_analyzer import (
    _CYRILLIC_HOMOGLYPH_MAP,
    UrlAnalyzer,
    damerau_levenshtein,
    split_host_parts,
    visual_skeleton,
)

# Build character-level Cyrillic lookalike map directly from url_analyzer._CYRILLIC_HOMOGLYPH_MAP.
_CYRILLIC_CHAR_TO_LATIN: dict[str, str] = {
    chr(code_point): str(replacement)
    for code_point, replacement in _CYRILLIC_HOMOGLYPH_MAP.items()
    if isinstance(replacement, str)
}

# Supplementary Greek homoglyph lookalikes commonly abused in IDN spoofing.
_GREEK_CHAR_TO_LATIN: dict[str, str] = {
    "α": "a", "Α": "a",
    "β": "b", "Β": "b",
    "ε": "e", "Ε": "e",
    "ζ": "z", "Ζ": "z",
    "η": "n", "Η": "h",
    "ι": "i", "Ι": "i",
    "κ": "k", "Κ": "k",
    "μ": "u", "Μ": "m",
    "ν": "v", "Ν": "n",
    "ο": "o", "Ο": "o",
    "ρ": "p", "Ρ": "p",
    "ς": "c", "ϲ": "c", "Ϲ": "c",
    "τ": "t", "Τ": "t",
    "υ": "u", "Υ": "y",
    "χ": "x", "Χ": "x",
}

_GREEK_TRANSLATION_TABLE = str.maketrans(_GREEK_CHAR_TO_LATIN)
_SCHEME_PREFIX_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")


def _detect_char_script(ch: str) -> str | None:
    """Identify the Unicode script family of an alphabetic character (ignoring digits/punctuation)."""
    if not ch or not ch.isalpha():
        return None
    name = unicodedata.name(ch, "").upper()
    if "CYRILLIC" in name:
        return "Cyrillic"
    if "GREEK" in name:
        return "Greek"
    if "LATIN" in name:
        return "Latin"
    if "ARMENIAN" in name:
        return "Armenian"
    if "ARABIC" in name:
        return "Arabic"
    if "HEBREW" in name:
        return "Hebrew"
    if "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name or "HANGUL" in name:
        return "CJK"
    return "Other"


def _extract_raw_host(raw_input: str) -> str:
    """Extract hostname from a URL, defanged URL, or bare domain without making any network call."""
    cleaned = (raw_input or "").strip()
    if not cleaned:
        return ""
    normalized, _changed = UrlAnalyzer.normalize_defanged_text(cleaned)
    candidate = normalized.strip().split()[0] if normalized.strip() else ""
    if not candidate:
        return ""
    if not _SCHEME_PREFIX_RE.match(candidate):
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").strip().rstrip(".")
        if host:
            return host
    except ValueError:
        pass
    # Fallback extraction for malformed netlocs (e.g. broken brackets or userinfo)
    no_scheme = _SCHEME_PREFIX_RE.sub("", candidate)
    authority = no_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("[") and "]" in authority:
        return authority[1 : authority.index("]")]
    return authority.split(":", 1)[0].strip().rstrip(".")


def _decode_punycode_host(raw_host: str) -> tuple[str, str, bool, bool]:
    """Return `(ascii_host, unicode_host, is_punycode, malformed_punycode)` safely."""
    host = (raw_host or "").strip().rstrip(".")
    if not host:
        return "", "", False, False

    labels = host.split(".")
    is_punycode = any(lbl.lower().startswith("xn--") for lbl in labels)
    malformed_punycode = False
    unicode_labels: list[str] = []
    ascii_labels: list[str] = []

    for lbl in labels:
        low = lbl.lower()
        if low.startswith("xn--"):
            ascii_labels.append(low)
            try:
                decoded = low.encode("ascii").decode("idna")
                unicode_labels.append(decoded)
            except UnicodeError:
                malformed_punycode = True
                unicode_labels.append(low)
        elif not lbl.isascii():
            unicode_labels.append(lbl)
            try:
                encoded = lbl.encode("idna").decode("ascii").lower()
                ascii_labels.append(encoded)
                if encoded.startswith("xn--"):
                    is_punycode = True
            except UnicodeError:
                malformed_punycode = True
                ascii_labels.append(low)
        else:
            unicode_labels.append(low)
            ascii_labels.append(low)

    return ".".join(ascii_labels), ".".join(unicode_labels), is_punycode, malformed_punycode


@dataclass(frozen=True)
class ConfusableChar:
    """Single non-ASCII confusable character detected within a hostname."""

    index: int
    char: str
    code_point: str
    script: str
    looks_like: str
    unicode_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "char": self.char,
            "code_point": self.code_point,
            "script": self.script,
            "looks_like": self.looks_like,
            "unicode_name": self.unicode_name,
        }


@dataclass(frozen=True)
class BrandSimilarity:
    """Visual-skeleton similarity against Kalkan AI's protected brand list."""

    target_brand: str
    host_skeleton: str
    brand_skeleton: str
    distance: int
    exact_skeleton_match: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_brand": self.target_brand,
            "host_skeleton": self.host_skeleton,
            "brand_skeleton": self.brand_skeleton,
            "distance": self.distance,
            "exact_skeleton_match": self.exact_skeleton_match,
        }


@dataclass(frozen=True)
class HomographReport:
    """Structured offline Punycode, mixed-script, and homograph spoofing report."""

    raw_url: str
    ascii_host: str
    unicode_host: str
    is_punycode: bool
    malformed_punycode: bool
    mixed_scripts: bool
    detected_scripts: tuple[str, ...]
    confusable_chars: tuple[ConfusableChar, ...]
    brand_match: BrandSimilarity | None
    risk_level: str  # "SAFE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_url": self.raw_url,
            "ascii_host": self.ascii_host,
            "unicode_host": self.unicode_host,
            "is_punycode": self.is_punycode,
            "malformed_punycode": self.malformed_punycode,
            "mixed_scripts": self.mixed_scripts,
            "detected_scripts": list(self.detected_scripts),
            "confusable_chars": [c.to_dict() for c in self.confusable_chars],
            "brand_match": self.brand_match.to_dict() if self.brand_match is not None else None,
            "risk_level": self.risk_level,
            "warnings": list(self.warnings),
        }


class HomographDetector:
    """Offline Punycode/IDN, mixed-script, Cyrillic/Greek homoglyph, and visual-skeleton brand detector."""

    @classmethod
    def _find_brand_similarity(
        cls,
        *,
        ascii_host: str,
        unicode_host: str,
        has_homoglyph_signal: bool,
    ) -> BrandSimilarity | None:
        clean_ascii = ascii_host[4:] if ascii_host.startswith("www.") else ascii_host
        if not has_homoglyph_signal and clean_ascii and UrlAnalyzer.is_official_domain(clean_ascii):
            return None

        folded = unicode_host.translate(_CYRILLIC_HOMOGLYPH_MAP).translate(_GREEK_TRANSLATION_TABLE).lower()
        folded_clean = folded[4:] if folded.startswith("www.") else folded
        sub_labels, sld, suffix = split_host_parts(folded_clean)
        if not sld:
            return None

        clean_sld = sld[4:] if sld.startswith("xn--") else sld
        host_skel = visual_skeleton(clean_sld)

        # 1. Exact visual-skeleton or closest Damerau-Levenshtein match against protected brands
        best: BrandSimilarity | None = None
        for spec in UrlAnalyzer.BRAND_SPECS:
            if not has_homoglyph_signal and clean_ascii == spec.official:
                return None
            dist = damerau_levenshtein(host_skel, spec.brand_skel)
            exact = dist == 0 and (has_homoglyph_signal or clean_ascii != spec.official)
            threshold = 1 if len(spec.brand) <= 8 else 2
            if exact:
                return BrandSimilarity(
                    target_brand=spec.official,
                    host_skeleton=host_skel,
                    brand_skeleton=spec.brand_skel,
                    distance=0,
                    exact_skeleton_match=True,
                )
            if dist <= threshold and len(clean_sld) >= max(3, len(spec.brand) - 1):
                if len(spec.brand) <= 4 and suffix != spec.brand_suffix and not has_homoglyph_signal:
                    continue
                if len(spec.brand) == 5 and clean_sld == "apply" and not has_homoglyph_signal:
                    continue
                candidate = BrandSimilarity(
                    target_brand=spec.official,
                    host_skeleton=host_skel,
                    brand_skeleton=spec.brand_skel,
                    distance=dist,
                    exact_skeleton_match=False,
                )
                if best is None or candidate.distance < best.distance:
                    best = candidate

        if best is not None:
            return best

        # 2. Fallback to UrlAnalyzer's existing lookalike detector (combo-squatting / subdomains)
        detected_target = UrlAnalyzer.detect_lookalike_brand(folded_clean) or UrlAnalyzer.detect_lookalike_brand(clean_ascii)
        if detected_target:
            spec = next((s for s in UrlAnalyzer.BRAND_SPECS if s.official == detected_target), None)
            brand_skel = spec.brand_skel if spec is not None else visual_skeleton(split_host_parts(detected_target)[1])
            return BrandSimilarity(
                target_brand=detected_target,
                host_skeleton=host_skel,
                brand_skeleton=brand_skel,
                distance=damerau_levenshtein(host_skel, brand_skel),
                exact_skeleton_match=(host_skel == brand_skel),
            )
        return None

    @classmethod
    def analyze(cls, raw_url: str) -> HomographReport:
        """Analyze a URL or hostname offline for Punycode, mixed-script, homoglyph, and brand spoofing."""
        raw = (raw_url or "").strip()
        extracted_host = _extract_raw_host(raw)
        if not extracted_host:
            return HomographReport(
                raw_url=raw,
                ascii_host="",
                unicode_host="",
                is_punycode=False,
                malformed_punycode=False,
                mixed_scripts=False,
                detected_scripts=(),
                confusable_chars=(),
                brand_match=None,
                risk_level="SAFE",
                warnings=("Geçerli bir alan adı ayrıştırılamadı.",),
            )

        ascii_host, unicode_host, is_punycode, malformed_punycode = _decode_punycode_host(extracted_host)

        scripts_seen: list[str] = []
        confusables: list[ConfusableChar] = []
        for idx, ch in enumerate(unicode_host):
            script = _detect_char_script(ch)
            if script and script not in scripts_seen:
                scripts_seen.append(script)

            looks_like = _CYRILLIC_CHAR_TO_LATIN.get(ch) or _GREEK_CHAR_TO_LATIN.get(ch)
            if looks_like is not None:
                confusables.append(
                    ConfusableChar(
                        index=idx,
                        char=ch,
                        code_point=f"U+{ord(ch):04X}",
                        script=script or "Other",
                        looks_like=looks_like,
                        unicode_name=unicodedata.name(ch, "UNKNOWN"),
                    )
                )

        mixed_scripts = len(scripts_seen) > 1
        has_homoglyph_signal = bool(mixed_scripts or confusables or is_punycode or malformed_punycode)

        brand_match = cls._find_brand_similarity(
            ascii_host=ascii_host,
            unicode_host=unicode_host,
            has_homoglyph_signal=has_homoglyph_signal,
        )

        warnings: list[str] = []
        if malformed_punycode:
            warnings.append("Bozuk veya geçersiz Punycode (IDNA) etiketi tespit edildi.")
        if is_punycode:
            warnings.append(f"Punycode/IDN alan adı tespit edildi ({ascii_host} -> {unicode_host}).")
        if mixed_scripts:
            warnings.append(f"Karma alfabe (mixed-script) tespit edildi: {', '.join(scripts_seen)}.")
        if confusables:
            warnings.append(
                f"{len(confusables)} adet Latin harfine benzeyen şüpheli (homoglyph) karakter bulundu."
            )
        if brand_match is not None:
            if brand_match.exact_skeleton_match:
                warnings.append(
                    f"Korunan marka ile birebir görsel iskelet eşleşmesi: {brand_match.target_brand}."
                )
            else:
                warnings.append(
                    f"Korunan marka taklidi şüphesi: {brand_match.target_brand} (mesafe={brand_match.distance})."
                )

        # Descriptive risk classification for the inspector report
        if (mixed_scripts or confusables) and brand_match is not None:
            risk_level = "CRITICAL"
        elif malformed_punycode or mixed_scripts or (confusables and is_punycode):
            risk_level = "HIGH"
        elif confusables:
            risk_level = "HIGH"
        elif brand_match is not None:
            risk_level = "HIGH" if brand_match.exact_skeleton_match else "MEDIUM"
        elif is_punycode:
            risk_level = "MEDIUM"
        else:
            risk_level = "SAFE"

        return HomographReport(
            raw_url=raw,
            ascii_host=ascii_host,
            unicode_host=unicode_host,
            is_punycode=is_punycode,
            malformed_punycode=malformed_punycode,
            mixed_scripts=mixed_scripts,
            detected_scripts=tuple(scripts_seen),
            confusable_chars=tuple(confusables),
            brand_match=brand_match,
            risk_level=risk_level,
            warnings=tuple(warnings),
        )


def analyze_homograph(raw_url: str) -> HomographReport:
    """Convenience wrapper for offline Punycode/homograph analysis."""
    return HomographDetector.analyze(raw_url)


__all__ = [
    "BrandSimilarity",
    "ConfusableChar",
    "HomographDetector",
    "HomographReport",
    "analyze_homograph",
]
