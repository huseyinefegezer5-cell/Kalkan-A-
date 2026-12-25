"""Offline read-only software inventory vs cached CVE CPE matcher.

Security & accuracy invariants:
- Strictly offline and read-only: zero network calls, zero patching, zero OS changes.
- Keeps CVSS score/severity and CISA KEV status strictly separate.
- CPE matching and KEV listing are informational prioritization signals and NEVER standalone
  proof that the local system is definitively vulnerable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from kalkan_ai.core.schemas import CveRecord, InventoryItem

_VERSION_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

INVENTORY_VERIFICATION_NOTE_TR = (
    "CPE/sürüm eşleşmesi yerel önbelleğe dayalı ön önceliklendirme bilgisidir; cihazda kesin "
    "zafiyet bulunduğunun tek başına kanıtı değildir. Yama ve sürüm durumunu bağımsız doğrulayın."
)


@dataclass(frozen=True)
class ParsedCpe:
    """Normalized CPE 2.3 vendor, product, and optional exact version."""

    part: str
    vendor: str
    product: str
    version: str  # "*" or "-" means wildcard/unspecified


def parse_cpe23(criteria: str) -> ParsedCpe | None:
    """Parse a CPE 2.3 URI string (`cpe:2.3:part:vendor:product:version:...`)."""
    raw = (criteria or "").strip().lower()
    if not raw.startswith("cpe:2.3:"):
        return None
    parts = raw.split(":")
    if len(parts) < 6:
        return None
    part, vendor, product, version = parts[2], parts[3], parts[4], parts[5]
    if not product or product in {"*", "-"}:
        return None
    return ParsedCpe(part=part, vendor=vendor, product=product, version=version)


def _version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Build a comparable tuple for dotted/alphanumeric software version strings."""
    tokens = _VERSION_TOKEN_RE.findall((version or "").strip().lower())
    out: list[tuple[int, int | str]] = []
    for tok in tokens[:12]:
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok))
    return tuple(out)


def compare_versions(v1: str, v2: str) -> int:
    """Compare two version strings: returns -1 if v1 < v2, 0 if equal, +1 if v1 > v2."""
    k1 = list(_version_key(v1))
    k2 = list(_version_key(v2))
    max_len = max(len(k1), len(k2))
    while len(k1) < max_len:
        k1.append((0, 0))
    while len(k2) < max_len:
        k2.append((0, 0))
    if k1 < k2:
        return -1
    if k1 > k2:
        return 1
    return 0


def _normalize_name(text: str) -> str:
    return _NON_ALNUM_RE.sub(" ", (text or "").lower()).strip()


def _product_matches(item: InventoryItem, cpe: ParsedCpe) -> bool:
    sw_norm = _normalize_name(item.software_name)
    pub_norm = _normalize_name(item.publisher)
    prod_norm = _normalize_name(cpe.product.replace("_", " "))
    vendor_norm = _normalize_name(cpe.vendor.replace("_", " "))
    if not sw_norm or not prod_norm or len(prod_norm) < 3:
        return False
    sw_tokens = set(sw_norm.split())
    prod_tokens = set(prod_norm.split())
    if not prod_tokens.issubset(sw_tokens):
        return False
    # If vendor is specific and doesn't appear in either publisher or software_name when product is generic, check carefully.
    if len(prod_tokens) == 1 and len(prod_norm) <= 4 and vendor_norm not in {"*", "-", ""}:
        if vendor_norm not in sw_norm and vendor_norm not in pub_norm:
            return False
    return True


def version_matches_cpe(installed_version: str, cpe: ParsedCpe, cpe_entry: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate whether installed_version falls inside CPE version bounds.

    Returns (is_match, confidence) where confidence is 'exact_version_range' or 'unverified_version'.
    """
    ver = (installed_version or "").strip()
    start_inc = cpe_entry.get("versionStartIncluding")
    start_exc = cpe_entry.get("versionStartExcluding")
    end_inc = cpe_entry.get("versionEndIncluding")
    end_exc = cpe_entry.get("versionEndExcluding")
    has_bounds = any(x is not None for x in (start_inc, start_exc, end_inc, end_exc))
    has_exact = cpe.version not in {"", "*", "-"}

    if not ver:
        return True, "unverified_version"

    if has_exact:
        return (compare_versions(ver, cpe.version) == 0), "exact_version_range"

    if has_bounds:
        if start_inc is not None and compare_versions(ver, str(start_inc)) < 0:
            return False, "exact_version_range"
        if start_exc is not None and compare_versions(ver, str(start_exc)) <= 0:
            return False, "exact_version_range"
        if end_inc is not None and compare_versions(ver, str(end_inc)) > 0:
            return False, "exact_version_range"
        if end_exc is not None and compare_versions(ver, str(end_exc)) >= 0:
            return False, "exact_version_range"
        return True, "exact_version_range"

    return True, "unverified_version"


@dataclass(frozen=True)
class InventoryCveMatch:
    """Informational offline match between an inventory software item and a cached CVE."""

    software_name: str
    installed_version: str
    publisher: str
    cve_id: str
    cvss_score: float | None
    cvss_severity: str
    kev_listed: bool
    kev_due_date: str
    matched_cpe: str
    match_confidence: str  # exact_version_range | unverified_version
    definitive_local_proof: bool = False
    verification_note_tr: str = INVENTORY_VERIFICATION_NOTE_TR

    def to_dict(self) -> dict[str, Any]:
        return {
            "software_name": self.software_name,
            "installed_version": self.installed_version,
            "publisher": self.publisher,
            "cve_id": self.cve_id,
            "cvss_score": self.cvss_score,
            "cvss_severity": self.cvss_severity,
            "kev_listed": self.kev_listed,
            "kev_due_date": self.kev_due_date,
            "matched_cpe": self.matched_cpe,
            "match_confidence": self.match_confidence,
            "definitive_local_proof": False,
            "verification_note_tr": self.verification_note_tr,
        }


class InventoryMatcher:
    """Matches read-only software inventory items against locally cached CVE CPE records."""

    def match(
        self,
        inventory: list[InventoryItem],
        cves: list[CveRecord],
    ) -> list[InventoryCveMatch]:
        """Return deduplicated informational matches ordered by KEV flag, confidence, and CVSS."""
        matches: list[InventoryCveMatch] = []
        seen_pairs: set[tuple[str, str, str]] = set()

        for item in inventory:
            for cve in cves:
                for cpe_entry in cve.affected_cpes:
                    criteria = str(cpe_entry.get("criteria") or "")
                    parsed = parse_cpe23(criteria)
                    if parsed is None:
                        continue
                    if not _product_matches(item, parsed):
                        continue
                    matched, confidence = version_matches_cpe(item.version, parsed, cpe_entry)
                    if not matched:
                        continue
                    dedup_key = (item.software_name.lower(), item.version.lower(), cve.cve_id)
                    if dedup_key in seen_pairs:
                        continue
                    seen_pairs.add(dedup_key)
                    matches.append(
                        InventoryCveMatch(
                            software_name=item.software_name,
                            installed_version=item.version,
                            publisher=item.publisher,
                            cve_id=cve.cve_id,
                            cvss_score=cve.cvss_score,
                            cvss_severity=cve.cvss_severity,
                            kev_listed=cve.kev_listed,
                            kev_due_date=cve.kev_due_date,
                            matched_cpe=criteria,
                            match_confidence=confidence,
                        )
                    )
                    break

        matches.sort(
            key=lambda m: (
                1 if m.kev_listed else 0,
                1 if m.match_confidence == "exact_version_range" else 0,
                m.cvss_score if m.cvss_score is not None else -1.0,
            ),
            reverse=True,
        )
        return matches


__all__ = [
    "INVENTORY_VERIFICATION_NOTE_TR",
    "ParsedCpe",
    "InventoryCveMatch",
    "InventoryMatcher",
    "compare_versions",
    "parse_cpe23",
    "version_matches_cpe",
]
