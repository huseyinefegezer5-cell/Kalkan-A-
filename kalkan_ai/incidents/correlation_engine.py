"""Contextual SOC incident correlation engine (shared content hash & recurring IOCs).

Security & analytical invariants (updated PAKET 8A):
- IOC correlation is strictly contextual enrichment and NEVER acts as standalone proof of a threat.
- CorrelationEngine never modifies risk scores, never overrides RiskScoringEngine floors, and
  never turns a SAFE message into a threat on its own.
- Loopback / localhost / unspecified indicators (127.0.0.0/8, ::1, 0.0.0.0, ::, localhost) are
  excluded from cross-incident correlation to prevent spurious local-host collisions.
- `CVE_TEXT_MENTION` is strictly separated from verified evidence (`AFFECTED_SYSTEM`,
  `CONFIRMED_EXPLOIT`, or analyst-approved links) and never upgrades correlation to verified/HIGH.
- Hard O(N^2) bounds (`MAX_CORRELATION_INDICATORS`, `MAX_CORRELATION_CANDIDATES`,
  `MAX_BIDIRECTIONAL_LINK_UPDATES`, `MAX_CORRELATION_COMPARISONS`) guarantee bounded CPU/memory.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CONFIRMED_SYSTEM_IMPACT_RELATIONS,
    IncidentCveLink,
    IncidentIocLink,
    IncidentRecord,
    IndicatorRecord,
)
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository

_CVE_MENTION_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# PAKET 8A: Hard O(N^2) protection budgets
MAX_CORRELATION_INDICATORS = 64
MAX_CORRELATION_CANDIDATES = 100
MAX_BIDIRECTIONAL_LINK_UPDATES = 25
MAX_CORRELATION_COMPARISONS = 10_000

_VERIFIED_CVE_RELATIONS: frozenset[str] = frozenset(
    {str(r).upper() for r in CONFIRMED_SYSTEM_IMPACT_RELATIONS} | {"AFFECTED_SYSTEM", "CONFIRMED_EXPLOIT"}
)
_EXCLUDED_LOCAL_HOSTS: frozenset[str] = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})


def _extract_host_candidate(raw_value: str) -> str:
    """Normalize a raw indicator/URL/host:port string to a lowercase host candidate."""
    cleaned = strip_bidi_controls(str(raw_value or "")).strip()
    if not cleaned:
        return ""
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = re.sub(r"(?i)^hxxps://", "https://", cleaned)
    cleaned = re.sub(r"(?i)^hxxp://", "http://", cleaned)
    if "://" in cleaned:
        try:
            parsed = urlsplit(cleaned)
            host = (parsed.hostname or "").strip().lower().rstrip(".")
            if host:
                return host
        except ValueError:
            pass
    # Handle bracketed IPv6 with optional port: [::1]:8080
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket > 1:
            return cleaned[1:end_bracket].strip().lower()
    # Handle IPv4/hostname with optional port or path: 127.0.0.1:8080/api or localhost:11434
    head = cleaned.split("/", 1)[0].strip()
    if head.count(":") == 1:
        host_part, port_part = head.rsplit(":", 1)
        if port_part.isdigit():
            head = host_part
    return head.strip().lower().rstrip(".")


def _parse_shorthand_ipv4_int(host: str) -> ipaddress.IPv4Address | None:
    """Parse shorthand/numeric IPv4 forms (e.g., 127.1, 2130706433, 0x7f000001) without DNS."""
    if not host:
        return None
    # Single decimal or hex 32-bit integer
    if host.isdigit() or (host.startswith("0x") and len(host) <= 10):
        try:
            val = int(host, 16) if host.startswith("0x") else int(host, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None
    # 2- or 3-part shorthand dotted IPv4 like 127.1 or 127.0.1
    parts = host.split(".")
    if len(parts) in (2, 3) and all(p.isdigit() for p in parts):
        try:
            nums = [int(p, 10) for p in parts]
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        except ValueError:
            return None
    return None


def is_excluded_correlation_indicator(raw_value: str) -> bool:
    """Return True if indicator targets loopback, localhost, or unspecified address (0.0.0.0/::)."""
    host = _extract_host_candidate(raw_value)
    if not host:
        return True
    if host in _EXCLUDED_LOCAL_HOSTS or host.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return True
        # Handle IPv4-mapped IPv6 loopback (e.g. ::ffff:127.0.0.1)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            if ip_obj.ipv4_mapped.is_loopback or ip_obj.ipv4_mapped.is_unspecified:
                return True
    except ValueError:
        shorthand_ip = _parse_shorthand_ipv4_int(host)
        if shorthand_ip is not None and (shorthand_ip.is_loopback or shorthand_ip.is_unspecified):
            return True
    return False


def classify_cve_link_evidence(link: dict[str, Any]) -> str:
    """Classify a CVE link dict as 'rejected' | 'verified' | 'text_mention'."""
    status = str(link.get("approval_status") or "").strip().upper()
    if status == AssociationApprovalStatus.REJECTED.value:
        return "rejected"
    relation = str(link.get("relation_type") or link.get("relation") or "").strip().upper()
    if relation in _VERIFIED_CVE_RELATIONS or status == AssociationApprovalStatus.APPROVED.value:
        return "verified"
    return "text_mention"


def compute_signal_strength(
    *,
    verified_signal_count: int,
    mention_only_count: int,
) -> str:
    """Return canonical multi-signal correlation strength tier.

    - 'HIGH': >= 2 distinct verified signals (e.g. SHA-256 + IOC, or >= 2 verified IOCs/CVEs)
    - 'MEDIUM': 1 verified signal
    - 'LOW_MENTION_ONLY': 0 verified signals, >= 1 CVE_TEXT_MENTION link only
    - 'NONE': no correlation signals
    """
    if verified_signal_count >= 2:
        return "HIGH"
    if verified_signal_count == 1:
        return "MEDIUM"
    if mention_only_count > 0:
        return "LOW_MENTION_ONLY"
    return "NONE"


@dataclass(frozen=True)
class CorrelationSummary:
    """Explainable correlation context linking an incident to prior observations."""

    matched_incident_ids: tuple[str, ...] = ()
    shared_content_incident_ids: tuple[str, ...] = ()
    shared_ioc_incident_ids: tuple[str, ...] = ()
    recurring_iocs: tuple[dict[str, Any], ...] = ()
    notes_tr: tuple[str, ...] = ()
    signal_strength: str = "NONE"  # "NONE" | "LOW_MENTION_ONLY" | "MEDIUM" | "HIGH"
    verified_signal_count: int = 0
    mention_only_cve_ids: tuple[str, ...] = ()
    excluded_indicators: tuple[str, ...] = ()
    bounded_truncated: bool = False
    standalone_proof: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched_incident_ids": list(self.matched_incident_ids),
            "shared_content_incident_ids": list(self.shared_content_incident_ids),
            "shared_ioc_incident_ids": list(self.shared_ioc_incident_ids),
            "recurring_iocs": list(self.recurring_iocs),
            "notes_tr": list(self.notes_tr),
            "signal_strength": self.signal_strength,
            "verified_signal_count": self.verified_signal_count,
            "mention_only_cve_ids": list(self.mention_only_cve_ids),
            "excluded_indicators": list(self.excluded_indicators),
            "bounded_truncated": self.bounded_truncated,
            "standalone_proof": False,
        }


class CorrelationEngine:
    """Correlates incidents by shared content SHA-256 and recurring IOC observations."""

    def __init__(self, incident_repo: IncidentRepository):
        self.incident_repo = incident_repo

    def find_related(
        self,
        *,
        incident_id: str | None = None,
        content_sha256: str = "",
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        limit: int = 50,
    ) -> CorrelationSummary:
        """Find related historical incidents and recurring IOCs without altering any risk scores."""
        bounded_limit = max(1, min(MAX_CORRELATION_CANDIDATES, int(limit)))
        bounded_truncated = False

        content_matches: list[IncidentRecord] = []
        if content_sha256:
            content_matches = self.incident_repo.find_by_content_sha256(
                content_sha256,
                exclude_incident_id=incident_id,
                limit=bounded_limit,
            )

        excluded_vals: list[str] = []
        eligible_iocs: list[IndicatorRecord] = []
        ioc_list = list(persisted_iocs)
        if len(ioc_list) > MAX_CORRELATION_INDICATORS:
            bounded_truncated = True
            ioc_list = ioc_list[:MAX_CORRELATION_INDICATORS]

        for rec in ioc_list:
            if is_excluded_correlation_indicator(rec.value_norm):
                if rec.value_norm and rec.value_norm not in excluded_vals:
                    excluded_vals.append(rec.value_norm)
                continue
            eligible_iocs.append(rec)

        recurring_records = [rec for rec in eligible_iocs if rec.seen_count >= 2 and rec.id is not None]
        indicator_ids = [int(rec.id) for rec in recurring_records if rec.id is not None]
        ioc_matches: list[IncidentRecord] = []
        if indicator_ids:
            ioc_matches = self.incident_repo.find_by_indicator_ids(
                indicator_ids,
                exclude_incident_id=incident_id,
                limit=bounded_limit,
            )

        shared_content_ids = sorted({inc.id for inc in content_matches if inc.id != incident_id})[:bounded_limit]
        shared_ioc_ids = sorted({inc.id for inc in ioc_matches if inc.id != incident_id})[:bounded_limit]
        all_matched = sorted(set(shared_content_ids) | set(shared_ioc_ids))
        if len(all_matched) > bounded_limit:
            bounded_truncated = True
            all_matched = all_matched[:bounded_limit]

        recurring_meta = tuple(
            {
                "ioc_type": rec.ioc_type.value,
                "value_norm": rec.value_norm,
                "seen_count": rec.seen_count,
                "max_risk_level": rec.max_risk_level.value,
            }
            for rec in recurring_records
        )

        # Count distinct verified signals (shared SHA-256 + each recurring non-excluded IOC)
        verified_signal_count = (1 if shared_content_ids else 0) + len(recurring_meta)
        signal_strength = compute_signal_strength(
            verified_signal_count=verified_signal_count,
            mention_only_count=0,
        )

        notes: list[str] = []
        if shared_content_ids:
            notes.append(
                f"Aynı içerik özetine (SHA-256) sahip {len(shared_content_ids)} önceki olay ile ilişkilendirildi."
            )
        if recurring_meta:
            notes.append(
                f"{len(recurring_meta)} tekrarlayan IOC kaydı bulundu (yalnızca bağlamsal korelasyon; tek başına kesin tehdit kanıtı değildir)."
            )
        if shared_ioc_ids:
            notes.append(
                f"Ortak IOC gözlemi paylaşan {len(shared_ioc_ids)} ilişkili olay bağlantısı kuruldu."
            )
        if signal_strength == "HIGH":
            notes.append("Çok sinyalli doğrulanmış korelasyon")
        elif signal_strength == "MEDIUM":
            notes.append("Tekil doğrulanmış korelasyon")

        return CorrelationSummary(
            matched_incident_ids=tuple(all_matched),
            shared_content_incident_ids=tuple(shared_content_ids),
            shared_ioc_incident_ids=tuple(shared_ioc_ids),
            recurring_iocs=recurring_meta,
            notes_tr=tuple(notes),
            signal_strength=signal_strength,
            verified_signal_count=verified_signal_count,
            mention_only_cve_ids=(),
            excluded_indicators=tuple(excluded_vals),
            bounded_truncated=bounded_truncated,
        )

    def record_evidence_associations(
        self,
        *,
        incident: IncidentRecord,
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        content_sha256: str = "",
        text_for_cve_mentions: str = "",
        cve_repo: CveRepository | None = None,
        evidence_source: str = "correlation_engine",
    ) -> tuple[list[IncidentIocLink], list[IncidentCveLink]]:
        """Persist deterministic, evidence-only IOC <-> Incident and local CVE <-> Incident links.

        Never alters risk scores, never performs network calls, and never marks textual CVE
        mentions as confirmed system vulnerability.
        """
        ioc_links: list[IncidentIocLink] = []
        cve_links: list[IncidentCveLink] = []
        bounded_iocs = list(persisted_iocs)[:MAX_CORRELATION_INDICATORS]
        with self.incident_repo.db.transaction():
            for rec in bounded_iocs:
                if rec.id is None:
                    continue
                if is_excluded_correlation_indicator(rec.value_norm):
                    continue
                link, _ = self.incident_repo.link_indicator(
                    incident_id=incident.id,
                    indicator_id=int(rec.id),
                    relation_type="IOC_OBSERVED",
                    origin=AssociationOrigin.AUTO_DETECTED,
                    approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
                    evidence_summary=f"Deterministik IOC gözlemi ({rec.ioc_type.value}): {rec.value_norm}",
                    evidence_source=evidence_source,
                    evidence_sha256=content_sha256,
                    confidence=0.85,
                )
                ioc_links.append(link)

            if text_for_cve_mentions and cve_repo is not None:
                mentioned_ids = sorted(
                    {m.group(0).upper() for m in _CVE_MENTION_RE.finditer(text_for_cve_mentions[:50_000])}
                )[:MAX_CORRELATION_INDICATORS]
                for cve_id in mentioned_ids:
                    if cve_repo.get(cve_id) is None:
                        continue
                    link, _ = self.incident_repo.link_cve(
                        incident_id=incident.id,
                        cve_id=cve_id,
                        relation_type="CVE_TEXT_MENTION",
                        origin=AssociationOrigin.AUTO_DETECTED,
                        approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
                        evidence_summary=f"İçerikte açık metinsel {cve_id} referansı tespit edildi (etkilenen sistem kanıtı değildir).",
                        evidence_source=evidence_source,
                        evidence_sha256=content_sha256,
                        confidence=0.5,
                    )
                    cve_links.append(link)

        return ioc_links, cve_links

    def correlate_and_link(
        self,
        *,
        incident: IncidentRecord,
        content_sha256: str = "",
        persisted_iocs: list[IndicatorRecord] | tuple[IndicatorRecord, ...] = (),
        text_for_cve_mentions: str = "",
        cve_repo: CveRepository | None = None,
        limit: int = 50,
    ) -> tuple[IncidentRecord, CorrelationSummary]:
        """Compute correlation for an incident, record IOC/CVE evidence links, and update bidirectional links."""
        if persisted_iocs or (text_for_cve_mentions and cve_repo is not None):
            self.record_evidence_associations(
                incident=incident,
                persisted_iocs=persisted_iocs,
                content_sha256=content_sha256,
                text_for_cve_mentions=text_for_cve_mentions,
                cve_repo=cve_repo,
            )

        summary = self.find_related(
            incident_id=incident.id,
            content_sha256=content_sha256,
            persisted_iocs=persisted_iocs,
            limit=limit,
        )
        if not summary.matched_incident_ids:
            return incident, summary

        # Bound bidirectional fanout to prevent O(N^2) write amplification
        targets = summary.matched_incident_ids[:MAX_BIDIRECTIONAL_LINK_UPDATES]
        merged_for_current = sorted(
            (set(incident.related_ids) | set(targets)) - {incident.id}
        )[:MAX_CORRELATION_CANDIDATES]
        self.incident_repo.update_related_ids(incident.id, merged_for_current)

        for other_id in targets:
            other = self.incident_repo.get(other_id)
            if other is None:
                continue
            merged_other = sorted((set(other.related_ids) | {incident.id}) - {other.id})[:MAX_CORRELATION_CANDIDATES]
            if merged_other != sorted(set(other.related_ids)):
                self.incident_repo.update_related_ids(other.id, merged_other)

        refreshed = self.incident_repo.get(incident.id) or incident
        return refreshed, summary

    def build_incident_cluster_summary(self, incident_id: str, *, limit: int = 50) -> dict[str, Any]:
        """Read-only contextual cross-incident cluster summary sharing IOCs or local CVEs.

        Strictly contextual enrichment — never alters risk scores or creates/approves links.
        Separates verified CVE links (`AFFECTED_SYSTEM`/`CONFIRMED_EXPLOIT`/`APPROVED`) from
        unverified `CVE_TEXT_MENTION` links and excludes loopback/localhost IOCs and REJECTED links.
        """
        inc_id = (incident_id or "").strip()
        if not inc_id:
            return {
                "incident_id": "",
                "shared_ioc_incidents": [],
                "shared_cve_incidents": [],
                "verified_cve_incidents": [],
                "mention_only_cve_incidents": [],
                "all_related_incidents": [],
                "signal_strength": "NONE",
                "verified_signal_count": 0,
                "excluded_indicator_count": 0,
                "standalone_proof": False,
            }
        bounded = max(1, min(MAX_CORRELATION_CANDIDATES, int(limit)))
        ioc_links = self.incident_repo.list_indicator_links_detailed(inc_id, limit=bounded)
        cve_links = self.incident_repo.list_cve_links_detailed(inc_id, limit=bounded)

        ioc_neighbors: set[str] = set()
        verified_ioc_signals = 0
        excluded_count = 0
        comparisons = 0
        for lnk in ioc_links[:MAX_CORRELATION_INDICATORS]:
            if str(lnk.get("approval_status") or "").strip().upper() == AssociationApprovalStatus.REJECTED.value:
                continue
            val = str(lnk.get("value_norm") or lnk.get("indicator_value") or "")
            if is_excluded_correlation_indicator(val):
                excluded_count += 1
                continue
            others = [str(x) for x in (lnk.get("other_incident_ids") or []) if x and x != inc_id]
            if others:
                verified_ioc_signals += 1
            for oid in others:
                comparisons += 1
                if comparisons > MAX_CORRELATION_COMPARISONS:
                    break
                ioc_neighbors.add(oid)
            if comparisons > MAX_CORRELATION_COMPARISONS:
                break

        verified_cve_neighbors: set[str] = set()
        mention_only_cve_neighbors: set[str] = set()
        verified_cve_signals = 0
        mention_only_signals = 0
        for lnk in cve_links[:MAX_CORRELATION_INDICATORS]:
            tier = classify_cve_link_evidence(lnk)
            if tier == "rejected":
                continue
            others = [str(x) for x in (lnk.get("other_incident_ids") or []) if x and x != inc_id]
            if tier == "verified":
                if others:
                    verified_cve_signals += 1
                for oid in others:
                    comparisons += 1
                    if comparisons > MAX_CORRELATION_COMPARISONS:
                        break
                    verified_cve_neighbors.add(oid)
            else:
                if others:
                    mention_only_signals += 1
                for oid in others:
                    comparisons += 1
                    if comparisons > MAX_CORRELATION_COMPARISONS:
                        break
                    mention_only_cve_neighbors.add(oid)
            if comparisons > MAX_CORRELATION_COMPARISONS:
                break

        # Keep backward-compatible `shared_cve_incidents` as union, while explicitly separating verified vs mention-only
        all_cve_neighbors = verified_cve_neighbors | mention_only_cve_neighbors
        all_related = sorted(ioc_neighbors | all_cve_neighbors)[:bounded]
        verified_total = verified_ioc_signals + verified_cve_signals
        strength = compute_signal_strength(
            verified_signal_count=verified_total,
            mention_only_count=mention_only_signals,
        )
        return {
            "incident_id": inc_id,
            "shared_ioc_incidents": sorted(ioc_neighbors)[:bounded],
            "shared_cve_incidents": sorted(all_cve_neighbors)[:bounded],
            "verified_cve_incidents": sorted(verified_cve_neighbors)[:bounded],
            "mention_only_cve_incidents": sorted(mention_only_cve_neighbors - verified_cve_neighbors)[:bounded],
            "all_related_incidents": all_related,
            "signal_strength": strength,
            "verified_signal_count": verified_total,
            "excluded_indicator_count": excluded_count,
            "standalone_proof": False,
        }


__all__ = [
    "CorrelationEngine",
    "CorrelationSummary",
    "MAX_BIDIRECTIONAL_LINK_UPDATES",
    "MAX_CORRELATION_CANDIDATES",
    "MAX_CORRELATION_COMPARISONS",
    "MAX_CORRELATION_INDICATORS",
    "classify_cve_link_evidence",
    "compute_signal_strength",
    "is_excluded_correlation_indicator",
]
