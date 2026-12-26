"""Core Pydantic v2 data schemas and 5-level risk model with legacy status mapping."""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class LegacyStatus(str, Enum):
    GUVENLI = "GUVENLI"
    SUPHELI = "SUPHELI"
    TEHLIKELI = "TEHLIKELI"


class IncidentStatus(str, Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class CaseStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class CasePriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


CASE_STATUS_VALUES: frozenset[str] = frozenset(s.value for s in CaseStatus)
CASE_PRIORITY_VALUES: frozenset[str] = frozenset(p.value for p in CasePriority)


def incident_status_to_case_status(status: IncidentStatus) -> str:
    """Map legacy IncidentStatus enum to normalized CaseStatus value."""
    mapping = {
        IncidentStatus.NEW: CaseStatus.OPEN.value,
        IncidentStatus.INVESTIGATING: CaseStatus.INVESTIGATING.value,
        IncidentStatus.RESOLVED: CaseStatus.CLOSED.value,
        IncidentStatus.FALSE_POSITIVE: CaseStatus.FALSE_POSITIVE.value,
    }
    return mapping.get(status, CaseStatus.OPEN.value)


def case_status_to_incident_status(case_status: str) -> IncidentStatus:
    """Map normalized CaseStatus value back to legacy IncidentStatus enum."""
    norm = (case_status or "").strip().lower()
    mapping = {
        CaseStatus.OPEN.value: IncidentStatus.NEW,
        CaseStatus.INVESTIGATING.value: IncidentStatus.INVESTIGATING,
        CaseStatus.CONTAINED.value: IncidentStatus.INVESTIGATING,
        CaseStatus.CLOSED.value: IncidentStatus.RESOLVED,
        CaseStatus.FALSE_POSITIVE.value: IncidentStatus.FALSE_POSITIVE,
    }
    if norm not in mapping:
        raise ValueError(
            f"Geçersiz vaka durumu: {case_status!r}. İzin verilenler: {sorted(CASE_STATUS_VALUES)}"
        )
    return mapping[norm]


def risk_level_to_case_priority(level: RiskLevel) -> str:
    """Derive default CasePriority from a 5-level RiskLevel."""
    mapping = {
        RiskLevel.CRITICAL: CasePriority.CRITICAL.value,
        RiskLevel.HIGH: CasePriority.HIGH.value,
        RiskLevel.MEDIUM: CasePriority.MEDIUM.value,
        RiskLevel.LOW: CasePriority.LOW.value,
        RiskLevel.SAFE: CasePriority.LOW.value,
    }
    return mapping.get(level, CasePriority.MEDIUM.value)


class IocType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    SHA256 = "sha256"


# Calibrated 5-level risk thresholds aligned 1:1 with RiskScoringEngine (SUSPICIOUS=25, DANGEROUS=60).
INITIAL_RISK_THRESHOLDS: dict[str, int] = {
    "LOW": 15,
    "MEDIUM": 25,
    "HIGH": 60,
    "CRITICAL": 80,
}


def score_to_risk_level(score: int, thresholds: dict[str, int] | None = None) -> RiskLevel:
    """Map a 0-100 risk score into the 5-level risk scale."""
    clamped = max(0, min(100, int(score)))
    cfg = thresholds or INITIAL_RISK_THRESHOLDS
    if clamped >= cfg["CRITICAL"]:
        return RiskLevel.CRITICAL
    if clamped >= cfg["HIGH"]:
        return RiskLevel.HIGH
    if clamped >= cfg["MEDIUM"]:
        return RiskLevel.MEDIUM
    if clamped >= cfg["LOW"]:
        return RiskLevel.LOW
    return RiskLevel.SAFE


def risk_level_to_legacy_status(level: RiskLevel) -> LegacyStatus:
    """Map 5-level RiskLevel back to legacy 3-level Turkish status for compatibility."""
    if level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        return LegacyStatus.TEHLIKELI
    if level == RiskLevel.MEDIUM:
        return LegacyStatus.SUPHELI
    return LegacyStatus.GUVENLI


def legacy_status_to_risk_level(status: str, score: int | None = None) -> RiskLevel:
    """Map legacy Turkish severity/status strings and optional score into 5-level RiskLevel."""
    if score is not None:
        return score_to_risk_level(score)
    upper = (status or "").strip().upper()
    if upper in {"CRITICAL", "KRITIK", "KRİTİK"}:
        return RiskLevel.CRITICAL
    if upper in {"HIGH", "YUKSEK", "YÜKSEK", "TEHLIKELI"}:
        return RiskLevel.HIGH
    if upper in {"MEDIUM", "SUPHELI", "İNCELE", "INCELE"}:
        return RiskLevel.MEDIUM
    if upper in {"LOW", "DUSUK", "DÜŞÜK"}:
        return RiskLevel.LOW
    return RiskLevel.SAFE


class RiskFactor(BaseModel):
    """Single explainable contributor to a deterministic or combined risk score."""

    code: str
    description_tr: str
    points: int
    category: str = "heuristic"


class AnalysisRecord(BaseModel):
    """Persisted analysis record using data minimization (no raw full sensitive body)."""

    id: str
    created_at: str
    source_type: str
    source_label: str = ""
    content_sha256: str = ""
    redacted_preview: str = ""
    risk_score: int = Field(ge=0, le=100, default=0)
    risk_level: RiskLevel = RiskLevel.SAFE
    legacy_status: LegacyStatus = LegacyStatus.GUVENLI
    analysis_method: str = ""
    findings: dict[str, Any] = Field(default_factory=dict)
    legacy_id: int | None = None


class IncidentRecord(BaseModel):
    """Persisted SOC security incident."""

    id: str
    created_at: str
    updated_at: str
    analysis_id: str | None = None
    source: str
    risk_level: RiskLevel = RiskLevel.MEDIUM
    risk_score: int = Field(ge=0, le=100, default=0)
    status: IncidentStatus = IncidentStatus.NEW
    summary: str = ""
    analyst_notes: str = ""
    related_ids: list[str] = Field(default_factory=list)
    legacy_alert_id: int | None = None
    case_status: str = CaseStatus.OPEN.value
    case_priority: str = CasePriority.MEDIUM.value
    case_tags: list[str] = Field(default_factory=list)
    case_updated_at: str = ""


class IndicatorRecord(BaseModel):
    """Normalized Indicator of Compromise (IOC) record."""

    id: int | None = None
    ioc_type: IocType
    value_norm: str
    first_seen: str
    last_seen: str
    seen_count: int = 1
    max_risk_level: RiskLevel = RiskLevel.LOW


class CveRecord(BaseModel):
    """Locally cached NVD CVE 2.0 + CISA KEV vulnerability record."""

    cve_id: str
    published: str = ""
    modified: str = ""
    cvss_score: float | None = None
    cvss_severity: str = ""
    cvss_version: str = ""
    kev_listed: bool = False
    kev_due_date: str = ""
    description: str = ""
    affected_cpes: list[dict[str, Any]] = Field(default_factory=list)
    turkish_summary: dict[str, Any] | None = None
    cached_at: str = ""


class InventoryItem(BaseModel):
    """Read-only endpoint installed software inventory record."""

    id: int | None = None
    snapshot_id: str
    captured_at: str
    software_name: str
    version: str = ""
    publisher: str = ""
    source: str = "registry"


class AssociationOrigin(str, Enum):
    """Distinguishes deterministic detection, analyst confirmation, and unverified LLM suggestions."""

    AUTO_DETECTED = "AUTO_DETECTED"
    ANALYST_APPROVED = "ANALYST_APPROVED"
    LLM_SUGGESTED = "LLM_SUGGESTED"


class AssociationApprovalStatus(str, Enum):
    """Approval lifecycle keeping LLM suggestions and textual CVE mentions strictly separated from confirmed impact."""

    EVIDENCE_ONLY = "EVIDENCE_ONLY"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


CONFIRMED_SYSTEM_IMPACT_RELATIONS: frozenset[str] = frozenset({
    "AFFECTED_SYSTEM",
    "CONFIRMED_EXPLOIT",
})


class IncidentIocLink(BaseModel):
    """Evidence-backed association between a SOC Incident and a normalized IOC indicator."""

    id: int | None = None
    incident_id: str
    indicator_id: int
    relation_type: str = "IOC_OBSERVED"
    origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED
    initial_origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED
    approval_status: AssociationApprovalStatus = AssociationApprovalStatus.EVIDENCE_ONLY
    evidence_summary: str = ""
    evidence_source: str = ""
    evidence_sha256: str = ""
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    created_at: str = ""
    updated_at: str = ""
    approved_by: str = ""
    approved_at: str = ""


class IncidentCveLink(BaseModel):
    """Evidence-backed association between a SOC Incident and a locally cached CVE record.

    A textual CVE mention (`CVE_TEXT_MENTION`) is strictly stored as `EVIDENCE_ONLY` and never
    constitutes standalone proof that the host or incident is affected/vulnerable.
    """

    id: int | None = None
    incident_id: str
    cve_id: str
    relation_type: str = "CVE_TEXT_MENTION"
    origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED
    initial_origin: AssociationOrigin = AssociationOrigin.AUTO_DETECTED
    approval_status: AssociationApprovalStatus = AssociationApprovalStatus.EVIDENCE_ONLY
    evidence_summary: str = ""
    evidence_source: str = ""
    evidence_sha256: str = ""
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    created_at: str = ""
    updated_at: str = ""
    approved_by: str = ""
    approved_at: str = ""

    @property
    def is_confirmed_system_impact(self) -> bool:
        """True only when an analyst explicitly approved an impact-specific relation type."""
        return (
            self.origin == AssociationOrigin.ANALYST_APPROVED
            and self.approval_status == AssociationApprovalStatus.APPROVED
            and self.relation_type in CONFIRMED_SYSTEM_IMPACT_RELATIONS
        )
