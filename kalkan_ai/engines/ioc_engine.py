"""Offline IOC (URL, Domain, IP, SHA-256) extraction, canonicalization, and SQLite correlation engine.

Security invariants:
- Strictly offline: zero DNS queries, zero HTTP/HTTPS requests, zero external connections.
- Standard IPv4/IPv6 validated via `ipaddress` with explicit scope classification
  (public, private, loopback, link_local, multicast, reserved).
- Obfuscated IP formats (hex, decimal integer, octal) and invalid/ambiguous IP formats are NEVER
  converted into valid/trusted IP IOCs; they are reported under `suspicious_formats`.
- Trusted/official domains are never auto-elevated into malicious threat indicators when clean,
  yet never bypass userinfo, lookalike, punycode, or deceptive subdomain checks.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from kalkan_ai.core.schemas import IndicatorRecord, IocType, RiskLevel
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.engines.attachment_analyzer import parse_attachment_audits
from kalkan_ai.engines.url_analyzer import (
    MAX_URL_ANALYZE_CHARS,
    IpClassification,
    UrlAnalysisResult,
    UrlAnalyzer,
    classify_ip_host,
)

MAX_IOC_INPUT_CHARS = MAX_URL_ANALYZE_CHARS
MAX_IOCS_PER_TYPE = 200

_STANDALONE_IPV4_RE = re.compile(
    r"(?<![0-9a-zA-Z_.-])(\d{1,4}(?:\.\d{1,4}){3})(?!(?:\.\d|[0-9a-zA-Z_-]))"
)
_VERSION_PREFIX_RE = re.compile(
    r"(?i)(?:\b(?:v|ver|version|sürüm|surum|build|release|windows|python|openssl|chrome|edge)\s*[:=]?\s*)$"
)
_STANDALONE_IPV6_RE = re.compile(
    r"(?<![0-9a-zA-Z:])(\[[0-9a-zA-Z:]+\]|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![0-9a-zA-Z:])"
)
_TIMESTAMP_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}$")
_SHA256_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")


@dataclass(frozen=True)
class ExtractedIoc:
    """Single normalized IOC extracted offline from text or attachment audits."""

    ioc_type: IocType
    value_norm: str
    raw_value: str
    is_official: bool = False
    is_trusted_context: bool = False
    ip_scope: str | None = None
    ip_version: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_type": self.ioc_type.value,
            "value_norm": self.value_norm,
            "raw_value": self.raw_value,
            "is_official": self.is_official,
            "is_trusted_context": self.is_trusted_context,
            "ip_scope": self.ip_scope,
            "ip_version": self.ip_version,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class SuspiciousFormatFinding:
    """Obfuscated (hex/decimal/octal) or invalid/ambiguous IP/URL format kept separate from valid IOCs."""

    category: str
    raw_value: str
    reason_tr: str

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "raw_value": self.raw_value,
            "reason_tr": self.reason_tr,
        }


@dataclass(frozen=True)
class IocExtractionResult:
    """Complete offline IOC extraction output with strict separation of valid IOCs vs suspicious formats."""

    urls: tuple[ExtractedIoc, ...]
    domains: tuple[ExtractedIoc, ...]
    ips: tuple[ExtractedIoc, ...]
    sha256s: tuple[ExtractedIoc, ...]
    suspicious_formats: tuple[SuspiciousFormatFinding, ...]
    url_analysis: UrlAnalysisResult

    @property
    def all_iocs(self) -> tuple[ExtractedIoc, ...]:
        return self.urls + self.domains + self.ips + self.sha256s

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "urls": [i.value_norm for i in self.urls],
            "domains": [i.value_norm for i in self.domains],
            "ips": [
                {"value": i.value_norm, "version": i.ip_version, "scope": i.ip_scope}
                for i in self.ips
            ],
            "sha256": [i.value_norm for i in self.sha256s],
            "suspicious_formats": [s.to_dict() for s in self.suspicious_formats],
            "counts": {
                "urls": len(self.urls),
                "domains": len(self.domains),
                "ips": len(self.ips),
                "sha256": len(self.sha256s),
                "suspicious_formats": len(self.suspicious_formats),
            },
        }


@dataclass(frozen=True)
class IocCorrelationReport:
    """Result of persisting extracted IOCs into SQLite and checking recurring observations."""

    extraction: IocExtractionResult
    persisted: tuple[IndicatorRecord, ...]
    recurring: tuple[IndicatorRecord, ...]
    skipped_trusted_count: int = 0


class IocEngine:
    """Extracts canonical offline IOCs and correlates recurring observations via IocRepository."""

    def __init__(self, url_analyzer: UrlAnalyzer | None = None):
        self.url_analyzer = url_analyzer or UrlAnalyzer()

    def extract(
        self,
        text: str,
        *,
        url_analysis: UrlAnalysisResult | None = None,
    ) -> IocExtractionResult:
        """Extract canonical URL, domain, IP, and SHA-256 IOCs offline without any network access."""
        bounded = (text or "")[:MAX_IOC_INPUT_CHARS]
        body_text, attachment_findings, _, _, _ = parse_attachment_audits(bounded)
        analysis = url_analysis if url_analysis is not None else self.url_analyzer.analyze_text(body_text)

        url_map: dict[str, ExtractedIoc] = {}
        domain_map: dict[str, ExtractedIoc] = {}
        ip_map: dict[str, ExtractedIoc] = {}
        sha_map: dict[str, ExtractedIoc] = {}
        suspicious_map: dict[tuple[str, str], SuspiciousFormatFinding] = {}

        def _add_suspicious(category: str, raw_value: str, reason: str) -> None:
            key = (category, raw_value.strip().lower())
            if key not in suspicious_map and len(suspicious_map) < MAX_IOCS_PER_TYPE:
                suspicious_map[key] = SuspiciousFormatFinding(
                    category=category,
                    raw_value=raw_value.strip()[:160],
                    reason_tr=reason,
                )

        def _record_ip_classification(ip_info: IpClassification, raw_source: str, source_tag: str) -> None:
            if ip_info.is_valid_standard_ip and ip_info.canonical_ip:
                if ip_info.canonical_ip not in ip_map and len(ip_map) < MAX_IOCS_PER_TYPE:
                    ip_map[ip_info.canonical_ip] = ExtractedIoc(
                        ioc_type=IocType.IP,
                        value_norm=ip_info.canonical_ip,
                        raw_value=raw_source[:120],
                        ip_scope=ip_info.scope,
                        ip_version=ip_info.ip_version,
                        metadata={"source": source_tag, "scope": ip_info.scope, "ip_version": ip_info.ip_version},
                    )
            elif ip_info.is_obfuscated_ip:
                _add_suspicious("obfuscated_ip", raw_source, ip_info.suspicious_reason)
            elif ip_info.is_invalid_ip:
                _add_suspicious("invalid_ip", raw_source, ip_info.suspicious_reason)

        # 1. URLs, Domains, and URL-hosted IPs from UrlAnalyzer
        for finding in analysis.findings:
            if finding.ip_info.is_ip_like:
                _record_ip_classification(finding.ip_info, finding.ip_info.raw_host, "url")
            else:
                norm_domain, valid_domain = UrlAnalyzer.normalize_domain(finding.ascii_host)
                if valid_domain and norm_domain not in domain_map and len(domain_map) < MAX_IOCS_PER_TYPE:
                    domain_map[norm_domain] = ExtractedIoc(
                        ioc_type=IocType.DOMAIN,
                        value_norm=norm_domain,
                        raw_value=finding.host[:160],
                        is_official=finding.is_official,
                        is_trusted_context=finding.is_trusted_context,
                        metadata={
                            "source": "url",
                            "is_official": finding.is_official,
                            "is_trusted_context": finding.is_trusted_context,
                            "lookalike_target": finding.lookalike_target,
                            "is_suspicious_tld": finding.is_suspicious_tld,
                            "is_shortener": finding.is_shortener,
                            "is_punycode": finding.is_punycode,
                            "has_userinfo": finding.has_userinfo,
                        },
                    )

            if finding.canonical_url and finding.canonical_url not in url_map and len(url_map) < MAX_IOCS_PER_TYPE:
                url_map[finding.canonical_url] = ExtractedIoc(
                    ioc_type=IocType.URL,
                    value_norm=finding.canonical_url,
                    raw_value=finding.raw[:240],
                    is_official=finding.is_official,
                    is_trusted_context=finding.is_trusted_context,
                    metadata={
                        "host": finding.ascii_host,
                        "has_userinfo": finding.has_userinfo,
                        "is_deceptive": finding.is_deceptive,
                        "lookalike_target": finding.lookalike_target,
                        "is_shortener": finding.is_shortener,
                    },
                )

        # 2. Standalone IPv4 / obfuscated / invalid quad literals in normalized text
        norm_text = analysis.normalized_text
        for match in _STANDALONE_IPV4_RE.finditer(norm_text):
            token = match.group(1)
            prefix_slice = norm_text[max(0, match.start() - 32) : match.start()]
            if _VERSION_PREFIX_RE.search(prefix_slice):
                continue
            ip_info = classify_ip_host(token)
            if ip_info.is_ip_like:
                _record_ip_classification(ip_info, token, "text")

        # 3. Standalone IPv6 literals (skipping HH:MM:SS timestamps)
        for match in _STANDALONE_IPV6_RE.finditer(norm_text):
            token = match.group(1)
            stripped = token[1:-1] if (token.startswith("[") and token.endswith("]")) else token
            if _TIMESTAMP_RE.fullmatch(stripped):
                continue
            if stripped.count(":") < 2:
                continue
            # Ignore bare "::" punctuation unless explicitly bracketed as [::]
            if stripped == "::" and not (token.startswith("[") and token.endswith("]")):
                continue
            # Ignore generic colon-separated non-IPv6 text unless bracketed or valid IPv6
            ip_info = classify_ip_host(token)
            if ip_info.is_valid_standard_ip:
                _record_ip_classification(ip_info, token, "text")
            elif token.startswith("[") and token.endswith("]"):
                _record_ip_classification(ip_info, token, "text")

        # 4. SHA-256 digests from attachment audits and explicit 64-hex tokens
        for att in attachment_findings:
            digest = str(att.get("sha256", "")).strip().lower()
            if len(digest) == 64 and digest not in sha_map and len(sha_map) < MAX_IOCS_PER_TYPE:
                sha_map[digest] = ExtractedIoc(
                    ioc_type=IocType.SHA256,
                    value_norm=digest,
                    raw_value=digest,
                    metadata={
                        "source": "attachment",
                        "filename": att.get("filename", ""),
                        "dangerous": bool(att.get("dangerous", False)),
                        "double_extension": bool(att.get("double_extension", False)),
                    },
                )

        for match in _SHA256_RE.finditer(body_text):
            digest = match.group(1).lower()
            if digest not in sha_map and len(sha_map) < MAX_IOCS_PER_TYPE:
                sha_map[digest] = ExtractedIoc(
                    ioc_type=IocType.SHA256,
                    value_norm=digest,
                    raw_value=match.group(1),
                    metadata={"source": "text"},
                )

        return IocExtractionResult(
            urls=tuple(url_map.values()),
            domains=tuple(domain_map.values()),
            ips=tuple(ip_map.values()),
            sha256s=tuple(sha_map.values()),
            suspicious_formats=tuple(suspicious_map.values()),
            url_analysis=analysis,
        )

    def record_and_correlate(
        self,
        *,
        ioc_repo: IocRepository,
        analysis_id: str,
        risk_level: RiskLevel,
        text: str | None = None,
        extraction: IocExtractionResult | None = None,
        incident_id: str | None = None,
        include_trusted_official: bool = False,
    ) -> IocCorrelationReport:
        """Persist extracted valid IOCs into SQLite and identify recurring cross-analysis IOCs.

        Clean official domains (`is_trusted_context=True`) are skipped by default so benign brand
        references in mixed emails are never falsely elevated to HIGH/CRITICAL indicators.
        """
        if extraction is None:
            extraction = self.extract(text or "")

        persisted: list[IndicatorRecord] = []
        recurring: list[IndicatorRecord] = []
        skipped_trusted = 0

        for ioc in extraction.all_iocs:
            if ioc.is_trusted_context and not include_trusted_official:
                skipped_trusted += 1
                continue
            effective_risk = RiskLevel.SAFE if ioc.is_trusted_context else risk_level
            record = ioc_repo.record_observation(
                ioc_type=ioc.ioc_type,
                value_norm=ioc.value_norm,
                analysis_id=analysis_id,
                risk_level=effective_risk,
                incident_id=incident_id,
                context=ioc.metadata,
            )
            persisted.append(record)
            if record.seen_count >= 2:
                recurring.append(record)

        return IocCorrelationReport(
            extraction=extraction,
            persisted=tuple(persisted),
            recurring=tuple(recurring),
            skipped_trusted_count=skipped_trusted,
        )


__all__ = [
    "MAX_IOC_INPUT_CHARS",
    "MAX_IOCS_PER_TYPE",
    "ExtractedIoc",
    "SuspiciousFormatFinding",
    "IocExtractionResult",
    "IocCorrelationReport",
    "IocEngine",
]
