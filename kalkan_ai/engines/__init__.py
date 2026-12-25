"""Deterministic security detection engines for Kalkan AI."""
from __future__ import annotations

from kalkan_ai.engines.attachment_analyzer import (
    DANGEROUS_ATTACHMENT_EXTENSIONS,
    DANGEROUS_ATTACHMENT_MIMES,
    DECOY_ATTACHMENT_EXTENSIONS,
    audit_mime_attachment,
    parse_attachment_audits,
)
from kalkan_ai.engines.file_static_analyzer import (
    EmlAttachmentAudit,
    EmlStaticSummary,
    ExtractedFileIoc,
    FileStaticAnalysisReport,
    FileStaticAnalyzer,
    HIGH_ENTROPY_THRESHOLD,
    LocalIntelMatch,
    MAX_FILE_SIZE_BYTES,
    compute_shannon_entropy,
    detect_double_extension,
    detect_extension_mismatch,
    detect_magic_type,
)
from kalkan_ai.engines.homograph_detector import (
    BrandSimilarity,
    ConfusableChar,
    HomographDetector,
    HomographReport,
    analyze_homograph,
)
from kalkan_ai.engines.incident_graph import (
    GraphData,
    GraphEdge,
    GraphNode,
    IncidentGraphBuilder,
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
)
from kalkan_ai.engines.ioc_engine import (
    ExtractedIoc,
    IocCorrelationReport,
    IocEngine,
    IocExtractionResult,
    SuspiciousFormatFinding,
)
from kalkan_ai.engines.local_rule_engine import (
    LocalRuleEngine,
    MAX_RULE_SCAN_BYTES,
    RuleMatch,
    RuleScanResult,
    StaticRule,
)
from kalkan_ai.engines.mitre_mapper import (
    MitreMatch,
    MitrePlaybookMapper,
    MitreTechnique,
    PlaybookStep,
)
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.engines.prompt_injection import analyze_prompt_injection, escape_untrusted_tags
from kalkan_ai.engines.risk_scoring import RiskScoringEngine
from kalkan_ai.engines.url_analyzer import (
    BrandSpec,
    IpClassification,
    UrlAnalysisResult,
    UrlAnalyzer,
    UrlFinding,
    classify_ip_host,
)

__all__ = [
    "DANGEROUS_ATTACHMENT_EXTENSIONS",
    "DECOY_ATTACHMENT_EXTENSIONS",
    "DANGEROUS_ATTACHMENT_MIMES",
    "audit_mime_attachment",
    "parse_attachment_audits",
    "analyze_prompt_injection",
    "escape_untrusted_tags",
    "RiskScoringEngine",
    "PhishingEngine",
    "BrandSpec",
    "IpClassification",
    "UrlFinding",
    "UrlAnalysisResult",
    "UrlAnalyzer",
    "classify_ip_host",
    "BrandSimilarity",
    "ConfusableChar",
    "HomographDetector",
    "HomographReport",
    "analyze_homograph",
    "GraphData",
    "GraphEdge",
    "GraphNode",
    "IncidentGraphBuilder",
    "MAX_GRAPH_EDGES",
    "MAX_GRAPH_NODES",
    "LocalRuleEngine",
    "MAX_RULE_SCAN_BYTES",
    "RuleMatch",
    "RuleScanResult",
    "StaticRule",
    "MitreMatch",
    "MitrePlaybookMapper",
    "MitreTechnique",
    "PlaybookStep",
    "EmlAttachmentAudit",
    "EmlStaticSummary",
    "ExtractedFileIoc",
    "FileStaticAnalysisReport",
    "FileStaticAnalyzer",
    "HIGH_ENTROPY_THRESHOLD",
    "LocalIntelMatch",
    "MAX_FILE_SIZE_BYTES",
    "compute_shannon_entropy",
    "detect_double_extension",
    "detect_extension_mismatch",
    "detect_magic_type",
    "ExtractedIoc",
    "SuspiciousFormatFinding",
    "IocExtractionResult",
    "IocCorrelationReport",
    "IocEngine",
]
