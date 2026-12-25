"""Application service layer for unified analysis, reporting, and notifications."""
from __future__ import annotations

from kalkan_ai.services.analysis_service import (
    AnalysisOutcome,
    AnalysisService,
    detect_allowlist_bypass_signals,
    extract_sender_address,
    match_allowlist,
)
from kalkan_ai.services.demo_seed_service import DemoSeedService, DemoSeedSummary
from kalkan_ai.services.notification_service import NotificationPayload, NotificationService
from kalkan_ai.services.reporting_service import ReportingService
from kalkan_ai.services.timeline_correlator import (
    CorrelatedTimeline,
    TimelineCorrelator,
    TimelineEntry,
)

__all__ = [
    "AnalysisOutcome",
    "AnalysisService",
    "DemoSeedService",
    "DemoSeedSummary",
    "NotificationPayload",
    "NotificationService",
    "ReportingService",
    "CorrelatedTimeline",
    "TimelineCorrelator",
    "TimelineEntry",
    "detect_allowlist_bypass_signals",
    "extract_sender_address",
    "match_allowlist",
]
