"""SOC Incident Management and Correlation package."""
from __future__ import annotations

from kalkan_ai.incidents.correlation_engine import CorrelationEngine, CorrelationSummary
from kalkan_ai.incidents.incident_manager import (
    ALLOWED_INCIDENT_TRANSITIONS,
    IncidentDecision,
    IncidentManager,
)

__all__ = [
    "ALLOWED_INCIDENT_TRANSITIONS",
    "CorrelationEngine",
    "CorrelationSummary",
    "IncidentDecision",
    "IncidentManager",
]
