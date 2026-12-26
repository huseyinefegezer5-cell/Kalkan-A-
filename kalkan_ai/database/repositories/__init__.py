"""SQLite repository layer providing parameterized CRUD and data retention operations."""
from __future__ import annotations

from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.email_repo import EmailRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.inventory_repo import InventoryRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.rag_repo import RagRepository
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.database.repositories.watchlist_repo import WatchlistRepository

__all__ = [
    "AnalysisRepository",
    "IncidentRepository",
    "IocRepository",
    "CveRepository",
    "InventoryRepository",
    "EmailRepository",
    "RagRepository",
    "SettingsRepository",
    "ThreatIntelRepository",
    "WatchlistRepository",
]
