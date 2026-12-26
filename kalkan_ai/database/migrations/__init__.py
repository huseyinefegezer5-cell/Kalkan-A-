"""Versioned, checksum-verified, transactional SQLite migrations."""
from __future__ import annotations

from kalkan_ai.database.migrations.m001_initial_v2 import MIGRATION_001
from kalkan_ai.database.migrations.m002_legacy_import import MIGRATION_002
from kalkan_ai.database.migrations.m003_evidence_associations import MIGRATION_003
from kalkan_ai.database.migrations.m004_association_provenance import MIGRATION_004
from kalkan_ai.database.migrations.m005_incident_workflows import MIGRATION_005
from kalkan_ai.database.migrations.m006_threat_intelligence import MIGRATION_006
from kalkan_ai.database.migrations.m007_mitre_playbooks import MIGRATION_007
from kalkan_ai.database.migrations.m008_case_management import MIGRATION_008
from kalkan_ai.database.migrations.m009_local_rag_fts5 import MIGRATION_009
from kalkan_ai.database.migrations.m010_ioc_watchlist import MIGRATION_010
from kalkan_ai.database.migrations.runner import Migration, MigrationReport, MigrationRunner

DEFAULT_MIGRATIONS: tuple[Migration, ...] = (
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
    MIGRATION_005,
    MIGRATION_006,
    MIGRATION_007,
    MIGRATION_008,
    MIGRATION_009,
    MIGRATION_010,
)

__all__ = [
    "DEFAULT_MIGRATIONS",
    "MIGRATION_001",
    "MIGRATION_002",
    "MIGRATION_003",
    "MIGRATION_004",
    "MIGRATION_005",
    "MIGRATION_006",
    "MIGRATION_007",
    "MIGRATION_008",
    "MIGRATION_009",
    "MIGRATION_010",
    "Migration",
    "MigrationReport",
    "MigrationRunner",
]
