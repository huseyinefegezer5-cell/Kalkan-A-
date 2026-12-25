"""Versioned, checksum-verified, transactional SQLite migrations."""
from __future__ import annotations

from kalkan_ai.database.migrations.m001_initial_v2 import MIGRATION_001
from kalkan_ai.database.migrations.m002_legacy_import import MIGRATION_002
from kalkan_ai.database.migrations.m003_evidence_associations import MIGRATION_003
from kalkan_ai.database.migrations.m004_association_provenance import MIGRATION_004
from kalkan_ai.database.migrations.m005_incident_workflows import MIGRATION_005
from kalkan_ai.database.migrations.m006_threat_intelligence import MIGRATION_006
from kalkan_ai.database.migrations.m007_mitre_playbooks import MIGRATION_007
from kalkan_ai.database.migrations.runner import Migration, MigrationReport, MigrationRunner

DEFAULT_MIGRATIONS: tuple[Migration, ...] = (
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
    MIGRATION_005,
    MIGRATION_006,
    MIGRATION_007,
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
    "Migration",
    "MigrationReport",
    "MigrationRunner",
]
