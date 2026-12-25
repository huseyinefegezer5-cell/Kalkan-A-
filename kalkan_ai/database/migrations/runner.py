"""Explicit-transaction, checksum-verified, idempotent SQLite migration runner.

IMPORTANT: Never uses sqlite3.Connection.executescript() because executescript()
issues an implicit COMMIT before execution and breaks explicit transaction safety.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.database.connection import BackupReport, DatabaseManager


@dataclass(frozen=True)
class Migration:
    """Single versioned migration with deterministic SHA-256 checksum."""

    version: int
    name: str
    checksum: str
    apply: Callable[[sqlite3.Connection], dict[str, Any] | None]


@dataclass
class MigrationReport:
    """Audit report produced by a migration run."""

    backup: BackupReport | None = None
    applied_versions: list[int] = field(default_factory=list)
    skipped_versions: list[int] = field(default_factory=list)
    details: dict[int, dict[str, Any]] = field(default_factory=dict)


class MigrationRunner:
    """Executes SQLite migrations inside explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK blocks."""

    def __init__(self, db: DatabaseManager, migrations: Sequence[Migration] | None = None):
        self.db = db
        if migrations is None:
            from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS

            migrations = DEFAULT_MIGRATIONS
        self.migrations = sorted(migrations, key=lambda m: m.version)
        versions = [m.version for m in self.migrations]
        if len(versions) != len(set(versions)):
            raise DatabaseMigrationError(f"Yinelenen migration sürüm numarası tespit edildi: {versions}")

    @staticmethod
    def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL,
                checksum TEXT NOT NULL
            )"""
        )

    @staticmethod
    def _load_applied(conn: sqlite3.Connection) -> dict[int, dict[str, str]]:
        rows = conn.execute(
            "SELECT version, name, applied_at, checksum FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        return {
            int(row["version"]): {
                "name": str(row["name"]),
                "applied_at": str(row["applied_at"]),
                "checksum": str(row["checksum"]),
            }
            for row in rows
        }

    def get_applied_versions(self) -> dict[int, dict[str, str]]:
        """Inspect applied migrations without modifying the database."""
        conn = self.db.open_connection(manual_transactions=True)
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
            ).fetchone()
            if not exists:
                return {}
            return self._load_applied(conn)
        finally:
            conn.close()

    def migrate(
        self,
        *,
        create_backup: bool = True,
        backup_path: str | Path | None = None,
    ) -> MigrationReport:
        """Apply all pending migrations with pre-migration backup, checksum validation, and rollback."""
        report = MigrationReport()
        db_existed_before = self.db.db_path.exists() and self.db.db_path.stat().st_size > 0

        # Step 1: Inspect already-applied versions & validate checksums BEFORE touching anything.
        applied_before = self.get_applied_versions() if db_existed_before else {}
        pending: list[Migration] = []
        for migration in self.migrations:
            existing = applied_before.get(migration.version)
            if existing is not None:
                if existing["checksum"] != migration.checksum:
                    raise DatabaseMigrationError(
                        f"Migration v{migration.version} ({migration.name}) checksum uyuşmazlığı: "
                        f"kayıtlı={existing['checksum'][:12]}…, beklenen={migration.checksum[:12]}…"
                    )
                report.skipped_versions.append(migration.version)
            else:
                pending.append(migration)

        if not pending:
            return report

        # Step 2: Take verified SQLite Online Backup BEFORE applying any pending migration to an existing DB.
        if create_backup and db_existed_before:
            report.backup = self.db.create_verified_backup(backup_path=backup_path)

        # Step 3: Open manual-transaction connection (isolation_level=None) and run each migration atomically.
        conn = self.db.open_connection(manual_transactions=True)
        try:
            self._ensure_migrations_table(conn)
            for migration in pending:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    # Re-verify inside lock to guarantee strict idempotency under concurrency.
                    locked_row = conn.execute(
                        "SELECT checksum FROM schema_migrations WHERE version = ?",
                        (migration.version,),
                    ).fetchone()
                    if locked_row is not None:
                        if str(locked_row["checksum"]) != migration.checksum:
                            raise DatabaseMigrationError(
                                f"Migration v{migration.version} kilit altında checksum uyuşmazlığı."
                            )
                        conn.execute("COMMIT")
                        report.skipped_versions.append(migration.version)
                        continue

                    detail = migration.apply(conn) or {}
                    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (?, ?, ?, ?)",
                        (migration.version, migration.name, now, migration.checksum),
                    )
                    conn.execute("COMMIT")
                    report.applied_versions.append(migration.version)
                    report.details[migration.version] = detail
                except Exception as exc:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    if isinstance(exc, DatabaseMigrationError):
                        raise
                    raise DatabaseMigrationError(
                        f"Migration v{migration.version} ({migration.name}) başarısız oldu ve geri alındı: {exc}"
                    ) from exc
        finally:
            conn.close()

        return report
