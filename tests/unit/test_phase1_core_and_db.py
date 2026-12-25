"""PHASE 1 unit tests: core config/schemas, SQLite Online Backup API, transactional migrations, repositories."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.core import (
    AppConfig,
    BackupVerificationError,
    CveRecord,
    DatabaseMigrationError,
    IncidentStatus,
    InventoryItem,
    IocType,
    LegacyStatus,
    RiskLevel,
    resolve_asset_path,
    risk_level_to_legacy_status,
    score_to_risk_level,
)
from kalkan_ai.database import DatabaseManager, Migration, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    EmailRepository,
    IncidentRepository,
    InventoryRepository,
    IocRepository,
    SettingsRepository,
)


def _create_legacy_v1_db(db_path: Path, *, enable_wal: bool = True) -> None:
    """Create an isolated legacy v1 Kalkan AI SQLite database matching desktop_app.py schema."""
    conn = sqlite3.connect(str(db_path))
    if enable_wal:
        conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("""CREATE TABLE analysis_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        module TEXT NOT NULL,
        summary TEXT NOT NULL,
        status TEXT NOT NULL,
        result_json TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE message_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL,
        summary TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'Yeni',
        result_json TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE allowlist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
    )""")
    conn.execute(
        "INSERT INTO analysis_logs (created_at, module, summary, status, result_json) VALUES (?, ?, ?, ?, ?)",
        (
            "2026-12-20T10:00:00+03:00",
            "Oltalama",
            "HGS borcunuz var https://hgs-borc.xyz/odeme TR330006100519786457841326",
            "TEHLIKELI",
            json.dumps({"durum": "TEHLIKELI", "risk_skoru": 85, "saldiri_kategorisi": "Smishing"}),
        ),
    )
    conn.execute(
        "INSERT INTO analysis_logs (created_at, module, summary, status, result_json) VALUES (?, ?, ?, ?, ?)",
        (
            "2026-12-21T11:30:00+03:00",
            "Oltalama",
            "Haftalık toplantı yarın saat 10.00'da",
            "GUVENLI",
            json.dumps({"durum": "GUVENLI", "risk_skoru": 0}),
        ),
    )
    conn.execute(
        "INSERT INTO message_alerts (created_at, severity, source, summary, state, result_json) VALUES (?, ?, ?, ?, ?, ?)",
        (
            "2026-12-20T10:00:05+03:00",
            "Kritik",
            "Manuel mesaj",
            "HGS borcunuz var",
            "Yeni",
            json.dumps({"durum": "TEHLIKELI", "risk_skoru": 85}),
        ),
    )
    conn.execute(
        "INSERT INTO message_alerts (created_at, severity, source, summary, state, result_json) VALUES (?, ?, ?, ?, ?, ?)",
        (
            "2026-12-21T12:00:00+03:00",
            "İncele",
            "IMAP:INBOX",
            "Bülten maili",
            "Güvenli",
            json.dumps({"durum": "SUPHELI", "risk_skoru": 35}),
        ),
    )
    conn.execute(
        "INSERT INTO allowlist (entry, created_at) VALUES (?, ?)",
        ("guvenli@kurum.com.tr", "2026-12-19T09:00:00+03:00"),
    )
    conn.execute(
        "INSERT INTO allowlist (entry, created_at) VALUES (?, ?)",
        ("python.org", "2026-12-19T09:05:00+03:00"),
    )
    conn.commit()
    conn.close()


class Phase1CoreAndDatabaseTests(unittest.TestCase):
    def test_five_level_risk_and_legacy_mapping(self):
        self.assertEqual(score_to_risk_level(0), RiskLevel.SAFE)
        self.assertEqual(score_to_risk_level(20), RiskLevel.LOW)
        self.assertEqual(score_to_risk_level(40), RiskLevel.MEDIUM)
        self.assertEqual(score_to_risk_level(65), RiskLevel.HIGH)
        self.assertEqual(score_to_risk_level(90), RiskLevel.CRITICAL)
        self.assertEqual(risk_level_to_legacy_status(RiskLevel.SAFE), LegacyStatus.GUVENLI)
        self.assertEqual(risk_level_to_legacy_status(RiskLevel.LOW), LegacyStatus.GUVENLI)
        self.assertEqual(risk_level_to_legacy_status(RiskLevel.MEDIUM), LegacyStatus.SUPHELI)
        self.assertEqual(risk_level_to_legacy_status(RiskLevel.HIGH), LegacyStatus.TEHLIKELI)
        self.assertEqual(risk_level_to_legacy_status(RiskLevel.CRITICAL), LegacyStatus.TEHLIKELI)

    def test_config_and_meipass_asset_resolution(self):
        with tempfile.TemporaryDirectory() as folder:
            fake_root = Path(folder)
            (fake_root / "assets").mkdir()
            logo = fake_root / "assets" / "kalkan-logo.ico"
            logo.write_bytes(b"ICO")
            with patch("kalkan_ai.core.config.sys._MEIPASS", str(fake_root), create=True):
                resolved = resolve_asset_path("kalkan-logo.ico")
            self.assertEqual(resolved, logo)
            cfg = AppConfig(data_dir=fake_root / "data")
            self.assertEqual(cfg.db_path, fake_root / "data" / "soc_logs.sqlite3")

    def test_wal_online_backup_verifies_sha256_size_integrity_and_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "soc_logs.sqlite3"
            _create_legacy_v1_db(db_path, enable_wal=True)
            # Keep an open WAL writer with an extra committed row so active WAL frames exist.
            wal_conn = sqlite3.connect(str(db_path))
            wal_conn.execute("PRAGMA journal_mode = WAL")
            wal_conn.execute(
                "INSERT INTO allowlist (entry, created_at) VALUES (?, ?)",
                ("wal-test.org", "2026-12-22T10:00:00Z"),
            )
            wal_conn.commit()
            try:
                db = DatabaseManager(db_path)
                backup_file = Path(folder) / "verified.bak"
                report = db.create_verified_backup(backup_path=backup_file)
                self.assertTrue(report.backup_path.exists())
                self.assertGreater(report.size_bytes, 0)
                self.assertEqual(len(report.sha256), 64)
                self.assertTrue(report.integrity_ok)
                self.assertEqual(report.table_counts["allowlist"], 3)
                self.assertEqual(report.table_counts["analysis_logs"], 2)
                self.assertEqual(report.table_counts["message_alerts"], 2)
                # Verify SHA-256 matches actual bytes on disk.
                actual_sha = hashlib.sha256(backup_file.read_bytes()).hexdigest()
                self.assertEqual(report.sha256, actual_sha)
            finally:
                wal_conn.close()

    def test_legacy_v1_migration_preserves_allowlist_and_matches_counts(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "soc_logs.sqlite3"
            _create_legacy_v1_db(db_path, enable_wal=True)
            db = DatabaseManager(db_path)
            runner = MigrationRunner(db, DEFAULT_MIGRATIONS)
            report = runner.migrate(create_backup=True)

            self.assertIsNotNone(report.backup)
            self.assertTrue(report.backup.integrity_ok)
            expected_versions = [m.version for m in DEFAULT_MIGRATIONS]
            self.assertEqual(report.applied_versions, expected_versions)
            self.assertEqual(report.skipped_versions, [])
            self.assertEqual(report.details[1]["allowlist_status"], "preserved")
            self.assertEqual(report.details[1]["preserved_rows"], 2)
            self.assertEqual(report.details[2]["legacy_analysis_logs"], 2)
            self.assertEqual(report.details[2]["imported_analyses"], 2)
            self.assertEqual(report.details[2]["legacy_message_alerts"], 2)
            self.assertEqual(report.details[2]["imported_incidents"], 2)
            self.assertEqual(report.details[2]["allowlist_preserved"], 2)

            # Re-running migration must be strictly idempotent (skip versions 1 and 2, no duplicate rows).
            second = runner.migrate(create_backup=True)
            self.assertEqual(second.applied_versions, [])
            self.assertEqual(second.skipped_versions, expected_versions)
            self.assertIsNone(second.backup)

            # Verify migrated records and preserved legacy tables.
            analyses = AnalysisRepository(db).list_recent()
            incidents = IncidentRepository(db).list_incidents()
            allowlist = EmailRepository(db).list_allowlist()
            self.assertEqual(len(analyses), 2)
            self.assertEqual(len(incidents), 2)
            self.assertEqual(len(allowlist), 2)
            self.assertEqual({item["entry"] for item in allowlist}, {"guvenli@kurum.com.tr", "python.org"})
            # Legacy v1 tables remain untouched for backward compatibility.
            with db.connection() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM analysis_logs").fetchone()[0], 2)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM message_alerts").fetchone()[0], 2)

    def test_failed_migration_rolls_back_and_recovers_cleanly_on_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "recover.sqlite3"
            db = DatabaseManager(db_path)
            should_fail = {"flag": True}

            def flaky_migration(conn: sqlite3.Connection) -> dict:
                # Write a table and row inside the explicit BEGIN IMMEDIATE transaction, then fail midway.
                conn.execute("CREATE TABLE IF NOT EXISTS custom_temp (id INTEGER PRIMARY KEY, val TEXT)")
                conn.execute("INSERT INTO custom_temp (val) VALUES (?)", ("partial_write",))
                if should_fail["flag"]:
                    raise RuntimeError("Simüle edilmiş elektrik kesintisi / yarım kalan migration")
                return {"status": "recovered"}

            m_flaky = Migration(
                version=99,
                name="m099_flaky_test",
                checksum=hashlib.sha256(b"m099_flaky_v1").hexdigest(),
                apply=flaky_migration,
            )
            migrations = list(DEFAULT_MIGRATIONS) + [m_flaky]
            runner = MigrationRunner(db, migrations)

            with self.assertRaises(DatabaseMigrationError):
                runner.migrate(create_backup=False)

            # Verify v1 and v2 committed, while v99 rolled back completely (no custom_temp table, no v99 row).
            expected_versions = [m.version for m in DEFAULT_MIGRATIONS]
            applied = runner.get_applied_versions()
            self.assertEqual(sorted(applied.keys()), expected_versions)
            with db.connection() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'custom_temp'"
                ).fetchone()
                self.assertIsNone(exists)

            # Now clear failure condition and restart migration safely.
            should_fail["flag"] = False
            retry_report = runner.migrate(create_backup=False)
            self.assertEqual(retry_report.skipped_versions, expected_versions)
            self.assertEqual(retry_report.applied_versions, [99])
            with db.connection() as conn:
                rows = conn.execute("SELECT val FROM custom_temp").fetchall()
                self.assertEqual([r[0] for r in rows], ["partial_write"])

    def test_checksum_mismatch_raises_migration_error(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "checksum.sqlite3"
            db = DatabaseManager(db_path)
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)

            tampered = Migration(
                version=1,
                name="m001_initial_v2_schema",
                checksum="0" * 64,
                apply=lambda _conn: {},
            )
            with self.assertRaisesRegex(DatabaseMigrationError, "checksum"):
                MigrationRunner(db, [tampered]).migrate(create_backup=False)

    def test_all_repositories_crud_operations(self):
        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "repos.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)

            a_repo = AnalysisRepository(db)
            i_repo = IncidentRepository(db)
            ioc_repo = IocRepository(db)
            cve_repo = CveRepository(db)
            inv_repo = InventoryRepository(db)
            email_repo = EmailRepository(db)
            set_repo = SettingsRepository(db)

            anl = a_repo.create(
                source_type="manual",
                source_label="SMS Test",
                raw_text_for_hash="Acil ödeme: https://sahte.xyz/pay",
                risk_score=85,
                analysis_method="rule_triage",
                findings={"flags": ["suspicious_tld"]},
            )
            self.assertEqual(a_repo.get(anl.id).risk_level, RiskLevel.CRITICAL)

            inc = i_repo.create(
                source="SMS Test",
                risk_score=85,
                summary="Acil ödeme tuzağı",
                analysis_id=anl.id,
            )
            self.assertTrue(i_repo.update_status(inc.id, IncidentStatus.INVESTIGATING, "İnceleniyor"))
            self.assertEqual(i_repo.get(inc.id).status, IncidentStatus.INVESTIGATING)

            ioc_repo.record_observation(
                ioc_type=IocType.DOMAIN,
                value_norm="SAHTE.XYZ",
                analysis_id=anl.id,
                incident_id=inc.id,
                risk_level=RiskLevel.CRITICAL,
            )
            ioc2 = ioc_repo.record_observation(
                ioc_type=IocType.DOMAIN,
                value_norm="sahte.xyz",
                analysis_id=anl.id,
                incident_id=inc.id,
                risk_level=RiskLevel.HIGH,
            )
            self.assertEqual(ioc2.seen_count, 2)
            self.assertEqual(ioc2.max_risk_level, RiskLevel.CRITICAL)
            self.assertEqual(len(ioc_repo.find_recurring(min_seen=2)), 1)

            cve_repo.upsert(CveRecord(cve_id="CVE-2026-9999", cvss_score=9.8, kev_listed=True, description="Critical RCE"))
            self.assertTrue(cve_repo.get("CVE-2026-9999").kev_listed)
            self.assertEqual(len(cve_repo.search_cached("RCE")), 1)

            inv_repo.save_snapshot([
                InventoryItem(snapshot_id="snap-1", captured_at="2026-12-23T10:00:00Z", software_name="Python", version="3.15.0")
            ])
            self.assertEqual(len(inv_repo.get_latest_snapshot()), 1)

            added, norm = email_repo.add_allowlist_entry("Test@Kurum.COM.TR")
            self.assertTrue(added)
            self.assertEqual(norm, "test@kurum.com.tr")
            self.assertTrue(email_repo.record_email_scan(folder="INBOX", uid_key="INBOX:42", sender_domain="kurum.com.tr", subject="Bilgi"))
            self.assertIn("INBOX:42", email_repo.get_scanned_uid_keys())

            set_repo.set("retention_days", 60)
            self.assertEqual(set_repo.get("retention_days"), 60)

    def test_backup_raises_on_missing_database(self):
        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "missing.sqlite3")
            with self.assertRaises(BackupVerificationError):
                db.create_verified_backup()

    def test_legacy_allowlist_missing_created_at_migrates_without_collision_or_loss(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "old_allowlist.sqlite3"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE allowlist (id INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT NOT NULL UNIQUE)")
            conn.execute("INSERT INTO allowlist (entry) VALUES (?)", ("legacy-domain.com.tr",))
            conn.commit()
            conn.close()

            db = DatabaseManager(db_path)
            report = MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=True)
            self.assertEqual(report.details[1]["allowlist_status"], "preserved")
            self.assertEqual(report.details[1]["preserved_rows"], 1)
            entries = EmailRepository(db).list_allowlist()
            self.assertEqual([e["entry"] for e in entries], ["legacy-domain.com.tr"])


if __name__ == "__main__":
    unittest.main()
