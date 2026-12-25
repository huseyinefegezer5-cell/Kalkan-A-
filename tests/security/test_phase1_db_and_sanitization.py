"""PHASE 1 security tests: no executescript/copy2, parameterized SQL, CSV injection, PII minimization, unified wipe."""
from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path

from kalkan_ai.core import (
    CveRecord,
    redact_credentials,
    redact_sensitive_preview,
    sanitize_csv_cell,
)
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    EmailRepository,
    IncidentRepository,
    SettingsRepository,
)


class Phase1SecurityTests(unittest.TestCase):
    def test_migration_runner_never_uses_executescript_and_backup_never_uses_copy2(self):
        root = Path(__file__).resolve().parents[2]
        runner_src = (root / "kalkan_ai" / "database" / "migrations" / "runner.py").read_text(encoding="utf-8")
        runner_ast = ast.parse(runner_src)
        called_attrs = {
            node.func.attr
            for node in ast.walk(runner_ast)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        self.assertNotIn("executescript", called_attrs)

        conn_src = (root / "kalkan_ai" / "database" / "connection.py").read_text(encoding="utf-8")
        conn_ast = ast.parse(conn_src)
        conn_attrs = {
            node.func.attr
            for node in ast.walk(conn_ast)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        self.assertIn("backup", conn_attrs)
        self.assertNotIn("copy2", conn_attrs)

    def test_csv_formula_injection_sanitization(self):
        for payload in ("=CMD|' /C calc'!A0", "+2+3", "-10", "@SUM(A1:A2)", "   =HYPERLINK()", "\t=1+1", "\r+1"):
            sanitized = sanitize_csv_cell(payload)
            self.assertTrue(sanitized.startswith("'"), f"Failed to neutralize CSV payload: {payload!r}")
        self.assertEqual(sanitize_csv_cell("Normal SOC log"), "Normal SOC log")

    def test_sensitive_body_pii_minimization_in_sqlite_logs(self):
        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "pii.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            repo = AnalysisRepository(db)

            secret_body = (
                "Merhaba ahmet.yilmaz@kurum.com.tr, telefon 0532 123 45 67, "
                "IBAN TR330006100519786457841326, TCKN 12345678901, "
                + ("normal icerik metni " * 20)
                + "TRAILING_FULL_BODY_SECRET_999"
            )
            record = repo.create(
                source_type="manual",
                source_label="test",
                raw_text_for_hash=secret_body,
                risk_score=45,
            )
            self.assertLessEqual(len(record.redacted_preview), 140)
            self.assertNotIn("TR330006100519786457841326", record.redacted_preview)
            self.assertNotIn("0532 123 45 67", record.redacted_preview)
            self.assertNotIn("12345678901", record.redacted_preview)
            self.assertNotIn("ahmet.yilmaz@", record.redacted_preview)
            self.assertNotIn("TRAILING_FULL_BODY_SECRET_999", record.redacted_preview)
            self.assertEqual(len(record.content_sha256), 64)

    def test_parameterized_sql_resists_injection_payloads(self):
        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "sqli.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)

            sqli = "'; DROP TABLE incidents; --"
            inc_repo = IncidentRepository(db)
            cve_repo = CveRepository(db)
            set_repo = SettingsRepository(db)

            inc = inc_repo.create(source=sqli, risk_score=60, summary=sqli)
            self.assertIsNotNone(inc_repo.get(inc.id))
            self.assertIsNone(inc_repo.get(sqli))

            cve_repo.upsert(CveRecord(cve_id="CVE-2026-0001", description="Normal"))
            self.assertEqual(cve_repo.search_cached(sqli), [])

            set_repo.set("test_key", sqli)
            self.assertEqual(set_repo.get("test_key"), sqli)

            # Confirm incidents table still exists and has the inserted row.
            self.assertEqual(len(inc_repo.list_incidents()), 1)

    def test_unified_retention_anonymization_and_delete_cover_analyses_incidents_and_legacy(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "privacy.sqlite3"
            # Seed legacy v1 tables + migrate to v2.
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE analysis_logs (id INTEGER PRIMARY KEY, created_at TEXT, module TEXT, summary TEXT, status TEXT, result_json TEXT)")
            conn.execute("CREATE TABLE message_alerts (id INTEGER PRIMARY KEY, created_at TEXT, severity TEXT, source TEXT, summary TEXT, state TEXT, result_json TEXT)")
            conn.execute("CREATE TABLE allowlist (id INTEGER PRIMARY KEY, entry TEXT UNIQUE, created_at TEXT)")
            conn.execute("INSERT INTO analysis_logs VALUES (1, '2020-01-01T00:00:00Z', 'Oltalama', 'Eski kayıt', 'TEHLIKELI', '{}')")
            conn.execute("INSERT INTO message_alerts VALUES (1, '2020-01-01T00:00:00Z', 'Kritik', 'IMAP', 'Eski uyarı', 'Yeni', '{}')")
            conn.execute("INSERT INTO allowlist VALUES (1, 'trusted.org', '2026-01-01T00:00:00Z')")
            conn.commit()
            conn.close()

            db = DatabaseManager(db_path)
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            a_repo = AnalysisRepository(db)
            i_repo = IncidentRepository(db)
            e_repo = EmailRepository(db)

            # Add fresh records too.
            fresh = a_repo.create(source_type="manual", source_label="Yeni", raw_text_for_hash="Yeni mesaj", risk_score=70)
            i_repo.create(source="Yeni", risk_score=70, summary="Yeni olay", analysis_id=fresh.id)

            # 1. Retention purge removes old records across BOTH v2 and legacy tables, preserving fresh + allowlist.
            purged = a_repo.purge_older_than(retention_days=90)
            self.assertEqual(purged["analyses"], 1)
            self.assertEqual(purged["incidents"], 1)
            self.assertEqual(purged["analysis_logs"], 1)
            self.assertEqual(purged["message_alerts"], 1)
            self.assertEqual(len(a_repo.list_recent()), 1)
            self.assertEqual(len(i_repo.list_incidents()), 1)
            self.assertEqual(len(e_repo.list_allowlist()), 1)

            # 2. Anonymization scrubs remaining previews/summaries.
            a_repo.anonymize_sensitive_fields()
            self.assertEqual(a_repo.list_recent()[0].redacted_preview, "[ANONYMIZED]")
            self.assertEqual(i_repo.list_incidents()[0].summary, "[ANONYMIZED]")

            # 3. Full operational delete clears analyses, incidents, and legacy tables while keeping allowlist.
            a_repo.delete_all_operational_data()
            self.assertEqual(len(a_repo.list_recent()), 0)
            self.assertEqual(len(i_repo.list_incidents()), 0)
            self.assertEqual(len(e_repo.list_allowlist()), 1)

    def test_credential_redaction_masks_secret(self):
        self.assertNotIn("my-secret-pw", redact_credentials("Auth failed for my-secret-pw", "my-secret-pw"))
        self.assertIn("[IBAN-MASKED]", redact_sensitive_preview("TR330006100519786457841326"))


if __name__ == "__main__":
    unittest.main()
