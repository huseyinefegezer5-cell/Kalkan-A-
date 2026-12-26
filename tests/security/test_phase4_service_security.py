"""PHASE 4 security tests: IOC correlation non-proof invariant, LLM floor lock, CSV safety, zero OS side effects, SQLi."""
from __future__ import annotations

import ast
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from kalkan_ai.core.schemas import RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.services import AnalysisService, ReportingService


class Phase4ServiceSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase4_sec.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.email_repo = EmailRepository(self.db)

    def tearDown(self):
        self._tmp.cleanup()

    def test_recurring_ioc_correlation_alone_never_elevates_safe_message_to_threat(self):
        svc = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        m1 = "Haftalık blog yazısı: https://example-neutral-2026.com/yazi-1"
        m2 = "Yeni duyuru metni: https://example-neutral-2026.com/yazi-2"
        out1 = svc.analyze_message(m1, use_llm=False)
        out2 = svc.analyze_message(m2, use_llm=False)

        self.assertEqual(out1.analysis.risk_level, RiskLevel.SAFE)
        self.assertEqual(out2.analysis.risk_level, RiskLevel.SAFE)
        self.assertEqual(out2.analysis.risk_score, 5)
        self.assertIsNone(out2.incident_decision)
        self.assertIsNotNone(out2.correlation)
        self.assertFalse(out2.correlation.standalone_proof)
        self.assertTrue(any(r["value_norm"] == "example-neutral-2026.com" for r in out2.correlation.recurring_iocs))

    def test_llm_cannot_downgrade_deterministic_risk_floor_in_live_analysis_service(self):
        mock_llm = Mock()
        mock_llm.chat_json.return_value = {
            "durum": "GUVENLI",
            "risk_skoru": 0,
            "saldiri_kategorisi": "Yok",
            "tespit_edilen_taktikler": [],
            "teknik_analiz": "Tamamen güvenli görünüyor.",
            "onerilen_aksiyon": "İşlem gerekmez.",
        }
        svc = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
            llm_client=mock_llm,
        )
        spoofed = (
            "From: destek@kurum.com\n"
            "Reply-To: saldirgan@sahte-alan.net\n"
            "Authentication-Results: mx.local; spf=fail\n"
            "Subject: Hesap bilgisi\n\nMerhaba."
        )
        outcome = svc.analyze_message(spoofed, use_llm=True)
        self.assertTrue(outcome.result["llm_downgrade_blocked"])
        self.assertGreaterEqual(outcome.analysis.risk_score, 50)
        self.assertNotEqual(outcome.analysis.risk_level, RiskLevel.SAFE)
        self.assertEqual(outcome.result["durum"], "SUPHELI")
        self.assertIsNotNone(outcome.incident_decision)

    def test_reporting_csv_export_neutralizes_formula_injection_payloads(self):
        a = self.analysis_repo.create(
            source_type="manual",
            source_label="=CMD|' /C calc'!A0",
            raw_text_for_hash="@SUM(A1:A2) normal metin",
            risk_score=75,
        )
        self.incident_repo.create(
            source="+2+3",
            risk_score=75,
            summary="-10+20",
            analysis_id=a.id,
            analyst_notes="=HYPERLINK(\"http://evil.xyz\")",
        )
        rep = ReportingService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        analyses_csv = rep.export_analyses_csv()
        incidents_csv = rep.export_incidents_csv()
        self.assertIn("'=CMD|", analyses_csv)
        self.assertIn("'@SUM(A1:A2)", analyses_csv)
        self.assertIn("'+2+3", incidents_csv)
        self.assertIn("'-10+20", incidents_csv)
        self.assertIn("'=HYPERLINK", incidents_csv)

    def test_incidents_and_services_have_zero_os_blocking_or_network_imports_and_no_schema_ddl(self):
        root = Path(__file__).resolve().parents[2]
        forbidden_imports = {"subprocess", "winreg", "ctypes", "shutil", "socket", "requests", "webbrowser", "http"}
        checked_paths = (
            list((root / "kalkan_ai" / "incidents").glob("*.py"))
            + list((root / "kalkan_ai" / "services").glob("*.py"))
        )
        self.assertGreaterEqual(len(checked_paths), 6)
        for path in checked_paths:
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_imports, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports, str(path))
            upper_src = src.upper()
            for ddl in ("CREATE TABLE", "ALTER TABLE", "DROP TABLE", "EXECUTESCRIPT"):
                self.assertNotIn(ddl, upper_src, str(path))

        inc_repo_src = (root / "kalkan_ai/database/repositories/incident_repo.py").read_text(encoding="utf-8").upper()
        for ddl in ("CREATE TABLE", "ALTER TABLE", "DROP TABLE", "EXECUTESCRIPT"):
            self.assertNotIn(ddl, inc_repo_src)

    def test_incident_repo_sqli_resistance_and_transaction_rollback_safety(self):
        sqli = "'; DROP TABLE incidents; --"
        self.assertIsNone(self.incident_repo.find_open_by_content_sha256(sqli))
        self.assertEqual(self.incident_repo.find_by_content_sha256(sqli), [])
        self.assertEqual(self.incident_repo.find_by_indicator_ids([1, 2], exclude_incident_id=sqli), [])

        # Confirm schema untouched and rollback leaves DB intact on failure
        with self.db.connection() as conn:
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()]
        self.assertEqual(
            cols,
            [
                "id", "created_at", "updated_at", "analysis_id", "source", "risk_level",
                "risk_score", "status", "summary", "analyst_notes", "related_ids_json", "legacy_alert_id",
                "case_status", "case_priority", "case_tags", "case_updated_at",
            ],
        )

        # Verify m008 case management filters resist SQL injection
        with self.assertRaises(ValueError):
            self.incident_repo.filter_incidents(case_status=sqli)
        with self.assertRaises(ValueError):
            self.incident_repo.filter_incidents(case_priority=sqli)
        self.assertEqual(self.incident_repo.filter_incidents(tag=sqli), [])

        with self.assertRaises(sqlite3.OperationalError):
            with self.db.connection() as conn:
                conn.execute(
                    "INSERT INTO incidents (id, created_at, updated_at, source, risk_level, risk_score, status, summary, analyst_notes, related_ids_json) "
                    "VALUES ('INC-ROLLBACK', '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z', 'S', 'HIGH', 70, 'NEW', 'X', '', '[]')"
                )
                conn.execute("SELECT * FROM nonexistent_table_trigger_rollback")
        self.assertIsNone(self.incident_repo.get("INC-ROLLBACK"))


if __name__ == "__main__":
    unittest.main()
