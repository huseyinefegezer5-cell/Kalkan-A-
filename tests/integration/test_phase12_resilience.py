"""PHASE 12 Wave 4 SQLite, concurrency, fault resilience, and async UI shutdown test suite.

Strictly uses isolated temporary SQLite databases and mocked services — NEVER touches live DB or network.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

import requests

from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.ai.soc_assistant import SocAssistant, SocReadOnlyToolbox
from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.core.schemas import CveRecord, IncidentStatus, RiskLevel
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.runner import MigrationRunner
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.email_repo import EmailRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.email.message_ingestion import MAX_MESSAGE_CHARS, extract_message
from kalkan_ai.engines.ioc_engine import IocEngine
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.intelligence.cisa_kev_client import CisaKevClient, KevFeedSnapshot
from kalkan_ai.intelligence.cve_analyzer import CveAnalyzer
from kalkan_ai.intelligence.nvd_client import NvdClient
from kalkan_ai.services.analysis_service import AnalysisService
from kalkan_ai.services.notification_service import NotificationService
from tests.qt_cleanup import cleanup_qt_widgets


class TestPhase12Wave4Resilience(unittest.TestCase):
    """SQLite atomicity, concurrency, corruption tolerance, extreme inputs, and UI shutdown."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "wave4_resilience.sqlite3"
        self.db = DatabaseManager(self.db_path)
        MigrationRunner(self.db).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.settings_repo = SettingsRepository(self.db)

    def tearDown(self) -> None:
        cleanup_qt_widgets()
        self._tmp.cleanup()

    # --- 1. Atomic rollback + zero post-rollback notifications ---
    def test_unit_of_work_rolls_back_all_tables_and_suppresses_notification_on_ioc_error(self) -> None:
        failing_ioc = Mock(spec=IocEngine)
        failing_ioc.record_and_correlate.side_effect = sqlite3.OperationalError("simulated disk full")
        notified: list = []
        notif_svc = NotificationService()
        notif_svc.register_listener(lambda payload: notified.append(payload))

        svc = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
            ioc_engine=failing_ioc,
            notification_service=notif_svc,
        )
        with self.assertRaises(sqlite3.OperationalError):
            svc.analyze_message(
                "ACİL! Hesabınız askıya alındı hemen doğrulayın: https://e-devlet-giris.xyz/odeme",
                use_llm=False,
            )

        self.assertEqual(self.analysis_repo.count_total(), 0)
        self.assertEqual(self.incident_repo.get_status_counts()["total"], 0)
        self.assertEqual(len(notified), 0)

    # --- 2. Concurrent multi-thread SQLite WAL read/write stress ---
    def test_concurrent_multithread_sqlite_reads_and_writes(self) -> None:
        errors: list[Exception] = []
        barrier = threading.Barrier(8)

        def writer(worker_id: int) -> None:
            try:
                barrier.wait(timeout=5)
                for idx in range(15):
                    self.analysis_repo.create(
                        source_type="concurrent_test",
                        source_label=f"worker-{worker_id}-{idx}",
                        raw_text_for_hash=f"mesaj-{worker_id}-{idx}",
                        risk_score=10 + (idx % 50),
                        analysis_method="deterministic",
                    )
            except Exception as exc:
                errors.append(exc)

        def reader() -> None:
            try:
                barrier.wait(timeout=5)
                for _ in range(25):
                    _ = self.analysis_repo.list_recent(limit=20)
                    _ = self.incident_repo.get_status_counts()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)] + [
            threading.Thread(target=reader) for _ in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [], f"Concurrent SQLite errors: {errors}")
        self.assertEqual(self.analysis_repo.count_total(), 60)
        with self.db.connection() as conn:
            check = conn.execute("PRAGMA integrity_check").fetchone()[0]
        self.assertEqual(str(check).lower(), "ok")

    # --- 3. Corrupted / malformed JSON columns in SQLite rows ---
    def test_corrupted_json_rows_in_sqlite_do_not_crash_repositories(self) -> None:
        rec = self.analysis_repo.create(
            source_type="manual",
            source_label="corrupt-test",
            raw_text_for_hash="sample",
            risk_score=70,
            risk_level=RiskLevel.HIGH,
        )
        inc = self.incident_repo.create(
            source="manual",
            risk_score=70,
            risk_level=RiskLevel.HIGH,
            summary="corrupt inc",
            analysis_id=rec.id,
        )
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2025-12345",
                published="2025-01-01",
                modified="2025-01-02",
                cvss_score=7.5,
                cvss_severity="HIGH",
                cvss_version="3.1",
                description="Test CVE",
            )
        )
        with self.db.connection() as conn:
            conn.execute("UPDATE analyses SET findings_json = '{broken json' WHERE id = ?", (rec.id,))
            conn.execute("UPDATE incidents SET related_ids_json = '[not valid' WHERE id = ?", (inc.id,))
            conn.execute(
                "UPDATE cve_records SET affected_cpes_json = '{bad', turkish_summary_json = 'nope' WHERE cve_id = ?",
                ("CVE-2025-12345",),
            )

        loaded_anl = self.analysis_repo.get(rec.id)
        loaded_inc = self.incident_repo.get(inc.id)
        loaded_cve = self.cve_repo.get("CVE-2025-12345")
        self.assertIsNotNone(loaded_anl)
        self.assertEqual(loaded_anl.findings, {})
        self.assertIsNotNone(loaded_inc)
        self.assertEqual(loaded_inc.related_ids, [])
        self.assertIsNotNone(loaded_cve)
        self.assertEqual(loaded_cve.affected_cpes, [])
        self.assertIsNone(loaded_cve.turkish_summary)

    # --- 4. Idempotent migrations & checksum tamper protection ---
    def test_migrations_are_idempotent_and_detect_checksum_tampering(self) -> None:
        report = MigrationRunner(self.db).migrate(create_backup=False)
        self.assertEqual(report.applied_versions, [])
        self.assertGreaterEqual(len(report.skipped_versions), 2)

        with self.db.connection() as conn:
            conn.execute("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1")

        with self.assertRaises(DatabaseMigrationError):
            MigrationRunner(self.db).migrate(create_backup=False)

    # --- 5. NVD 403 / 429 / Timeout / ConnectionError preserve local cache ---
    def test_nvd_403_429_timeout_and_offline_preserve_cached_cves(self) -> None:
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2024-3094",
                published="2024-03-29",
                modified="2024-04-01",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
                cvss_version="3.1",
                description="XZ Utils backdoor",
                cached_at="2025-01-01T00:00:00+00:00",
            )
        )
        kev = Mock(spec=CisaKevClient)
        kev.fetch_kev.return_value = KevFeedSnapshot(entries={}, date_released="2026-01-01")

        def _make_err_resp(code: int) -> Mock:
            r = Mock()
            r.status_code = code
            r.headers = {}
            http_err = requests.HTTPError(f"HTTP {code}")
            http_err.response = r
            r.raise_for_status.side_effect = http_err
            return r

        for fault in (
            _make_err_resp(403),
            _make_err_resp(429),
            requests.Timeout("timed out"),
            requests.ConnectionError("network down"),
        ):
            mock_http = Mock()
            if isinstance(fault, Exception):
                mock_http.get.side_effect = fault
            else:
                mock_http.get.return_value = fault
            nvd = NvdClient(max_retries=0, http_provider=lambda: mock_http)
            analyzer = CveAnalyzer(
                cve_repo=self.cve_repo,
                settings_repo=self.settings_repo,
                nvd_client=nvd,
                kev_client=kev,
            )
            res = analyzer.search_cves("CVE-2024-3094", force_refresh=True)
            self.assertEqual(len(res.records), 1)
            self.assertEqual(res.records[0]["id"], "CVE-2024-3094")
            self.assertTrue(res.from_cache)
            self.assertEqual(res.source_mode, "offline_cache")
            self.assertTrue(bool(res.warning_tr))
            self.assertEqual(self.cve_repo.count_cached(), 1)

    # --- 6. Extreme & malformed inputs (100 KB+ email, 10 KB+ URL, bad file ext, 500+ IOCs) ---
    def test_extreme_inputs_100kb_email_10kb_url_bad_ext_empty_and_500_iocs(self) -> None:
        # 120 KB .eml file
        eml_path = self.tmp_dir / "huge_sample.eml"
        filler = "Normal kurumsal metin satiri.\n" * 4200
        eml_bytes = (
            "From: bilgi@example.com\r\n"
            "Subject: Buyuk Eposta Testi\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            + filler
            + "\r\nhttps://e-devlet-giris.xyz/dogrula\r\n"
        ).encode("utf-8")
        self.assertGreater(len(eml_bytes), 100_000)
        eml_path.write_bytes(eml_bytes)
        ingested = extract_message(eml_path)
        self.assertLessEqual(len(ingested["content"]), MAX_MESSAGE_CHARS)

        # Unexpected file extension rejected
        bad_path = self.tmp_dir / "payload.exe"
        bad_path.write_bytes(b"MZ\x90\x00")
        with self.assertRaises(ValueError):
            extract_message(bad_path)

        # 12 KB single URL analyzed quickly without ReDoS/crash
        long_url_text = "Kontrol: https://sub.example.invalid/" + ("a" * 12_000)
        pe = PhishingEngine()
        t0 = time.perf_counter()
        scan_long = pe.prescan(long_url_text)
        self.assertLess(time.perf_counter() - t0, 0.5)
        self.assertIsInstance(scan_long["risk_score"], int)

        # Empty / whitespace inputs handled cleanly
        self.assertEqual(pe.prescan("")["risk_score"], 0)
        self.assertEqual(pe.prescan("   \r\n\t\x00  ")["risk_score"], 0)
        svc = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        with self.assertRaises(ValueError):
            svc.analyze_message("   ", use_llm=False)

        # 550 distinct IOCs (IPs + domains) bounded and fast
        ioc_text = " ".join(f"198.51.{i // 250}.{i % 250}" for i in range(1, 551))
        t1 = time.perf_counter()
        extracted = IocEngine().extract(ioc_text)
        self.assertLess(time.perf_counter() - t1, 1.0)
        self.assertGreater(len(extracted.all_iocs), 0)

    # --- 7. KalkanWindow close while long background worker runs ---
    def test_kalkan_window_closes_cleanly_while_background_worker_active(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from kalkan_ai.ui.desktop.main_window import KalkanWindow

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        cfg = AppConfig(data_dir=self.tmp_dir / "isolated_ui_profile")
        win = KalkanWindow(config=cfg)
        try:
            started = threading.Event()
            finished = threading.Event()

            def slow_job() -> str:
                started.set()
                time.sleep(0.25)
                finished.set()
                return "done"

            win.async_runner.run(slow_job, lambda _res: None, lambda _err: None)
            self.assertTrue(started.wait(timeout=2.0))
            win.close()
            app.processEvents()
            self.assertTrue(finished.wait(timeout=3.0))
            self.assertEqual(win.async_runner.active_count, 0)
        finally:
            if win.isVisible():
                win.close()


if __name__ == "__main__":
    unittest.main()
