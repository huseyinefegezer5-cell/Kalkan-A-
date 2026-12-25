"""PHASE 8 UI integration, workflow, async shutdown, and backward-compatibility regression tests."""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

import app as web_app_shim
import desktop_app
from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.exceptions import LocalLLMOfflineError
from kalkan_ai.core.schemas import CveRecord
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme import ThemeMode
from tests.qt_cleanup import cleanup_qt_widgets


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])
    return app


def _wait_until(app: QApplication, predicate, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    app.processEvents()
    return bool(predicate())


class TestPhase8UiWorkflows(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.config = AppConfig(data_dir=self.tmp_dir)

    def tearDown(self) -> None:
        cleanup_qt_widgets()
        self._tmp.cleanup()

    def test_empty_db_shows_zero_metrics_and_no_fake_data(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            self.assertEqual(window.phishing_page.card_history.metric_label.text(), "0")
            self.assertEqual(window.phishing_page.card_alerts.metric_label.text(), "0")
            self.assertEqual(window.phishing_page.card_system.metric_label.text(), "0")
            self.assertEqual(window.alerts_page.table.rowCount(), 0)
            self.assertEqual(window.logs_page.table.rowCount(), 0)
            self.assertEqual(window.cve_page.table.rowCount(), 0)
            self.assertEqual(window.topbar.alert_button.text(), "Uyarılar")
        finally:
            window.close()

    def test_navigation_across_all_seven_pages(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            for key in ("phishing", "email", "alerts", "cve", "logs", "assistant", "endpoint"):
                window.navigate_to(key)
                self.app.processEvents()
                self.assertIs(window.pages.currentWidget(), window._page_map[key])
        finally:
            window.close()

    def test_message_analysis_defang_and_incident_lifecycle(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            # Make LLM offline so deterministic triage runs fast & reliably without hitting live LM Studio
            window.llm_client.chat_json = MagicMock(side_effect=LocalLLMOfflineError("LM Studio offline"))

            # 1) Defang button works and does not overwrite LM Studio status
            window.model_status.set_result(False, "qwen/qwen3.5-9b", "Kapalı")
            status_before = window.topbar.model_label.text()
            raw_msg = (
                "HGS: Geçiş borcunuz bulunmaktadır. 24 saat içinde ödeme yapmazsanız hesabınız kapanacak. "
                "Hemen ödeyin: https://hgs-borc.xyz/odeme"
            )
            window.phishing_page.message_input.setPlainText(raw_msg)
            window.defang_message_input()
            self.app.processEvents()
            self.assertIn("hxxps://hgs-borc[.]xyz/odeme", window.phishing_page.message_input.toPlainText())
            self.assertEqual(window.topbar.model_label.text(), status_before)

            # 2) Run full async analysis workflow via AnalysisService
            window.analyze_message(window.phishing_page.message_input.toPlainText())
            ok = _wait_until(
                self.app,
                lambda: not window.busy_registry.is_busy("phishing")
                and window.phishing_page.card_history.metric_label.text() == "1",
            )
            self.assertTrue(ok, "Message analysis did not complete within timeout")
            self.assertFalse(window.phishing_page.result_wrapper.isHidden())
            self.assertEqual(window.logs_page.table.rowCount(), 1)
            self.assertGreaterEqual(window.alerts_page.table.rowCount(), 1)
            self.assertIn("(1)", window.topbar.alert_button.text())

            # 3) Acknowledge and resolve incident in AlertsPage
            incident_id = window._alert_records_cache[0]["id"]
            window.acknowledge_incident(incident_id)
            window.resolve_incident(incident_id)
            self.app.processEvents()
            self.assertEqual(window.topbar.alert_button.text(), "Uyarılar")
        finally:
            window.close()

    def test_offline_cve_search_and_theme_switch(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            # Seed local offline CVE cache directly in isolated temp DB
            window.cve_repo.upsert(
                CveRecord(
                    cve_id="CVE-2025-9999",
                    description="Sample critical vulnerability in OpenSSL",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    published="2025-02-10T00:00:00Z",
                    kev_listed=True,
                    kev_due_date="2025-03-01",
                )
            )
            window.search_cves("OpenSSL", False, True)
            ok = _wait_until(
                self.app,
                lambda: not window.busy_registry.is_busy("cve_search") and window.cve_page.table.rowCount() == 1,
            )
            self.assertTrue(ok, "Offline CVE search did not populate table")
            self.assertIn("CVE-2025-9999", window.cve_page.detail_browser.toPlainText())

            # Toggle dark theme and verify CVE detail view re-renders without crashing
            window.theme_manager.toggle()
            self.app.processEvents()
            self.assertEqual(window.theme_manager.mode, ThemeMode.DARK)
            self.assertIn("CVE-2025-9999", window.cve_page.detail_browser.toPlainText())
        finally:
            window.close()

    def test_soc_assistant_offline_query_workflow(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            window.llm_client.chat_json = MagicMock(side_effect=LocalLLMOfflineError("LM Studio offline"))
            window.ask_soc_assistant("Son açık olayların özeti nedir?")
            ok = _wait_until(
                self.app,
                lambda: not window.busy_registry.is_busy("assistant")
                and bool(window.assistant_page.answer_browser.toPlainText().strip()),
            )
            self.assertTrue(ok, "SOC Assistant offline fallback did not render")
            self.assertIn("Çevrimdışı Deterministik Özet", window.assistant_page.meta_label.text())
        finally:
            window.close()

    def test_endpoint_scan_runs_asynchronously_with_mocked_collector(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            fake_report = {
                "generated_at": "2026-04-01T12:00:00+03:00",
                "completeness_status": "complete",
                "posture_findings_tr": ["Windows Defender gerçek zamanlı koruma etkin."],
                "disclaimer_tr": "Salt okunur test envanteri.",
                "inventory": {
                    "os_info": {
                        "status": "collected",
                        "source": "mock_registry",
                        "data": {"product_name": "Windows 11 Pro", "display_version": "24H2", "full_build": "26100"},
                    },
                    "computer_name": {"status": "collected", "source": "mock_env", "data": "PC-***"},
                },
                "windows_security": {
                    "defender": {
                        "status": "collected",
                        "source": "mock_ps",
                        "data": {"realtime_protection_enabled": True, "signature_age_days": 0},
                    }
                },
                "cve_matching": {
                    "exact_version_matches": [],
                    "estimated_matches": [],
                    "cached_cve_count": 0,
                },
            }
            window.endpoint_analyzer.assess = MagicMock(return_value=fake_report)
            window.run_endpoint_scan(persist_inventory=False)
            ok = _wait_until(
                self.app,
                lambda: not window.busy_registry.is_busy("endpoint_scan")
                and window.endpoint_page.sections_table.rowCount() == 3,
            )
            self.assertTrue(ok, "Endpoint scan report did not render")
            self.assertIn("Windows 11 Pro", window.endpoint_page.sections_table.item(0, 2).text())
        finally:
            window.close()

    def test_close_event_safely_shuts_down_active_worker_thread(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        started = threading.Event()
        release = threading.Event()

        def slow_task():
            started.set()
            release.wait(timeout=0.35)
            return "done"

        window.async_runner.run(slow_task, lambda _res: None, lambda _err: None)
        self.assertTrue(started.wait(timeout=2.0))
        self.assertGreaterEqual(window.async_runner.active_count, 1)

        # Closing while worker is active must wait gracefully without crashing
        window.close()
        self.assertEqual(window.async_runner.active_count, 0)

    def test_backward_compatible_shims_and_launcher_script(self) -> None:
        # desktop_app shim exports
        for symbol in (
            "KalkanWindow",
            "main",
            "Worker",
            "DEMOS",
            "SOC_LOG_RETENTION_DAYS",
            "CSV_FORMULA_PREFIXES",
            "sanitize_csv_cell",
            "defang_text",
            "normalize_allowlist_entry",
            "extract_sender_address",
            "detect_allowlist_bypass_signals",
            "match_allowlist",
        ):
            self.assertTrue(hasattr(desktop_app, symbol), f"desktop_app missing export: {symbol}")

        # app.py shim and Streamlit terminology alignment
        self.assertTrue(hasattr(web_app_shim, "sanitize_csv_cell"))
        self.assertEqual(web_app_shim.sanitize_csv_cell("=CMD()"), "'=CMD()")
        streamlit_src = Path("kalkan_ai/ui/web/streamlit_app.py").read_text(encoding="utf-8")
        self.assertNotIn("Engellenen tehditler", streamlit_src)
        self.assertIn("Tespit edilen yüksek riskli tehditler", streamlit_src)

        # run_kalkan.bat validation (no admin elevation, keeps terminal open on error)
        bat_path = Path("run_kalkan.bat")
        self.assertTrue(bat_path.exists())
        bat_text = bat_path.read_text(encoding="utf-8")
        self.assertIn('cd /d "%~dp0"', bat_text)
        self.assertIn("desktop_app.py", bat_text)
        self.assertIn("pause", bat_text.lower())
        self.assertNotIn("runas", bat_text.lower())


if __name__ == "__main__":
    unittest.main()
