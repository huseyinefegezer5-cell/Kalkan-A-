"""PHASE 8 unit tests for theme tokens, UI state isolation, zero-click safety, and responsive chrome."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QTableWidget, QTextBrowser

from kalkan_ai.core.config import AppConfig
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import SettingsRepository
from kalkan_ai.ui.desktop.controllers import BusyStateRegistry
from kalkan_ai.ui.desktop.helpers import defang_text, format_timestamp_tr, risk_level_label_tr
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme import DARK_TOKENS, LIGHT_TOKENS, ThemeManager, ThemeMode, build_stylesheet
from kalkan_ai.ui.desktop.widgets import RiskResultCard, SafeTextView
from tests.qt_cleanup import cleanup_qt_widgets


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])
    return app


class TestPhase8UiComponents(unittest.TestCase):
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

    def test_theme_manager_persists_and_toggles_light_and_dark(self) -> None:
        db = DatabaseManager(self.config.db_path)
        MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        settings_repo = SettingsRepository(db)

        manager = ThemeManager(settings_repo=settings_repo)
        self.assertEqual(manager.mode, ThemeMode.LIGHT)
        self.assertEqual(manager.tokens.mode, LIGHT_TOKENS.mode)

        qss_light = build_stylesheet(LIGHT_TOKENS)
        qss_dark = build_stylesheet(DARK_TOKENS)
        self.assertIn(LIGHT_TOKENS.accent_primary, qss_light)
        self.assertIn(DARK_TOKENS.text_primary, qss_dark)
        self.assertNotEqual(qss_light, qss_dark)

        manager.toggle()
        self.assertEqual(manager.mode, ThemeMode.DARK)
        self.assertEqual(settings_repo.get("ui_theme"), "dark")

        # Reloading ThemeManager should restore persisted dark theme
        manager2 = ThemeManager(settings_repo=settings_repo)
        self.assertEqual(manager2.mode, ThemeMode.DARK)

    def test_busy_state_registry_isolates_concurrent_scopes(self) -> None:
        registry = BusyStateRegistry()
        events: list[tuple[str, bool, str]] = []
        registry.scope_changed.connect(lambda s, b, m: events.append((s, b, m)))

        registry.set_busy("phishing", True, "Analiz")
        registry.set_busy("endpoint_scan", True, "Envanter")
        self.assertTrue(registry.is_busy("phishing"))
        self.assertTrue(registry.is_busy("endpoint_scan"))
        self.assertFalse(registry.is_busy("imap_scan"))
        self.assertEqual(registry.message_for("phishing"), "Analiz")
        self.assertEqual(registry.message_for("endpoint_scan"), "Envanter")

        # Finishing phishing MUST NOT clear endpoint_scan
        registry.set_busy("phishing", False)
        self.assertFalse(registry.is_busy("phishing"))
        self.assertTrue(registry.is_busy("endpoint_scan"))
        self.assertTrue(registry.any_busy())

        registry.set_busy("endpoint_scan", False)
        self.assertFalse(registry.any_busy())
        self.assertEqual(len(events), 4)

    def test_model_status_controller_not_overwritten_by_toast(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            window.model_status.set_result(True, "qwen/qwen3.5-9b", "")
            before_pill = window.topbar.model_label.text()
            self.assertIn("qwen/qwen3.5-9b", before_pill)

            window.show_toast("Geçici bilgi bildirimi", level="info")
            self.app.processEvents()

            # Transient toast MUST NOT alter model connection status
            self.assertEqual(window.model_status.current.state, "online")
            self.assertEqual(window.topbar.model_label.text(), before_pill)
        finally:
            window.close()

    def test_native_dwm_chrome_and_approved_corporate_header(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            # FramelessWindowHint MUST NOT be set
            self.assertFalse(bool(window.windowFlags() & Qt.WindowType.FramelessWindowHint))

            # Approved corporate header & subtitle; no personal greeting
            self.assertEqual(window.phishing_page.title_label.text(), "Mesaj ve Tehdit Analizi")
            self.assertEqual(
                window.phishing_page.subtitle_label.text(),
                "Şüpheli mesajları analiz edin, tehditleri değerlendirin ve güvenlik durumunu takip edin.",
            )
            self.assertNotIn("Merhaba", window.phishing_page.title_label.text())
            self.assertNotIn("Merhaba", window.phishing_page.subtitle_label.text())
        finally:
            window.close()

    def test_zero_click_safety_and_readonly_tables_across_entire_window(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            browsers = window.findChildren(QTextBrowser)
            self.assertGreaterEqual(len(browsers), 3)
            for browser in browsers:
                self.assertIsInstance(browser, SafeTextView)
                self.assertFalse(browser.openExternalLinks(), f"openExternalLinks must be False on {browser}")
                self.assertFalse(browser.openLinks(), f"openLinks must be False on {browser}")

            tables = window.findChildren(QTableWidget)
            self.assertGreaterEqual(len(tables), 4)
            for table in tables:
                self.assertEqual(
                    table.editTriggers(),
                    QAbstractItemView.EditTrigger.NoEditTriggers,
                    f"Table must be read-only: {table}",
                )
                self.assertEqual(
                    table.selectionBehavior(),
                    QAbstractItemView.SelectionBehavior.SelectRows,
                )
        finally:
            window.close()

    def test_risk_result_card_rerenders_cleanly_on_theme_switch(self) -> None:
        card = RiskResultCard()
        sample = {
            "durum": "TEHLIKELI",
            "risk_skoru": 92,
            "saldiri_kategorisi": "Kimlik Avı",
            "tespit_edilen_taktikler": ["Aciliyet baskısı", "Şüpheli alan adı"],
            "teknik_analiz": "Sahte ödeme bağlantısı içeriyor: https://hgs-borc.xyz/odeme",
            "onerilen_aksiyon": "Bağlantıya tıklamayın.",
            "on_tarama": {"flags": ["Şüpheli TLD (.xyz)"]},
            "ioc_list": [{"ioc_type": "domain", "value": "hgs-borc.xyz"}],
        }
        card.apply_theme(LIGHT_TOKENS)
        card.set_result(sample)
        html_light = card.detail_browser.toHtml()
        self.assertIn("hgs-borc[.]xyz", card.detail_browser.toPlainText())
        self.assertNotIn("https://hgs-borc.xyz", card.detail_browser.toPlainText())

        card.apply_theme(DARK_TOKENS)
        html_dark = card.detail_browser.toHtml()
        self.assertNotEqual(html_light, html_dark)
        self.assertIn("Kimlik Avı", card.category_label.text())

    def test_responsive_sidebar_compacts_at_1024_and_expands_at_1280(self) -> None:
        window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        try:
            window.show()
            window.resize(1024, 680)
            self.app.processEvents()
            self.assertTrue(window.sidebar._compact)
            self.assertLessEqual(window.sidebar.width(), 90)

            window.resize(1280, 820)
            self.app.processEvents()
            self.assertFalse(window.sidebar._compact)
            self.assertGreaterEqual(window.sidebar.width(), 200)
        finally:
            window.close()

    def test_helpers_defang_and_labels(self) -> None:
        self.assertEqual(
            defang_text("Öde: https://hgs-borc.xyz/odeme veya www.test.com.tr"),
            "Öde: hxxps://hgs-borc[.]xyz/odeme veya www[.]test[.]com[.]tr",
        )
        self.assertEqual(risk_level_label_tr("CRITICAL"), "KRİTİK")
        self.assertEqual(risk_level_label_tr("SAFE"), "GÜVENLİ")
        self.assertIn(".", format_timestamp_tr("2026-04-01T14:30:00+03:00"))

    def test_async_runner_runs_work_off_gui_thread_and_callbacks_on_gui_thread(self) -> None:
        import time
        from PySide6.QtCore import QThread
        from kalkan_ai.ui.desktop.controllers import AsyncRunner

        gui_thread = self.app.thread()
        runner = AsyncRunner()
        work_thread_box: list[QThread] = []
        callback_thread_box: list[QThread] = []

        def background_work() -> str:
            work_thread_box.append(QThread.currentThread())
            return "ok"

        def on_done(_res: str) -> None:
            callback_thread_box.append(QThread.currentThread())

        runner.run(background_work, on_done)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not callback_thread_box:
            self.app.processEvents()
            time.sleep(0.01)

        self.assertEqual(len(work_thread_box), 1)
        self.assertEqual(len(callback_thread_box), 1)
        self.assertIsNot(work_thread_box[0], gui_thread)
        self.assertIs(callback_thread_box[0], gui_thread)
        runner.shutdown(wait_ms=1000)
        self.app.processEvents()
        self.app.sendPostedEvents(None, 0)
        self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
