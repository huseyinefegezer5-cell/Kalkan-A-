"""Offscreen unit tests for FAZ 5 / PAKET 3J: 7-Page Full i18n, Categorical SettingsDialog, Guide & Narrow Layout."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.resources import resource_path
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg3jFullI18nAndGuide(unittest.TestCase):
    """Deterministic offscreen tests for 7-page i18n parity, categorical SettingsDialog, and narrow layout."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3j_")
        self.tmp_dir = Path(self._tmp.name)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    # 1. tr.json / en.json Tam Parite & Boş Değer Kontrolü
    def test_locale_full_parity_and_no_empty_values(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))

        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertGreaterEqual(len(tr_data), 450)

        for key in tr_data:
            self.assertIsInstance(tr_data[key], str)
            self.assertIsInstance(en_data[key], str)
            self.assertTrue(tr_data[key].strip(), f"Empty tr.json value for {key}")
            self.assertTrue(en_data[key].strip(), f"Empty en.json value for {key}")

    # 2. 7 Sayfada İngilizce Mod Kapsam Doğrulaması (Eski Sabit Türkçe Kalıntısı 0)
    def test_all_seven_pages_fully_retranslate_to_english_without_stale_turkish(self) -> None:
        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()

        # Verify all 7 pages switched headers, buttons, and table headers to English
        self.assertEqual(self.win.phishing_page.title_label.text(), "Message & Threat Analysis")
        self.assertEqual(self.win.phishing_page.analyze_button.text(), "Analyze Message")
        self.assertEqual(self.win.phishing_page.card_history.title_label.text(), "Analysis History")

        self.assertEqual(self.win.email_page.title_label.text(), "Email Scanner (Read-Only IMAP)")
        self.assertEqual(self.win.email_page.scan_button.text(), "Scan Folders (Read-Only)")

        self.assertEqual(self.win.alerts_page.title_label.text(), "Alert Center & Incident Management")
        self.assertEqual(self.win.alerts_page.table.horizontalHeaderItem(1).text(), "Severity")
        self.assertEqual(self.win.alerts_page.detail_card.risk_badge.text(), "NO INCIDENT SELECTED")

        self.assertEqual(self.win.cve_page.page_title_label.text(), "Threat Intelligence")
        self.assertEqual(self.win.cve_page.search_button.text(), "Search CVE")
        self.assertEqual(self.win.cve_page.intel_tabs.tabText(1), "Offline Feeds")
        self.assertEqual(self.win.cve_page.intel_tabs.tabText(3), "IOC Intelligence Search")

        self.assertEqual(self.win.logs_page.title_label.text(), "SOC Analysis Logs")
        self.assertEqual(self.win.logs_page.csv_btn.text(), "Export CSV")
        self.assertEqual(self.win.logs_page.json_btn.text(), "Export JSON")
        self.assertEqual(self.win.logs_page.clear_btn.text(), "Clear Local Logs")
        self.assertEqual(self.win.logs_page.detail_card.risk_badge.text(), "NO RECORD SELECTED")
        self.assertEqual(self.win.logs_page.table.horizontalHeaderItem(1).text(), "Module")

        self.assertEqual(self.win.assistant_page.title_label.text(), "Local SOC Assistant")
        self.assertEqual(self.win.assistant_page.ask_button.text(), "Ask Assistant")
        self.assertEqual(self.win.assistant_page.risk_badge.text(), "READY")

        self.assertEqual(self.win.endpoint_page.inv_title_label.text(), "System Inventory & Security Posture")
        self.assertEqual(self.win.endpoint_page.scan_button.text(), "Start Read-Only Scan")
        self.assertEqual(self.win.endpoint_page.sections_table.horizontalHeaderItem(0).text(), "Area")

        # Confirm zero banned legacy Turkish chrome strings remain across all 7 pages
        banned_tr = {
            "Mesaj ve Tehdit Analizi",
            "SOC Analiz Günlüğü",
            "CSV Dışa Aktar",
            "Yerel Günlüğü Sil",
            "KAYIT SEÇİLMEDİ",
            "Analiz Geçmişi",
        }
        all_texts: set[str] = set()
        for page in self.win._page_map.values():
            for w in page.findChildren(QLabel):
                all_texts.add(w.text().strip())
            for b in page.findChildren(QPushButton):
                all_texts.add(b.text().strip())
        leaked = banned_tr.intersection(all_texts)
        self.assertEqual(leaked, set(), f"Legacy Turkish strings leaked in EN mode: {leaked}")

    # 3. tr <-> en <-> tr Canlı Durum Koruması
    def test_live_state_preserved_across_tr_en_tr_switches(self) -> None:
        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        self.assertTrue(self.win.demo_controller.enter_demo())
        self.app.processEvents()

        # Populate live UI state across pages
        self.win.phishing_page.message_input.setPlainText("Test live draft message")
        demo_inc = max(self.win.incident_repo.list_incidents(limit=10), key=lambda i: i.risk_score)
        self.win.alerts_page.select_incident_by_id(demo_inc.id)
        self.win.logs_page.search_input.setText("Demo")
        self.app.processEvents()
        alert_rows_before = self.win.alerts_page.table.rowCount()
        log_rows_before = self.win.logs_page.table.rowCount()
        self.assertGreater(alert_rows_before, 0)

        # Switch TR -> EN -> TR
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()
        self.assertEqual(self.win.phishing_page.message_input.toPlainText(), "Test live draft message")
        self.assertEqual(self.win.alerts_page.selected_record_id(), demo_inc.id)
        self.assertEqual(self.win.alerts_page.table.rowCount(), alert_rows_before)
        self.assertEqual(self.win.logs_page.search_input.text(), "Demo")
        self.assertEqual(self.win.logs_page.table.rowCount(), log_rows_before)

        self.win.i18n_controller.set_language("tr")
        self.app.processEvents()
        self.assertEqual(self.win.phishing_page.message_input.toPlainText(), "Test live draft message")
        self.assertEqual(self.win.alerts_page.selected_record_id(), demo_inc.id)
        self.assertEqual(self.win.alerts_page.table.rowCount(), alert_rows_before)
        self.assertEqual(self.win.logs_page.search_input.text(), "Demo")

    # 4. Kategorik SettingsDialog (5 Kategori) & "Nasıl Kullanılır?" Demo Kısayolu
    def test_categorical_settings_dialog_five_categories_and_guide_demo_shortcut(self) -> None:
        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        dlg = self.win.open_settings_dialog()
        self.app.processEvents()

        self.assertEqual(dlg.category_list.count(), 5)
        self.assertEqual(dlg.category_stack.count(), 5)
        self.assertEqual(len(dlg._guide_cards), 6)

        # Navigate every category cleanly
        for idx in range(5):
            dlg.select_category(idx)
            self.assertEqual(dlg.category_stack.currentIndex(), idx)

        # Language & Theme sync remain intact
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()
        self.assertEqual(dlg.category_list.item(4).text(), "How to Use & About")
        self.assertEqual(dlg.guide_title_label.text(), "How to Use & About")
        self.assertIn("Try in Isolated Demo Mode", dlg.guide_demo_button.text())

        # Clicking Guide's Demo Mode shortcut enters Demo Mode cleanly, clicking again exits
        self.assertFalse(self.win.demo_controller.is_demo_active)
        dlg.guide_demo_button.click()
        self.app.processEvents()
        self.assertTrue(self.win.demo_controller.is_demo_active)
        self.assertEqual(dlg.guide_demo_button.text(), "Exit Demo")

        dlg.guide_demo_button.click()
        self.app.processEvents()
        self.assertFalse(self.win.demo_controller.is_demo_active)

        dlg.apply_theme(DARK_TOKENS)
        dlg.apply_theme(LIGHT_TOKENS)

    # 5. Dar Pencere (~1024px) alerts_page & logs_page Düzeni, & Kaçışı ve Temiz Kapanış
    def test_narrow_window_1024px_alerts_logs_layout_mnemonic_escaping_and_cleanup(self) -> None:
        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        self.win.resize(1024, 720)
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()

        # Alert Center top table anti-crush guard + wrapped subtitle
        ap = self.win.alerts_page
        self.assertGreaterEqual(ap.table_card.minimumHeight(), 200)
        self.assertGreaterEqual(ap.table.minimumHeight(), 170)
        self.assertTrue(ap.subtitle_label.wordWrap())

        # Logs page subtitle wrapped on its own row (cannot be clipped by export buttons)
        lp = self.win.logs_page
        self.assertTrue(lp.subtitle_label.wordWrap())
        self.assertGreaterEqual(lp.table_card.minimumHeight(), 200)

        # Qt mnemonic '&' escaping verified on tabs containing '&'
        self.assertEqual(ap.detail_tabs.tabText(0), "Summary && Analysis")
        self.assertEqual(ap.detail_tabs.tabText(1), "IOC && CVE Evidence")
        self.assertEqual(ap.detail_tabs.tabText(3), "Workflow && Notes")
        self.assertIn("&&", ap.detail_tabs.tabText(4))
        self.assertEqual(self.win.cve_page.intel_tabs.tabText(0), "CVE && NVD / KEV")


if __name__ == "__main__":
    unittest.main()
