"""PAKET 3A unit tests: resource_path, I18nManager, locale parity, I18nController, and live-state retranslate_ui."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import DEFAULT_LANGUAGE, I18nManager, SUPPORTED_LANGUAGES
from kalkan_ai.core.resources import resource_path
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import SettingsRepository
from kalkan_ai.ui.desktop.controllers.i18n_controller import I18nController, LANGUAGE_SETTINGS_KEY
from kalkan_ai.ui.desktop.controllers.ui_state import ModelConnectionState
from kalkan_ai.ui.desktop.helpers import (
    escape_qt_mnemonic,
    incident_status_label_tr,
    risk_level_label_tr,
    threat_verdict_label_tr,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS, ThemeMode
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from kalkan_ai.ui.desktop.widgets.sidebar import SidebarNav
from kalkan_ai.ui.desktop.widgets.topbar import TopStatusBar
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg3aI18n(unittest.TestCase):
    """Comprehensive offscreen tests for PAKET 3A TR/EN i18n infrastructure."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_resource_path_dev_and_meipass_independent_of_cwd(self) -> None:
        dev_locale = resource_path("kalkan_ai", "locales", "tr.json")
        self.assertTrue(dev_locale.is_file())

        with tempfile.TemporaryDirectory(prefix="kalkan_meipass_") as tmp:
            fake_meipass = Path(tmp) / "bundle_root"
            with patch.object(sys, "_MEIPASS", str(fake_meipass), create=True):
                bundled = resource_path("kalkan_ai", "locales", "en.json")
                self.assertEqual(bundled, fake_meipass / "kalkan_ai" / "locales" / "en.json")

        # Verify Kalkan AI.spec bundles kalkan_ai/locales
        spec_text = resource_path("Kalkan AI.spec").read_text(encoding="utf-8")
        self.assertIn("('kalkan_ai/locales', 'kalkan_ai/locales')", spec_text)

    def test_locale_catalog_utf8_and_exact_key_parity_and_corrupt_json_safety(self) -> None:
        tr_path = resource_path("kalkan_ai", "locales", "tr.json")
        en_path = resource_path("kalkan_ai", "locales", "en.json")
        tr_data = json.loads(tr_path.read_text(encoding="utf-8"))
        en_data = json.loads(en_path.read_text(encoding="utf-8"))

        self.assertIsInstance(tr_data, dict)
        self.assertIsInstance(en_data, dict)
        self.assertGreater(len(tr_data), 20)
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        for key in tr_data:
            self.assertTrue(tr_data[key].strip(), f"Empty tr.json value for {key}")
            self.assertTrue(en_data[key].strip(), f"Empty en.json value for {key}")

        # Corrupt / missing JSON files must never crash I18nManager
        with tempfile.TemporaryDirectory(prefix="kalkan_bad_loc_") as tmp:
            bad_dir = Path(tmp)
            (bad_dir / "tr.json").write_text("{broken json", encoding="utf-8")
            mgr = I18nManager(language="en", locales_dir=bad_dir)
            self.assertEqual(mgr.tr("nonexistent.key"), "nonexistent.key")

    def test_fallback_chain_format_safety_and_unsupported_language_normalization(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_fb_loc_") as tmp:
            loc_dir = Path(tmp)
            (loc_dir / "tr.json").write_text(
                json.dumps(
                    {
                        "only.tr": "Yalnızca Türkçe {name}",
                        "bad.brace": "Bozuk {parantez",
                        "both.key": "Merhaba {user}",
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            (loc_dir / "en.json").write_text(
                json.dumps({"both.key": "Hello {user}"}, ensure_ascii=False),
                encoding="utf-8",
            )

            mgr = I18nManager(language="en", locales_dir=loc_dir)
            self.assertEqual(SUPPORTED_LANGUAGES, ("tr", "en"))
            self.assertEqual(mgr.tr("both.key", user="Alice", extra="ignored"), "Hello Alice")
            # Missing in en -> falls back to tr
            self.assertEqual(mgr.tr("only.tr", name="Kalkan"), "Yalnızca Türkçe Kalkan")
            # Missing placeholder preserved safely without KeyError
            self.assertEqual(mgr.tr("only.tr"), "Yalnızca Türkçe {name}")
            self.assertEqual(mgr.tr("only.tr", wrong="x"), "Yalnızca Türkçe {name}")
            # Malformed brace never raises ValueError
            self.assertEqual(mgr.tr("bad.brace", parantez="ok"), "Bozuk {parantez")
            # Missing in both -> returns raw key
            self.assertEqual(mgr.tr("missing.everywhere"), "missing.everywhere")
            # Unsupported language normalizes safely to 'tr'
            self.assertEqual(mgr.set_language("de-DE"), DEFAULT_LANGUAGE)
            self.assertEqual(mgr.language, "tr")

        # Helpers optional lang parameter preserves TR default and supports EN
        self.assertEqual(risk_level_label_tr("CRITICAL"), "KRİTİK")
        self.assertEqual(risk_level_label_tr("CRITICAL", lang="en"), "CRITICAL")
        self.assertEqual(incident_status_label_tr("INVESTIGATING", lang="en"), "Investigating")
        self.assertEqual(threat_verdict_label_tr("MALICIOUS", lang="en"), "Malicious")

    def test_i18n_controller_persistence_invalid_fallback_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_i18n_db_") as tmp:
            db = DatabaseManager(Path(tmp) / "i18n.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            settings_repo = SettingsRepository(db)

            # Default when unset -> 'tr'
            ctrl1 = I18nController(settings_repo=settings_repo)
            self.assertEqual(ctrl1.language, "tr")

            emitted: list[str] = []
            ctrl1.language_changed.connect(emitted.append)

            # Idempotent same-language call emits ZERO signals
            self.assertEqual(ctrl1.set_language("tr"), "tr")
            self.assertEqual(ctrl1.set_language("unsupported_xx"), "tr")
            self.assertEqual(emitted, [])

            # Switch to 'en' persists and emits once
            self.assertEqual(ctrl1.set_language("en"), "en")
            self.assertEqual(emitted, ["en"])
            self.assertEqual(settings_repo.get(LANGUAGE_SETTINGS_KEY), "en")

            # Repeated 'en' is idempotent
            self.assertEqual(ctrl1.set_language("en"), "en")
            self.assertEqual(emitted, ["en"])

            # New controller instance restores persisted 'en'
            ctrl2 = I18nController(settings_repo=settings_repo)
            self.assertEqual(ctrl2.language, "en")

            # Toggle back to 'tr'
            self.assertEqual(ctrl2.toggle_language(), "tr")
            self.assertEqual(settings_repo.get(LANGUAGE_SETTINGS_KEY), "tr")

            # Corrupted/unsupported value in DB falls back safely to 'tr'
            settings_repo.set(LANGUAGE_SETTINGS_KEY, "fr_FR")
            ctrl3 = I18nController(settings_repo=settings_repo)
            self.assertEqual(ctrl3.language, "tr")

    def test_topbar_and_sidebar_retranslate_ui_preserves_live_dynamic_state(self) -> None:
        i18n_tr = I18nManager(language="tr")
        i18n_en = I18nManager(language="en")

        topbar = TopStatusBar()
        sidebar = SidebarNav()
        try:
            # Mutate live dynamic states BEFORE switching language
            online_state = ModelConnectionState(state="online", model_name="qwen/qwen3.5-9b")
            topbar.apply_theme(DARK_TOKENS)
            topbar.update_model_state(online_state)
            topbar.set_unread_alerts(7, new_count=3, investigating_count=4)

            sidebar.set_active_page("cve")
            sidebar.update_model_state(online_state)
            sidebar.set_imap_auto_active(True)
            sidebar.set_unread_alerts(7, new_count=3, investigating_count=4)

            # Switch to EN -> live online state, unread alerts, sidebar width/status/badge MUST stay intact
            topbar.retranslate_ui(i18n_en)
            sidebar.retranslate_ui(i18n_en, version="1.1.0")

            self.assertEqual(topbar.context_label.text(), "Kalkan AI · Local SOC")
            self.assertEqual(topbar.settings_button.text(), "⚙ Settings")
            self.assertEqual(topbar.alert_button.text(), "Alerts (7)")
            self.assertIn("3 new", topbar.alert_button.toolTip())
            self.assertEqual(topbar.model_label.text(), "Online · qwen/qwen3.5-9b")

            self.assertFalse(sidebar._compact)
            self.assertEqual(sidebar.width(), 218)
            self.assertFalse(sidebar.status_card.isHidden())
            self.assertFalse(sidebar._badges["alerts"].isHidden())
            self.assertEqual(sidebar._badges["alerts"].text(), "7")
            self.assertEqual(sidebar.brand_sub.text(), "Local SOC · v1.1.0")
            self.assertEqual(sidebar._buttons["cve"].text().strip(), "CVE Intelligence")
            self.assertEqual(sidebar._buttons["endpoint"].text().strip(), "System && Security")
            self.assertEqual(sidebar._buttons["cve"].property("active"), "true")
            self.assertEqual(sidebar.status_headline.text(), "System Ready")
            self.assertIn("Auto IMAP: On", sidebar.status_sub.text())

            # Now mutate live state to offline while in EN, then switch back to TR
            offline_state = ModelConnectionState(state="offline", model_name="qwen/qwen3.5-9b", error_detail="refused")
            topbar.update_model_state(offline_state)
            sidebar.update_model_state(offline_state)
            topbar.retranslate_ui(i18n_tr)
            sidebar.retranslate_ui(i18n_tr, version="1.1.0")

            self.assertEqual(topbar.model_label.text(), "Kapalı · qwen/qwen3.5-9b")
            self.assertEqual(topbar.alert_button.text(), "Uyarılar (7)")
            self.assertEqual(topbar.settings_button.text(), "⚙ Ayarlar")
            self.assertFalse(sidebar._compact)
            self.assertEqual(sidebar.width(), 218)
            self.assertFalse(sidebar.status_card.isHidden())
            self.assertFalse(sidebar._badges["alerts"].isHidden())
            self.assertEqual(sidebar.status_headline.text(), "Yalnızca Ön Tarama")
            self.assertIn("IMAP Oto: Açık", sidebar.status_sub.text())
            self.assertEqual(sidebar._buttons["cve"].property("active"), "true")
        finally:
            cleanup_qt_widgets(topbar, sidebar)

    def test_settings_dialog_sync_mnemonic_escape_and_phishing_narrow_layout(self) -> None:
        # 1. escape_qt_mnemonic escapes single '&' and is idempotent on '&&'
        self.assertEqual(escape_qt_mnemonic("Dosya & .eml Statik Analiz"), "Dosya && .eml Statik Analiz")
        self.assertEqual(escape_qt_mnemonic("Dosya && .eml Statik Analiz"), "Dosya && .eml Statik Analiz")
        self.assertEqual(escape_qt_mnemonic("Link & Homograph İncele"), "Link && Homograph İncele")
        self.assertEqual(escape_qt_mnemonic("Normal"), "Normal")

        # 2. SettingsDialog full sync with Language, Theme, and DemoMode controllers
        with tempfile.TemporaryDirectory(prefix="kalkan_settings_dlg_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                # Mnemonic escaping verified on PhishingPage button & tab text
                self.assertIn("&&", win.phishing_page.url_inspector_button.text())
                self.assertIn("&&", win.phishing_page.workspace_tabs.tabText(1))
                # Composer card fits narrow ~1000px windows without horizontal overflow
                self.assertLess(win.phishing_page.composer_card.minimumSizeHint().width(), 760)

                # Open SettingsDialog from slim TopStatusBar button
                win.topbar.settings_button.click()
                self.app.processEvents()
                dlg = win._settings_dialog
                self.assertIsInstance(dlg, SettingsDialog)
                assert dlg is not None

                # Change language TR -> EN via SettingsDialog combo
                en_idx = dlg.language_combo.findData("en")
                dlg.language_combo.setCurrentIndex(en_idx)
                self.app.processEvents()
                self.assertEqual(win.i18n_controller.language, "en")
                self.assertEqual(win.windowTitle(), "Kalkan AI | Local SOC")
                self.assertEqual(dlg.windowTitle(), "Settings")

                # Change theme Light -> Dark via SettingsDialog combo
                dark_idx = dlg.theme_combo.findData(ThemeMode.DARK.value)
                dlg.theme_combo.setCurrentIndex(dark_idx)
                self.app.processEvents()
                self.assertEqual(win.theme_manager.mode, ThemeMode.DARK)

                # Toggle Demo Mode on/off via SettingsDialog button & verify sync
                dlg.demo_toggle_button.click()
                self.app.processEvents()
                self.assertTrue(win.demo_controller.is_demo_active)
                self.assertEqual(dlg.demo_toggle_button.text(), "Exit Demo")
                self.assertFalse(win.topbar.demo_banner.isHidden())

                dlg.demo_toggle_button.click()
                self.app.processEvents()
                self.assertFalse(win.demo_controller.is_demo_active)
                self.assertEqual(dlg.demo_toggle_button.text(), "Enter Demo Mode")
                self.assertTrue(win.topbar.demo_banner.isHidden())
            finally:
                cleanup_qt_widgets(win)

    def test_offscreen_window_cleanup_prevents_stale_language_changed_runtime_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_i18n_life_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            self.assertEqual(win.windowTitle(), "Kalkan AI | Yerel SOC")

            # Live toggle via SettingsDialog opened from TopStatusBar updates window title & shell
            win.topbar.settings_button.click()
            self.app.processEvents()
            assert win._settings_dialog is not None
            win._settings_dialog.language_combo.setCurrentIndex(win._settings_dialog.language_combo.findData("en"))
            self.app.processEvents()
            self.assertEqual(win.i18n_controller.language, "en")
            self.assertEqual(win.windowTitle(), "Kalkan AI | Local SOC")

            # Capture an external controller wired to a child widget, then dispose window cleanly
            ext_ctrl = I18nController(initial_language="tr")
            ext_ctrl.language_changed.connect(win._on_language_changed)
            win.close()
            ext_ctrl.disconnect_all()
            cleanup_qt_widgets(win)

            # Emitting language_changed after widget deletion must NEVER raise RuntimeError
            ext_ctrl.set_language("en", persist=False)
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
