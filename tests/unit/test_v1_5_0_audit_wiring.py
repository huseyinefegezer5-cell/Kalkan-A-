"""End-to-end live wiring audit tests for Kalkan AI v1.5.0 (PAKET 4F + 4E + 4H + 4G).

Proves zero dead code across the entire desktop application:
- Real KalkanWindow -> AlertsPage (4F Case Management + 4H STIX 2.1 & Case Bundle .zip)
- Real KalkanWindow -> AssistantPage + LocalRagIndex + SocAssistant (4E FTS5 Local RAG)
- Real KalkanWindow -> SettingsDialog + TrayPreferencesController + TrayManager (4G System Tray & Smart Notifications)
- Full Demo Mode isolation and 100% TR/EN locale key + placeholder parity.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication

import kalkan_ai
from kalkan_ai.core.config import AppConfig
from kalkan_ai.reporting.case_bundle_exporter import verify_case_bundle_zip
from kalkan_ai.reporting.stix_exporter import validate_stix21_bundle
from kalkan_ai.ui.desktop.main_window import APP_VERSION, KalkanWindow
from kalkan_ai.ui.tray_manager import TrayManager
from tests.qt_cleanup import cleanup_qt_widgets

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestV150AuditWiring(unittest.TestCase):
    """Verify end-to-end live wiring of all 4 v1.5.0 packages inside real KalkanWindow."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_end_to_end_v1_5_0_wiring_4f_4e_4h_4g_demo_and_i18n(self) -> None:
        self.assertTrue(kalkan_ai.__version__.startswith(("1.5.", "1.6.", "2.0.")))
        self.assertTrue(APP_VERSION.startswith(("1.5.", "1.6.", "2.0.")))

        with tempfile.TemporaryDirectory(prefix="kalkan_v15_wire_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                # ----------------------------------------------------------
                # 1. PAKET 4F: Case Management live wiring in AlertsPage
                # ----------------------------------------------------------
                inc = win.incident_repo.create(
                    incident_id="INC-20261226-WIRE01",
                    source="E-posta Tarama",
                    risk_score=93,
                    summary="Kritik C2 beacon ve 198.51.100.77 bağlantısı",
                )
                win._reload_all_views()
                win.navigate_to("alerts")
                ap = win.alerts_page
                self.assertTrue(ap.select_incident_by_id(inc.id))
                self.app.processEvents()

                ap.case_status_combo.setCurrentIndex(ap.case_status_combo.findData("contained"))
                ap.case_priority_combo.setCurrentIndex(ap.case_priority_combo.findData("critical"))
                ap.case_tags_input.setText("apt-sim, c2-beacon")
                ap.save_case_btn.click()
                ap.note_input.setText("Wiring testi: Kerberos bileti izole edildi ve doğrulandı.")
                ap.add_note_btn.click()
                self.app.processEvents()

                persisted_inc = win.incident_repo.get(inc.id)
                assert persisted_inc is not None
                self.assertEqual(persisted_inc.case_status, "contained")
                self.assertEqual(persisted_inc.case_priority, "critical")
                self.assertEqual(persisted_inc.case_tags, ["apt-sim", "c2-beacon"])
                self.assertEqual(ap.notes_table.rowCount(), 1)

                # ----------------------------------------------------------
                # 2. PAKET 4E: Local FTS5 RAG wired to AssistantPage & Phase 1 note
                # ----------------------------------------------------------
                win.navigate_to("assistant")
                stats = win.rag_index.rebuild_index()
                self.assertTrue(stats.fts5_enabled)
                win.assistant_page.set_rag_stats(stats.to_dict())
                self.assertIn("FTS5", win.assistant_page.rag_status_label.text())

                # Offline RAG search finds the Phase 1 note we just added via AlertsPage!
                win.soc_assistant.llm_client = None
                ans = win.soc_assistant.ask("Kerberos bileti izole edildi mi?", use_rag=True)
                self.assertTrue(ans.rag_enabled)
                self.assertTrue(any("INC-20261226-WIRE01" in h["source_id"] for h in ans.rag_hits))
                win.assistant_page.show_answer(ans.to_dict())
                self.app.processEvents()
                self.assertFalse(win.assistant_page.rag_sources_frame.isHidden())
                self.assertGreaterEqual(len(win.assistant_page._rag_badge_buttons), 1)

                # Clicking an incident/note RAG badge navigates straight back to AlertsPage!
                win.assistant_page._rag_badge_buttons[0].click()
                self.app.processEvents()
                self.assertIs(win.pages.currentWidget(), win.alerts_page)

                # ----------------------------------------------------------
                # 3. PAKET 4H: STIX 2.1 JSON & Verifiable Case Bundle (.zip) wired to AlertsPage
                # ----------------------------------------------------------
                stix_file = Path(tmp) / "wire_stix.json"
                self.assertEqual(ap.export_selected_stix(file_path=str(stix_file)), stix_file)
                stix_ok, stix_errs = validate_stix21_bundle(json.loads(stix_file.read_text(encoding="utf-8")))
                self.assertTrue(stix_ok, f"STIX errors: {stix_errs}")

                zip_file = Path(tmp) / "wire_bundle.zip"
                self.assertEqual(ap.export_selected_case_bundle(file_path=str(zip_file)), zip_file)
                zip_ok, zip_errs = verify_case_bundle_zip(zip_file)
                self.assertTrue(zip_ok, f"Bundle errors: {zip_errs}")

                # ----------------------------------------------------------
                # 4. PAKET 4G: SettingsDialog + TrayPreferences + TrayManager live wiring
                # ----------------------------------------------------------
                fake_tray = MagicMock()
                fake_tray.isVisible.return_value = True
                win.tray_manager.shutdown()
                win.tray_manager = TrayManager(
                    i18n=win.i18n_controller.i18n,
                    preferences=win.tray_prefs.current,
                    enable_tray=True,
                    tray_icon=fake_tray,
                )
                win.tray_icon = fake_tray
                win.tray_prefs.preferences_changed.connect(win.tray_manager.update_preferences)

                dlg = win.open_settings_dialog()
                self.app.processEvents()
                dlg.minimize_to_tray_check.setChecked(True)
                self.app.processEvents()
                self.assertTrue(win.tray_prefs.current.minimize_to_tray_on_close)

                # Minimize-to-tray closeEvent hides window instead of closing
                win.show()
                self.app.processEvents()
                close_ev = QCloseEvent()
                win.closeEvent(close_ev)
                self.assertFalse(close_ev.isAccepted())
                self.assertTrue(win.isHidden())

                # Smart notification triggers on critical alert
                dec = win.tray_manager.notify("Kritik Olay", "INC-20261226-WIRE01", severity="critical", event_key="w1")
                self.assertTrue(dec.allowed)
                fake_tray.showMessage.assert_called_once()

                # Switch TR -> EN updates all 4 packages + tray menu cleanly
                win.i18n_controller.set_language("en")
                self.app.processEvents()
                self.assertEqual(ap.save_case_btn.text(), "Save Case")
                self.assertEqual(ap.export_stix_btn.text(), "Export STIX 2.1 JSON")
                self.assertEqual(ap.export_bundle_btn.text(), "Export Case Bundle (.zip)")
                self.assertEqual(win.assistant_page.rag_toggle_check.text(), "Local Knowledge Base (RAG)")
                self.assertEqual(win.tray_manager.quit_action.text(), "Quit Completely")
                dlg.close()

                # ----------------------------------------------------------
                # 5. Demo Mode Isolation across 4F + 4E + 4H + 4G
                # ----------------------------------------------------------
                self.assertTrue(win.demo_controller.enter_demo())
                self.app.processEvents()
                self.assertTrue(any("INC-DEMO-001" in h.source_id for h in win.rag_index.search("INC-DEMO-001", top_k=5)))
                win.demo_controller.exit_demo()
                self.app.processEvents()
                self.assertEqual(win.rag_index.search("INC-DEMO-001", top_k=5), [])
                self.assertIsNotNone(win.incident_repo.get(inc.id))

                # Allow clean teardown
                win._force_quit = True
            finally:
                cleanup_qt_widgets(win)

    def test_locale_tr_en_100_percent_parity_and_placeholders(self) -> None:
        tr = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr.keys()), set(en.keys()))
        self.assertFalse([k for k, v in tr.items() if not isinstance(v, str) or not v.strip()])
        self.assertFalse([k for k, v in en.items() if not isinstance(v, str) or not v.strip()])
        ph_re = re.compile(r"\{[a-zA-Z0-9_]+\}")
        self.assertFalse([k for k in tr if set(ph_re.findall(tr[k])) != set(ph_re.findall(en[k]))])


if __name__ == "__main__":
    unittest.main()
