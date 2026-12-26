"""PAKET 9C UX, Zero-Clipping, Guide Final Polish & Mini Red-Team Regression Tests."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QScrollArea, QStackedWidget

from kalkan_ai.core.config import AppConfig
from kalkan_ai.services.hardware_profile import HardwareProfile
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.theme_manager import ThemeMode
from kalkan_ai.ui.desktop.widgets.onboarding_dialog import OnboardingWizardDialog
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg9cUxPolishAndGuide(unittest.TestCase):
    """Verify zero label clipping, borderless scroll areas, TR/EN guide completeness, and UI red-team resilience."""

    def test_all_7_pages_zero_unwrapped_label_clipping_tr_en_light_dark(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                win.resize(1100, 720)
                win.show()
                app.processEvents()
                stack = win.findChild(QStackedWidget)
                self.assertIsNotNone(stack)
                self.assertEqual(stack.count(), 7)

                for theme in (ThemeMode.LIGHT, ThemeMode.DARK):
                    win.theme_manager.set_mode(theme)
                    for lang in ("tr", "en"):
                        win.i18n_controller.set_language(lang)
                        app.processEvents()
                        for idx in range(stack.count()):
                            stack.setCurrentIndex(idx)
                            app.processEvents()
                            page = stack.currentWidget()
                            for lbl in page.findChildren(QLabel):
                                if not lbl.isVisible() or lbl.wordWrap():
                                    continue
                                txt = lbl.text().strip()
                                if len(txt) > 30:
                                    tw = lbl.fontMetrics().horizontalAdvance(txt)
                                    self.assertGreaterEqual(
                                        lbl.width(),
                                        tw,
                                        f"Unwrapped label clipped on {type(page).__name__} [{lang}/{theme.value}]: {txt[:50]}",
                                    )

                # Confirm CVE page keeps all 5 search controls (zero feature loss)
                cp = win.cve_page
                for attr in ("keyword_input", "latest_check", "offline_button", "refresh_button", "search_button"):
                    self.assertTrue(hasattr(cp, attr), f"CveIntelPage missing {attr}")
            finally:
                cleanup_qt_widgets(win)

    def test_settings_dialog_borderless_scroll_and_onboarding_compact_layout(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                dlg = SettingsDialog(
                    i18n=win.i18n_controller,
                    settings_repo=win.settings_repo,
                    parent=win,
                )
                dlg.show()
                app.processEvents()
                self.assertGreaterEqual(dlg.width(), 840)
                self.assertGreaterEqual(dlg.height(), 640)

                # All category scroll areas must be frameless (no double frames)
                scroll_areas = dlg.findChildren(QScrollArea)
                self.assertGreaterEqual(len(scroll_areas), 5)
                for sa in scroll_areas:
                    self.assertEqual(sa.frameShape(), QScrollArea.Shape.NoFrame)

                # Guide labels must enforce PlainText format (no HTML execution)
                for _card, t_lbl, b_lbl, _key in dlg._guide_cards:
                    self.assertEqual(t_lbl.textFormat(), Qt.TextFormat.PlainText)
                    self.assertEqual(b_lbl.textFormat(), Qt.TextFormat.PlainText)
                    self.assertTrue(t_lbl.wordWrap())
                    self.assertTrue(b_lbl.wordWrap())
                dlg.close()

                # OnboardingWizardDialog stays compact & wrapped
                ob = OnboardingWizardDialog(i18n=win.i18n_controller, parent=win)
                ob.show()
                app.processEvents()
                self.assertLessEqual(ob.width(), 720)
                for lbl in (ob.step0_title, ob.step1_title, ob.step2_title, ob.step_indicator_label):
                    self.assertTrue(lbl.wordWrap())
                    self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)
                ob.close()
            finally:
                cleanup_qt_widgets(win)

    def test_guide_tr_and_en_no_stale_versions_and_full_coverage(self) -> None:
        tr_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))

        for lang_name, data in (("tr", tr_data), ("en", en_data)):
            guide_blob = " ".join(
                str(data[k])
                for k in (
                    "guide.subtitle",
                    "guide.about_note",
                    "guide.card_phishing_body",
                    "guide.card_email_body",
                    "guide.card_alerts_body",
                    "guide.card_cve_body",
                    "guide.card_logs_body",
                    "guide.card_endpoint_body",
                )
            )
            self.assertNotIn("v1.5.0", guide_blob, f"Stale v1.5.0 found in {lang_name} guide")
            self.assertNotIn("v1.7.0", guide_blob, f"Stale v1.7.0 found in {lang_name} guide")
            for must_have in ("ClickFix", "BOD 26-04", "MANIFEST_SHA256.json", "CycloneDX 1.5 SBOM", "Hypothesis"):
                self.assertIn(must_have, guide_blob, f"Missing {must_have!r} in {lang_name} guide")

    def test_redteam_long_bidi_db_path_and_poisoned_onboarding_plaintext_isolation(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                # 1. Very long DB path in SocLogsPage must wrap cleanly
                long_path = "C:\\" + ("very_long_segment\\" * 14) + "kalkan.sqlite3"
                win.logs_page.set_db_path_text(long_path)
                self.assertTrue(win.logs_page.location_label.wordWrap())
                self.assertEqual(win.logs_page.location_label.textFormat(), Qt.TextFormat.PlainText)

                # 2. Poisoned HTML/BiDi hardware profile in OnboardingWizardDialog stays PlainText
                poisoned_hw = HardwareProfile(
                    tier="medium",
                    total_ram_gb=16.0,
                    available_ram_gb=8.0,
                    gpu_name="<script>alert(1)</script>\u202eRTX 4070",
                    gpu_vram_gb=8.0,
                    gpu_vendor="nvidia",
                    cpu_cores=8,
                    recommended_model_id="qwen2.5-7b-instruct",
                    recommended_model_range="7B-8B",
                    recommended_quantization="Q4_K_M",
                    label_tr="Orta",
                    label_en="Medium",
                    summary_tr="<script>alert(1)</script>\u202eRTX 4070 (8 GB)",
                    summary_en="<script>alert(1)</script>\u202eRTX 4070 (8 GB)",
                )
                ob = OnboardingWizardDialog(hardware_profile=poisoned_hw, i18n=win.i18n_controller, parent=win)
                ob.show()
                app.processEvents()
                self.assertEqual(ob.step0_summary.textFormat(), Qt.TextFormat.PlainText)
                self.assertNotIn("\u202e", ob.step0_summary.text())
                ob.close()

                # 3. Compact 980x660 resize + rapid Demo Mode TR/EN/Theme cycle leaves live DB untouched
                live_before = win.incident_repo.get_status_counts()["total"]
                win.demo_controller.enter_demo()
                win.resize(980, 660)
                stack = win.findChild(QStackedWidget)
                for idx in range(stack.count()):
                    stack.setCurrentIndex(idx)
                    app.processEvents()
                win.i18n_controller.set_language("en")
                win.theme_manager.set_mode(ThemeMode.DARK)
                app.processEvents()
                win.i18n_controller.set_language("tr")
                win.theme_manager.set_mode(ThemeMode.LIGHT)
                app.processEvents()
                win.demo_controller.exit_demo()
                app.processEvents()
                self.assertEqual(win.incident_repo.get_status_counts()["total"], live_before)
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
