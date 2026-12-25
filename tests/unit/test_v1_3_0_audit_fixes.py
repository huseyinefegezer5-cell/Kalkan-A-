"""Targeted offscreen unit tests for Kalkan AI v1.3.0 general audit fixes."""
from __future__ import annotations

import json
import os
import pathlib
import re
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QCheckBox, QComboBox, QLabel, QPushButton, QTabWidget

import kalkan_ai
from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.endpoint.event_log_summarizer import EventLogLlmSummary, EventLogSummaryReport
from kalkan_ai.endpoint.system_inventory import CollectionStatus
from kalkan_ai.ui.desktop.main_window import APP_VERSION, KalkanWindow
from kalkan_ai.ui.desktop.pages.cve_page import CveIntelPage
from kalkan_ai.ui.desktop.pages.endpoint_page import EndpointPage
from kalkan_ai.ui.desktop.theme.stylesheet import build_stylesheet
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
_TR_DIACRITICS = set("ğüşöçıİĞÜŞÖÇ")


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    app.setStyleSheet(build_stylesheet(LIGHT_TOKENS))
    return app


def _sample_evlog_report() -> EventLogSummaryReport:
    return EventLogSummaryReport(
        system_status=CollectionStatus.COLLECTED,
        powershell_status=CollectionStatus.COLLECTED,
        security_status=CollectionStatus.PERMISSION_DENIED,
        security_permission_denied=True,
        total_events=12,
        high_risk_count=2,
        counts_by_channel={"System": 8, "PowerShell": 4, "Security": 0},
        counts_by_id={7045: 2, 4104: 4},
        deterministic_summary_tr=("Örnek deterministik özet",),
        deterministic_summary_en=("Sample deterministic summary",),
        warnings=(),
        events=(),
        collected_at="2026-12-25T20:00:00+00:00",
    )


class TestV130AuditFixes(unittest.TestCase):
    """Verify all 6 audit fixes: Event Log status/truncation/layout, version, mnemonic, and EN i18n."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_app()

    def test_root_package_version_is_1_3_0(self) -> None:
        self.assertEqual(kalkan_ai.__version__, APP_VERSION)

    def test_cve_page_initial_tab_escapes_ampersand_mnemonic(self) -> None:
        page = CveIntelPage()
        self.assertEqual(page.intel_tabs.tabText(0), "CVE && NVD / KEV")
        page.deleteLater()

    def test_event_log_llm_status_resets_on_complete_and_error(self) -> None:
        page = EndpointPage()
        i18n = I18nManager(language="tr")
        page.retranslate_ui(i18n)
        report = _sample_evlog_report()
        page.show_event_log_report(report)

        # Busy sets generating message
        page.set_event_log_llm_busy(True)
        self.assertIn("üretiliyor", page.evlog_status_label.text())

        # Busy(False) clears generating message
        page.set_event_log_llm_busy(False)
        self.assertNotIn("üretiliyor", page.evlog_status_label.text())

        # Complete updates to LLM-ready status (never stuck on busy text)
        page.set_event_log_llm_busy(True)
        page.show_event_log_llm_summary(
            EventLogLlmSummary(ok=True, summary_text="Kısa özet.", recommended_steps=("Adım 1",))
        )
        page.set_event_log_llm_busy(False)
        self.assertNotIn("üretiliyor", page.evlog_status_label.text())
        self.assertIn("12", page.evlog_status_label.text())

        # Error updates to error/fallback status (never stuck on busy text)
        page.set_event_log_llm_busy(True)
        page.set_event_log_llm_error("LM Studio offline")
        self.assertNotIn("üretiliyor", page.evlog_status_label.text())
        self.assertIn("deterministik", page.evlog_status_label.text().lower())
        page.deleteLater()

    def test_event_log_llm_long_summary_and_uncertainty_note_not_truncated_mid_word(self) -> None:
        page = EndpointPage()
        i18n = I18nManager(language="tr")
        page.retranslate_ui(i18n)
        page.show_event_log_report(_sample_evlog_report())

        long_summary = (
            "Son 24 saatteki olay kayıtları incelendiğinde iki yeni servis kurulumu tespit edildi. " * 14
            + "İnceleme son cümlesi eksiksiz tamamlandı."
        )
        long_note = (
            "Security günlüğü standart kullanıcı yetkisi nedeniyle okunamadığı için oturum açma anomalileri "
            "hakkında kapsamlı korelasyon yapılamamış ve saldırı yüzeyi kesin olarak belirlenememiştir. " * 3
            + "Yönetici oturumuyla salt okunur doğrulama önerilir."
        )
        # Include an active URL to verify sanitize_ui_text() still defangs untrusted links
        step_with_url = "Şüpheli bağlantıyı doğrulayın: https://evil-example.xyz/payload " + ("detay " * 40)

        page.show_event_log_llm_summary(
            EventLogLlmSummary(
                ok=True,
                summary_text=long_summary,
                recommended_steps=(step_with_url,),
                uncertainty_note=long_note,
            )
        )
        rendered = page.evlog_llm_label.text()
        self.assertIn("eksiksiz tamamlandı.", rendered)
        self.assertIn("kesin olarak belirlenememiştir.", rendered)
        self.assertIn("salt okunur doğrulama önerilir.", rendered)
        # sanitize_ui_text must still defang links
        self.assertIn("hxxps://evil-example[.]xyz/payload", rendered)
        self.assertNotIn("https://evil-example.xyz", rendered)
        page.deleteLater()

    def test_event_log_controls_card_not_squeezed_and_buttons_equal_height(self) -> None:
        page = EndpointPage()
        page.resize(1200, 760)
        page.workspace_tabs.setCurrentIndex(2)
        page.show()
        self.app.processEvents()

        # Populate heavy content and scroll to bottom
        page.evlog_perm_banner.show()
        page.evlog_det_label.setText("• " + "Uzun deterministik özet satırı " * 20)
        page.evlog_llm_label.setText("Uzun yerel LLM özeti " * 30)
        self.app.processEvents()
        page.evlog_scroll.verticalScrollBar().setValue(page.evlog_scroll.verticalScrollBar().maximum())
        self.app.processEvents()

        card = page.evlog_controls_card
        self.assertGreaterEqual(card.height(), card.sizeHint().height())
        self.assertEqual(page.evlog_scan_button.height(), page.evlog_llm_button.height())
        # Buttons stay pinned above scroll area and never clip above top edge (y >= 0)
        self.assertGreaterEqual(page.evlog_scan_button.geometry().top(), 0)
        self.assertGreaterEqual(page.evlog_llm_button.geometry().top(), 0)
        self.assertIsNot(card.parentWidget(), page.evlog_scroll.widget())
        page.close()
        page.deleteLater()

    def test_locales_full_parity_and_five_pages_clean_in_en_mode(self) -> None:
        tr = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr.keys()), set(en.keys()))
        self.assertEqual([k for k, v in tr.items() if not str(v).strip()], [])
        self.assertEqual([k for k, v in en.items() if not str(v).strip()], [])
        for k in tr:
            self.assertEqual(
                set(re.findall(r"\{[a-zA-Z0-9_]+\}", tr[k])),
                set(re.findall(r"\{[a-zA-Z0-9_]+\}", en[k])),
                f"Placeholder mismatch for key {k}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            win.resize(1200, 760)
            win.show()
            self.app.processEvents()

            win.i18n_controller.set_language("en")
            self.app.processEvents()

            # Also verify endpoint_page with a loaded report in EN mode
            win.endpoint_page.show_report(
                {
                    "generated_at": "2026-12-25T20:00:00+00:00",
                    "completeness_status": "complete",
                    "posture_findings_tr": [],
                    "disclaimer_tr": "",
                    "inventory": {
                        "os_info": {"status": "collected", "data": {"product_name": "Windows 11", "display_version": "24H2", "full_build": "26100"}, "source": "Registry"},
                    },
                    "windows_security": {},
                    "cve_matching": {"exact_version_matches": [], "estimated_matches": [], "cached_cve_count": 5},
                }
            )
            self.app.processEvents()

            for p_name in ("phishing", "email", "alerts", "cve", "endpoint"):
                pg = win._page_map[p_name]
                leftovers: list[str] = []
                for cls in (QLabel, QPushButton, QCheckBox):
                    for w in pg.findChildren(cls):
                        txt = w.text()
                        if txt and any(c in _TR_DIACRITICS for c in txt) and "Türkçe" not in txt and "Kalkan" not in txt:
                            leftovers.append(f"{cls.__name__}:{txt}")
                for cb in pg.findChildren(QComboBox):
                    for idx in range(cb.count()):
                        txt = cb.itemText(idx)
                        if txt and any(c in _TR_DIACRITICS for c in txt) and "Türkçe" not in txt:
                            leftovers.append(f"QComboBox[{idx}]:{txt}")
                for tw in pg.findChildren(QTabWidget):
                    for idx in range(tw.count()):
                        txt = tw.tabText(idx)
                        if txt and any(c in _TR_DIACRITICS for c in txt):
                            leftovers.append(f"QTabWidget[{idx}]:{txt}")
                self.assertEqual(leftovers, [], f"Turkish leftovers in {p_name} EN mode: {leftovers}")

            win.close()


if __name__ == "__main__":
    unittest.main()
