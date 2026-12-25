"""PHASE 12.1 Stage 2 (W2-02) behavioral PySide6 UI RichText/HTML/QToolTip safety tests.

Runs real Qt widgets under QT_QPA_PLATFORM=offscreen (not source-text grepping).
"""
from __future__ import annotations

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QPlainTextEdit, QWidget

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.ui.desktop.controllers.ui_state import ModelConnectionState
from kalkan_ai.ui.desktop.helpers import plain_tooltip_text
from kalkan_ai.ui.desktop.pages.cve_page import CveIntelPage
from kalkan_ai.ui.desktop.pages.email_page import EmailScanPage
from kalkan_ai.ui.desktop.pages.endpoint_page import EndpointPage
from kalkan_ai.ui.desktop.pages.logs_page import SocLogsPage
from kalkan_ai.ui.desktop.pages.phishing_page import PhishingPage
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS
from kalkan_ai.ui.desktop.widgets.dialogs import MarkSafeAllowlistDialog, build_message_box
from kalkan_ai.ui.desktop.widgets.glass_surface import SafeTextView
from kalkan_ai.ui.desktop.widgets.risk_card import format_cve_html_themed
from kalkan_ai.ui.desktop.widgets.toast import ToastNotificationOverlay
from kalkan_ai.ui.desktop.widgets.topbar import TopStatusBar
from tests.qt_cleanup import cleanup_qt_widgets

_HTML_ATTACK = '<b>SAHTE</b><a href="https://evil.invalid">Tikla</a><img src="http://evil.invalid/x.png">'


class TestPhase121UiSafety(unittest.TestCase):
    """Real behavioral Qt widget tests verifying PlainText, tooltip escaping, and SafeTextView locks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_qmessagebox_and_mark_safe_dialog_enforce_plaintext(self) -> None:
        parent = QWidget()
        try:
            box = build_message_box(
                parent,
                icon=QMessageBox.Icon.Warning,
                title="Dosya alınamadı",
                text=f"rapor.eml: {_HTML_ATTACK}",
            )
            self.assertEqual(box.textFormat(), Qt.TextFormat.PlainText)
            self.assertIn(_HTML_ATTACK, box.text())

            dlg = MarkSafeAllowlistDialog(
                source_label=f"INC-20261224-ABC123 (IMAP:INBOX · {_HTML_ATTACK})",
                suggested_sender="sender@example.com",
                parent=parent,
            )
            info_labels = [lbl for lbl in dlg.findChildren(QLabel) if "Seçili kayıt:" in lbl.text()]
            self.assertEqual(len(info_labels), 1)
            self.assertEqual(info_labels[0].textFormat(), Qt.TextFormat.PlainText)
            dlg.close()
        finally:
            parent.close()

    def test_toast_overlay_enforces_plaintext(self) -> None:
        parent = QWidget()
        try:
            toast = ToastNotificationOverlay(parent)
            toast.show_toast(f"Hata: {_HTML_ATTACK}", level="error")
            self.assertEqual(toast._label.textFormat(), Qt.TextFormat.PlainText)
            self.assertIn(_HTML_ATTACK, toast._label.text())
        finally:
            parent.close()

    def test_phishing_page_recent_activities_and_privacy_hint_enforce_plaintext(self) -> None:
        page = PhishingPage()
        try:
            self.assertEqual(page.privacy_hint.textFormat(), Qt.TextFormat.PlainText)
            masked_preview = redact_sensitive_preview(
                f"{_HTML_ATTACK} parolanız: DummyPass99 doğrulama kodunuz: 482910",
                max_len=140,
            )
            self.assertNotIn("DummyPass99", masked_preview)
            self.assertNotIn("482910", masked_preview)
            page.update_overview_metrics(
                total_analyses=1,
                open_alerts=1,
                cached_cves=0,
                allowlist_count=0,
                recent_rows=[
                    {
                        "modül": f"IMAP:{_HTML_ATTACK}",
                        "özet": masked_preview,
                        "durum": "TEHLIKELI",
                        "risk_level": "HIGH",
                        "zaman": "2026-12-24T10:00:00+00:00",
                    }
                ],
            )
            labels = page.activity_card.findChildren(QLabel)
            matched = [l for l in labels if "<a href=" in l.text() or "<b>SAHTE</b>" in l.text()]
            self.assertGreaterEqual(len(matched), 2)
            for lbl in matched:
                self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)
        finally:
            page.close()

    def test_cve_page_labels_and_tooltips_escape_html(self) -> None:
        page = CveIntelPage()
        try:
            self.assertEqual(page.cache_status_label.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(page.exact_match_label.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(page.warning_label.textFormat(), Qt.TextFormat.PlainText)

            page.set_cves(
                [
                    {
                        "id": "CVE-2025-99999",
                        "cvss": {"score": 9.8, "severity": "CRITICAL", "version": "3.1"},
                        "published": "2025-05-01T00:00:00.000",
                        "description": _HTML_ATTACK,
                        "affected_products": [{"criteria": f"cpe:2.3:a:vendor:{_HTML_ATTACK}:1.0:*:*:*:*:*:*:*"}],
                    }
                ],
                warning=f"Uyarı: {_HTML_ATTACK}",
            )
            prod_item = page.table.item(0, 3)
            self.assertIsNotNone(prod_item)
            tip = prod_item.toolTip()
            self.assertNotIn("<img src=", tip)
            self.assertNotIn("<a href=", tip)
            self.assertIn("&lt;img", tip)

            # SafeTextView detail browser keeps raw HTML escaped
            html_out = format_cve_html_themed(
                {
                    "id": "CVE-2025-99999",
                    "cvss": {"score": 9.8, "severity": "CRITICAL", "version": "3.1"},
                    "description": _HTML_ATTACK,
                    "turkish_summary": {
                        "aciliyet": _HTML_ATTACK,
                        "etkilenen_urun": _HTML_ATTACK,
                        "risk_ozeti": _HTML_ATTACK,
                        "yama_aksiyonu": _HTML_ATTACK,
                    },
                },
                LIGHT_TOKENS,
            )
            self.assertNotIn('<img src="http://evil.invalid/x.png">', html_out)
            self.assertNotIn('<a href="https://evil.invalid">', html_out)
            self.assertIn("&lt;b&gt;SAHTE&lt;/b&gt;", html_out)
        finally:
            page.close()

    def test_endpoint_topbar_email_logs_and_safetextview_hardening(self) -> None:
        ep = EndpointPage()
        tb = TopStatusBar()
        em = EmailScanPage()
        lg = SocLogsPage(db_path_text=f"C:/Users/{_HTML_ATTACK}/soc_logs.sqlite3")
        stv = SafeTextView()
        try:
            self.assertEqual(ep.status_hint.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(ep.posture_label.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(ep.cve_meta_label.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(ep.cve_warning_label.textFormat(), Qt.TextFormat.PlainText)

            self.assertEqual(tb.model_label.textFormat(), Qt.TextFormat.PlainText)
            tb.update_model_state(
                ModelConnectionState(
                    state="offline",
                    model_name=_HTML_ATTACK,
                    error_detail=_HTML_ATTACK,
                )
            )
            pill_tip = tb.model_pill.toolTip()
            self.assertNotIn("<img src=", pill_tip)
            self.assertIn("&lt;img", pill_tip)

            self.assertEqual(em.status_caption.textFormat(), Qt.TextFormat.PlainText)
            self.assertIsInstance(em.scan_output, QPlainTextEdit)
            em.append_line(_HTML_ATTACK)
            self.assertEqual(em.scan_output.toPlainText().strip(), _HTML_ATTACK)

            self.assertEqual(lg.location_label.textFormat(), Qt.TextFormat.PlainText)
            self.assertEqual(lg.count_label.textFormat(), Qt.TextFormat.PlainText)

            self.assertFalse(stv.openExternalLinks())
            self.assertFalse(stv.openLinks())
            self.assertEqual(plain_tooltip_text("Normal metin"), "Normal metin")
            escaped_tip = plain_tooltip_text(_HTML_ATTACK)
            self.assertNotIn("<img src=", escaped_tip)
            self.assertIn("&lt;img", escaped_tip)
        finally:
            ep.close()
            tb.close()
            em.close()
            lg.close()
            stv.close()


if __name__ == "__main__":
    unittest.main()
