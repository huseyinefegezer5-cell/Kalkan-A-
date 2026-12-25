"""PAKET 2C-2 isolated deep QA: fuzz, stress, race-condition, malformed-schema, and theme/consent tests.

Strictly isolated test module (no production code or existing test files modified).
Runs headless via QT_QPA_PLATFORM=offscreen with deterministic mocked dialogs and zero real network calls.
"""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QTableWidget

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.schemas import IocType
from kalkan_ai.intelligence.external_reputation import ExternalReputationResult
from kalkan_ai.ui.desktop.helpers import (
    safe_confidence_pct,
    safe_int,
    safe_tags_text,
    sanitize_ui_text,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.stylesheet import build_stylesheet
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg2c2DeepQa(unittest.TestCase):
    """Isolated fuzz, stress, schema-resilience, and Qt lifecycle QA for PAKET 2C-2 Tab 3."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg2c2_deepqa_")
        self.config = AppConfig(data_dir=Path(self._tmp.name) / "data")
        self.window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)

    def tearDown(self) -> None:
        win = getattr(self, "window", None)
        self.window = None
        cleanup_qt_widgets(win)
        self._tmp.cleanup()

    def _wait_until(self, predicate, *, timeout_s: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.01)
        self.app.processEvents()
        return bool(predicate())

    def test_sanitization_fuzz_xss_sqli_bidi_control_punycode_and_100k_ioc(self) -> None:
        page = self.window.cve_page
        fuzz_rows = [
            {
                "id": 1,
                "ioc_type": "url",
                "value_norm": "https://evil.invalid/<script>alert(1)</script><img src=x onerror=alert(1)><svg onload=x>",
                "seen_count": 3,
                "max_risk_level": "CRITICAL",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
            {
                "id": 2,
                "ioc_type": "domain",
                "value_norm": "' OR '1'='1; DROP TABLE indicators; -- 100%_\\test",
                "seen_count": 1,
                "max_risk_level": "HIGH",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
            {
                "id": 3,
                "ioc_type": "url",
                "value_norm": "https://bidi.example/\u202e\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069\u200e\u200f\x00\r\n\t\x1b\x7f\u2028\u2029\ufeffpayload",
                "seen_count": 2,
                "max_risk_level": "MEDIUM",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
            {
                "id": 4,
                "ioc_type": "domain",
                "value_norm": "https://xn--80ak6aa92e.com/рaypal/login",
                "seen_count": 4,
                "max_risk_level": "HIGH",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
            {
                "id": 5,
                "ioc_type": "url",
                "value_norm": "https://huge-10k.example/" + ("X" * 10_000),
                "seen_count": 1,
                "max_risk_level": "LOW",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
            {
                "id": 6,
                "ioc_type": "url",
                "value_norm": "https://huge-100k.example/" + ("Y" * 100_000),
                "seen_count": 1,
                "max_risk_level": "LOW",
                "last_seen": "2026-12-25T10:00:00+00:00",
            },
        ]

        t0 = time.monotonic()
        page.set_ioc_search_results(
            fuzz_rows,
            request_generation=page.current_ioc_search_list_generation,
            query="fuzz",
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.5, f"Sanitization of 100K IOC took too long: {elapsed:.3f}s")
        self.assertEqual(page.ioc_search_table.rowCount(), len(fuzz_rows))

        forbidden_chars = (
            "\x00", "\r", "\n", "\x1b", "\x7f",
            "\u200e", "\u200f", "\u2028", "\u2029",
            "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
            "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff",
        )
        for row in range(len(fuzz_rows)):
            cell = page.ioc_search_table.item(row, 1)
            self.assertIsNotNone(cell)
            assert cell is not None
            txt = cell.text()
            tip = cell.toolTip()
            self.assertLessEqual(len(txt), 70)
            self.assertLessEqual(len(tip), 500)
            self.assertNotIn("<img ", tip)
            self.assertNotIn("<script>", tip)
            for ch in forbidden_chars:
                self.assertNotIn(ch, txt)
                self.assertNotIn(ch, tip)

        # Punycode URL defanged cleanly
        puny_cell = page.ioc_search_table.item(3, 1)
        assert puny_cell is not None
        self.assertIn("hxxps://xn--80ak6aa92e[.]com", puny_cell.text())

        # 100K URL defanged and bounded cleanly
        huge_cell = page.ioc_search_table.item(5, 1)
        assert huge_cell is not None
        self.assertIn("hxxps://huge-100k[.]example", huge_cell.text())

    def test_zero_width_chars_stripped_cr01(self) -> None:
        """Verifies CR-01 fix: zero-width chars (\\u200b-\\u200d, \\u2060) are stripped cleanly."""
        page = self.window.cve_page
        page.set_ioc_search_results(
            [
                {
                    "id": 101,
                    "ioc_type": "domain",
                    "value_norm": "pay\u200bpal\u200c\u200d\u2060.com",
                    "seen_count": 1,
                    "max_risk_level": "HIGH",
                    "last_seen": "",
                }
            ],
            request_generation=page.current_ioc_search_list_generation,
            query="paypal",
        )
        cell = page.ioc_search_table.item(0, 1)
        assert cell is not None
        for zw in ("\u200b", "\u200c", "\u200d", "\u2060"):
            self.assertNotIn(zw, cell.text())

    def test_50_consecutive_searches_and_out_of_order_responses_dual_generation(self) -> None:
        page = self.window.cve_page
        page.ioc_search_requested.disconnect(self.window.search_ioc_intelligence)
        page.ioc_result_selected.disconnect(self.window.load_ioc_search_detail)
        try:
            generations: list[int] = []
            for idx in range(50):
                page.ioc_search_input.setText(f"query-{idx}")
                page._emit_ioc_search()
                generations.append(page.current_ioc_search_list_generation)

            latest_gen = generations[-1]
            self.assertEqual(len(set(generations)), 50)

            # Deliver latest generation first
            page.set_ioc_search_results(
                [
                    {
                        "id": 500,
                        "ioc_type": "ip",
                        "value_norm": "203.0.113.50",
                        "seen_count": 5,
                        "max_risk_level": "HIGH",
                        "last_seen": "",
                    },
                    {
                        "id": 501,
                        "ioc_type": "domain",
                        "value_norm": "latest.example",
                        "seen_count": 2,
                        "max_risk_level": "MEDIUM",
                        "last_seen": "",
                    },
                ],
                request_generation=latest_gen,
                query="query-49",
            )
            self.assertEqual(page.ioc_search_table.rowCount(), 2)

            # Deliver all 49 stale generations in out-of-order pattern -> MUST NOT overwrite
            out_of_order = list(reversed(generations[:-1:2])) + generations[1:-1:2]
            for stale_gen in out_of_order:
                page.set_ioc_search_results(
                    [
                        {
                            "id": stale_gen,
                            "ioc_type": "ip",
                            "value_norm": f"192.0.2.{stale_gen % 250}",
                            "seen_count": 1,
                            "max_risk_level": "LOW",
                            "last_seen": "",
                        }
                    ],
                    request_generation=stale_gen,
                    query=f"stale-{stale_gen}",
                )

            self.assertEqual(page.ioc_search_table.rowCount(), 2)
            self.assertEqual(page.ioc_search_table.item(0, 0).data(Qt.ItemDataRole.UserRole), 500)

            # 20 rapid row switches -> only final detail generation accepted
            det_gens: list[tuple[int, int]] = []
            for step in range(20):
                row_idx = step % 2
                page.ioc_search_table.selectRow(row_idx)
                det_gens.append((int(page.selected_ioc_indicator_id or 0), page.current_ioc_search_detail_generation))

            final_ind_id, final_det_gen = det_gens[-1]
            self.assertEqual(final_ind_id, 501)

            for stale_ind, stale_det_gen in det_gens[:-1]:
                page.set_ioc_search_detail(
                    stale_ind,
                    offline_feed_entries=[{"feed_name": f"stale_{stale_det_gen}", "verdict": "MALICIOUS", "confidence": 0.9, "summary": "stale"}],
                    external_enrichments=[],
                    linked_incidents=[],
                    request_generation=stale_det_gen,
                )
            self.assertEqual(page.ioc_search_feed_table.rowCount(), 0)

            page.set_ioc_search_detail(
                final_ind_id,
                offline_feed_entries=[{"feed_name": "winner_feed", "verdict": "BENIGN", "confidence": 0.85, "summary": "ok"}],
                external_enrichments=[],
                linked_incidents=[],
                request_generation=final_det_gen,
            )
            self.assertEqual(page.ioc_search_feed_table.rowCount(), 1)
            self.assertEqual(page.ioc_search_feed_table.item(0, 0).text(), "winner_feed")
        finally:
            page.ioc_search_requested.connect(self.window.search_ioc_intelligence)
            page.ioc_result_selected.connect(self.window.load_ioc_search_detail)

    def test_malformed_none_missing_keys_and_empty_schema_resilience(self) -> None:
        page = self.window.cve_page
        page.ioc_result_selected.disconnect(self.window.load_ioc_search_detail)
        try:
            # 1. Empty results list -> clean empty state
            page.set_ioc_search_results(
                [],
                request_generation=page.current_ioc_search_list_generation,
                query="empty",
            )
            self.assertEqual(page.ioc_search_table.rowCount(), 0)

            # 2. Records with None values and missing keys -> safe defaults, no crash
            page.set_ioc_search_results(
                [
                    {
                        "id": 77,
                        "ioc_type": None,
                        "value_norm": None,
                        "seen_count": None,
                        "max_risk_level": None,
                        "last_seen": None,
                    },
                    {},
                ],
                request_generation=page.current_ioc_search_list_generation,
                query="",
            )
            self.assertEqual(page.ioc_search_table.rowCount(), 2)
            self.assertEqual(page.ioc_search_table.item(0, 2).text(), "0")
            self.assertEqual(page.ioc_search_table.item(0, 3).text(), "GÜVENLİ")
            self.assertEqual(page.ioc_search_table.item(0, 4).text(), "—")

            # 3. Select valid row 0 (id=77) and populate detail tables with None/missing keys
            page.ioc_search_table.selectRow(0)
            det_gen = page.current_ioc_search_detail_generation
            page.set_ioc_search_detail(
                77,
                offline_feed_entries=[
                    {"feed_name": None, "verdict": None, "confidence": None, "summary": None, "tags": None},
                    {},
                ],
                external_enrichments=[
                    {"display_name": None, "source_key": None, "verdict": None, "confidence": None, "is_stale": None, "updated_at": None, "summary": None},
                    {},
                ],
                linked_incidents=[
                    {"id": None, "risk_level": None, "status_code": None, "source": None, "summary": None, "created_at": None},
                    {},
                ],
                request_generation=det_gen,
            )
            self.assertEqual(page.ioc_search_feed_table.rowCount(), 2)
            self.assertEqual(page.ioc_search_external_table.rowCount(), 2)
            self.assertEqual(page.ioc_search_incidents_table.rowCount(), 2)
            self.assertEqual(page.ioc_search_feed_table.item(0, 2).text(), "%0")
            self.assertEqual(page.ioc_search_feed_table.item(0, 4).text(), "—")
            self.assertEqual(page.ioc_search_external_table.item(0, 3).text(), "Güncel")
        finally:
            page.ioc_result_selected.connect(self.window.load_ioc_search_detail)

    def test_malformed_non_numeric_confidence_and_tags_type_cr02(self) -> None:
        """Verifies CR-02 fix: non-numeric confidence or non-iterable tags fall back safely without raising."""
        page = self.window.cve_page
        page.ioc_result_selected.disconnect(self.window.load_ioc_search_detail)
        try:
            page.set_ioc_search_results(
                [{"id": 88, "ioc_type": "ip", "value_norm": "198.51.100.88", "seen_count": 1, "max_risk_level": "LOW", "last_seen": ""}],
                request_generation=page.current_ioc_search_list_generation,
            )
            page.ioc_search_table.selectRow(0)
            page.set_ioc_search_detail(
                88,
                offline_feed_entries=[
                    {"feed_name": "bad_types", "verdict": "MALICIOUS", "confidence": "not-a-float", "summary": "x", "tags": 123}
                ],
                external_enrichments=[],
                linked_incidents=[],
                request_generation=page.current_ioc_search_detail_generation,
            )
            self.assertEqual(page.ioc_search_feed_table.rowCount(), 1)
        finally:
            page.ioc_result_selected.connect(self.window.load_ioc_search_detail)

    def test_large_dataset_1000_iocs_performance_and_zero_signal_storm(self) -> None:
        page = self.window.cve_page
        emitted: list[tuple[int, int]] = []
        page.ioc_result_selected.connect(lambda ind_id, gen: emitted.append((ind_id, gen)))

        rows = [
            {
                "id": i + 1,
                "ioc_type": "domain" if i % 2 == 0 else "ip",
                "value_norm": f"stress-{i}.example" if i % 2 == 0 else f"198.51.{(i // 250) % 255}.{i % 250}",
                "seen_count": i % 15,
                "max_risk_level": "HIGH" if i % 5 == 0 else "LOW",
                "last_seen": "2026-12-25T12:00:00+00:00",
            }
            for i in range(1000)
        ]

        t0 = time.monotonic()
        page.set_ioc_search_results(
            rows,
            request_generation=page.current_ioc_search_list_generation,
            query="stress",
        )
        elapsed = time.monotonic() - t0
        self.app.processEvents()

        self.assertEqual(page.ioc_search_table.rowCount(), 1000)
        self.assertEqual(emitted, [])
        self.assertLess(elapsed, 4.0, f"1000-row table population exceeded 4s budget: {elapsed:.3f}s")
        self.assertTrue(page.ioc_search_table.updatesEnabled())
        self.assertFalse(page.ioc_search_table.signalsBlocked())

    def test_repeated_theme_switches_and_external_enrichment_consent_paths(self) -> None:
        ind = self.window.ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.222")
        page = self.window.cve_page
        page.ioc_search_input.setText("203.0.113.222")
        page._emit_ioc_search()
        self.assertTrue(
            self._wait_until(
                lambda: (not self.window.busy_registry.is_busy("ioc_search"))
                and page.ioc_search_table.rowCount() == 1
            )
        )
        page.ioc_search_table.selectRow(0)
        self.assertTrue(
            self._wait_until(lambda: not self.window.busy_registry.is_busy("ioc_detail"))
        )

        # 10 consecutive Light/Dark theme toggles
        for i in range(10):
            page.apply_theme(DARK_TOKENS if i % 2 == 0 else LIGHT_TOKENS)
        self.app.processEvents()
        self.assertEqual(page.ioc_search_table.rowCount(), 1)
        for tbl in page.findChildren(QTableWidget):
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)

        # Enable AbuseIPDB and verify reject vs approve consent paths
        self.window.threat_intel_repo.set_source_enabled("abuseipdb", True)
        with (
            patch.object(self.window.threat_credential_store, "has_api_key", return_value=True),
            patch.object(self.window.threat_credential_store, "get_api_key", return_value="fake-abuse-key"),
            patch.object(self.window.external_reputation_client, "lookup") as mock_lookup,
            patch("kalkan_ai.ui.desktop.main_window.ExternalLookupConsentDialog") as mock_dlg_cls,
        ):
            dlg = mock_dlg_cls.return_value
            dlg.DialogCode.Accepted = 1
            dlg.exec.return_value = 0
            dlg.user_consented = False
            page.ioc_enrich_abuseipdb_button.click()
            self.app.processEvents()
            self.assertEqual(mock_lookup.call_count, 0)
            self.assertFalse(self.window.busy_registry.is_busy("ioc_enrichment"))

        mock_res = ExternalReputationResult(
            source_key="abuseipdb",
            verdict="SUSPICIOUS",
            confidence=0.72,
            summary="AbuseIPDB: güven skoru 72",
            details={"abuseConfidenceScore": 72},
        )
        with (
            patch.object(self.window.threat_credential_store, "has_api_key", return_value=True),
            patch.object(self.window.threat_credential_store, "get_api_key", return_value="fake-abuse-key"),
            patch.object(self.window.external_reputation_client, "lookup", return_value=mock_res) as mock_lookup,
            patch("kalkan_ai.ui.desktop.main_window.ExternalLookupConsentDialog") as mock_dlg_cls,
        ):
            dlg = mock_dlg_cls.return_value
            dlg.DialogCode.Accepted = 1
            dlg.exec.return_value = 1
            dlg.user_consented = True
            page.ioc_enrich_abuseipdb_button.click()
            self.assertTrue(
                self._wait_until(
                    lambda: mock_lookup.call_count == 1
                    and (not self.window.busy_registry.is_busy("ioc_enrichment"))
                    and (not self.window.busy_registry.is_busy("ioc_detail"))
                    and page.ioc_search_external_table.rowCount() == 1
                )
            )
            self.assertEqual(page.ioc_search_external_table.item(0, 1).text(), "Şüpheli")
            self.assertEqual(page.selected_ioc_indicator_id, int(ind.id))

    def test_ioc_search_error_updates_status_label_with_generation_guard_cr03(self) -> None:
        """Verifies CR-03 fix: failed async search updates status label and respects list generation."""
        page = self.window.cve_page
        with patch.object(self.window.ioc_repo, "search_indicators", side_effect=RuntimeError("SQLite test error")):
            page.ioc_search_input.setText("boom")
            page._emit_ioc_search()
            self.assertTrue(
                self._wait_until(lambda: not self.window.busy_registry.is_busy("ioc_search"))
            )
        self.assertIn("Arama başarısız:", page.ioc_search_status_label.text())
        self.assertNotIn("aranıyor", page.ioc_search_status_label.text().lower())

        # Stale generation error must NOT overwrite current status label
        stale_gen = page.current_ioc_search_list_generation - 1
        prev_text = page.ioc_search_status_label.text()
        page.set_ioc_search_error("Stale error message", request_generation=stale_gen)
        self.assertEqual(page.ioc_search_status_label.text(), prev_text)

    def test_shared_helpers_defang_all_dots_and_tab1_tab2_alerts_sanitization_parity(self) -> None:
        # Helpers unit checks (defang_all_dots for custom TLDs + type safety)
        self.assertEqual(sanitize_ui_text("evil.invalid", defang_all_dots=True), "evil[.]invalid")
        self.assertEqual(sanitize_ui_text("host.local", defang_all_dots=True), "host[.]local")
        self.assertEqual(sanitize_ui_text("site.onion", defang_all_dots=True), "site[.]onion")
        self.assertEqual(sanitize_ui_text("pay\u200bpal.com", defang_all_dots=True), "paypal[.]com")
        self.assertEqual(safe_int(True, 5), 5)
        self.assertEqual(safe_int("bad", 7), 7)
        self.assertEqual(safe_confidence_pct(float("nan")), "%0")
        self.assertEqual(safe_confidence_pct(True), "%0")
        self.assertEqual(safe_confidence_pct(0.85), "%85")
        self.assertEqual(safe_tags_text(123), "—")
        self.assertEqual(safe_tags_text(["c2\u200b", "phish"]), "c2, phish")

        # Tab 1 (set_feed_entries) & Tab 2 (set_threat_sources) parity
        page = self.window.cve_page
        page.set_feed_entries(
            1,
            [
                {
                    "ioc_type": "domain",
                    "value_norm": "evil\u200b.invalid",
                    "verdict": "MALICIOUS",
                    "confidence": "not-a-float",
                    "summary": "<b>XSS</b>\u202e",
                    "tags": 999,
                }
            ],
        )
        self.assertEqual(page.feed_entries_table.rowCount(), 1)
        self.assertEqual(page.feed_entries_table.item(0, 1).text(), "evil[.]invalid")
        self.assertEqual(page.feed_entries_table.item(0, 3).text(), "%0")
        self.assertEqual(page.feed_entries_table.item(0, 5).text(), "—")

        # AlertsPage.set_ioc_intel() parity
        alerts = self.window.alerts_page
        alerts._selected_indicator_id = 42
        alerts.set_ioc_intel(
            42,
            offline_feed_entries=[
                {"feed_name": "feed\u200b.csv", "verdict": "MALICIOUS", "confidence": "bad", "summary": "\u202e<b>x</b>"}
            ],
            external_enrichments=[
                {"display_name": "VT", "verdict": "SUSPICIOUS", "confidence": float("inf"), "is_stale": False, "summary": "ok\u200b"}
            ],
        )
        self.assertEqual(alerts.ioc_local_feed_table.rowCount(), 1)
        self.assertNotIn("\u200b", alerts.ioc_local_feed_table.item(0, 0).text())
        self.assertEqual(alerts.ioc_local_feed_table.item(0, 2).text(), "%0")
        self.assertEqual(alerts.ioc_external_enrich_table.item(0, 2).text(), "%0")

    def test_async_ioc_detail_error_and_stale_generation_guard_and_busy_release(self) -> None:
        ind = self.window.ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.77")
        page = self.window.cve_page
        page.ioc_search_input.setText("203.0.113.77")
        page._emit_ioc_search()
        self.assertTrue(
            self._wait_until(
                lambda: (not self.window.busy_registry.is_busy("ioc_search"))
                and page.ioc_search_table.rowCount() == 1
            )
        )

        # Async detail error updates header and releases busy cleanly
        with patch.object(
            self.window.ioc_enrichment_service,
            "get_indicator_intel_summary",
            side_effect=RuntimeError("Detay okuma hatası"),
        ):
            page.ioc_search_table.selectRow(0)
            self.assertTrue(
                self._wait_until(lambda: not self.window.busy_registry.is_busy("ioc_detail"))
            )
        self.assertIn("IOC detayı yüklenemedi:", page.ioc_detail_header.text())
        self.assertFalse(page.ioc_detail_progress_bar.isVisible())

        # Stale generation detail error must NOT overwrite current header
        prev_header = page.ioc_detail_header.text()
        page.set_ioc_detail_error(
            int(ind.id),
            "Eski hata",
            request_generation=page.current_ioc_search_detail_generation - 1,
        )
        self.assertEqual(page.ioc_detail_header.text(), prev_header)

    def test_dark_and_light_qss_style_tab_widget_and_subtitle_wordwrap(self) -> None:
        dark_qss = build_stylesheet(DARK_TOKENS)
        light_qss = build_stylesheet(LIGHT_TOKENS)

        # Dark theme MUST explicitly style QTabWidget::pane and QTabBar::tab:selected with dark tokens
        self.assertIn("QTabWidget::pane", dark_qss)
        self.assertIn(f"background-color: {DARK_TOKENS.canvas_start};", dark_qss)
        self.assertIn("QTabBar::tab:selected", dark_qss)
        self.assertIn(f"background-color: {DARK_TOKENS.card_bg};", dark_qss)
        self.assertIn("QScrollBar:vertical", dark_qss)

        # Light theme preserves light surface tokens
        self.assertIn("QTabWidget::pane", light_qss)
        self.assertIn(f"background-color: {LIGHT_TOKENS.canvas_start};", light_qss)

        # Page header subtitle enables wordWrap so it never clips on the right
        subtitles = [
            lbl for lbl in self.window.cve_page.findChildren(type(self.window.cve_page.cache_status_label))
            if lbl.property("role") == "subtitle" and "NVD/CISA KEV" in lbl.text()
        ]
        self.assertEqual(len(subtitles), 1)
        self.assertTrue(subtitles[0].wordWrap())


if __name__ == "__main__":
    unittest.main()
