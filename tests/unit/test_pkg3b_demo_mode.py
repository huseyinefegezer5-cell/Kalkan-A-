"""Offscreen unit tests for FAZ 1 / PAKET 3B: One-Click Isolated Demo / Sample Data Mode."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.resources import resource_path
from kalkan_ai.core.schemas import IncidentStatus, RiskLevel
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import ThemeMode
from tests.qt_cleanup import cleanup_qt_widgets


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class TestPkg3bDemoMode(unittest.TestCase):
    """Deterministic offscreen verification for isolated Demo Mode lifecycle, safety, and UI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3b_live_")
        self.live_dir = Path(self._tmp.name)
        self.cfg = AppConfig(data_dir=self.live_dir)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    def _create_window(self) -> KalkanWindow:
        win = KalkanWindow(config=self.cfg, auto_check_status=False, enable_tray=False)
        self.win = win
        return win

    # 1. Gerçek DB Bütünlüğü (SHA-256 Kanıtı)
    def test_real_db_sha256_unchanged_after_demo_mutations(self) -> None:
        win = self._create_window()

        # Seed a real live analysis + incident so we prove live records & bytes remain untouched.
        live_anl = win.analysis_repo.create(
            analysis_id="ANL-LIVE-001",
            source_type="manual",
            source_label="Canlı Kayıt",
            raw_text_for_hash="Canlı kullanıcı mesajı örneği.",
            risk_score=65,
            risk_level=RiskLevel.HIGH,
            analysis_method="Ön Tarama",
        )
        live_inc = win.incident_repo.create(
            incident_id="INC-LIVE-001",
            analysis_id=live_anl.id,
            source="Canlı Kayıt",
            risk_score=65,
            risk_level=RiskLevel.HIGH,
            status=IncidentStatus.NEW,
            summary="Canlı kullanıcı olayı",
            analyst_notes="Canlı orijinal not",
        )
        win._reload_all_views()

        # Capture exact SHA-256 of live SQLite file (and WAL sidecar if present) before Demo Mode.
        live_db_path = self.cfg.db_path
        live_wal_path = Path(f"{live_db_path}-wal")
        before_sha = _sha256_file(live_db_path)
        before_wal_sha = _sha256_file(live_wal_path) if live_wal_path.exists() else None

        self.assertTrue(win.demo_controller.enter_demo())
        self.assertTrue(win.demo_controller.is_demo_active)
        self.assertNotEqual(win.db_path.resolve(), live_db_path.resolve())

        # Perform write mutations inside Demo Mode (status transition, analyst note, tag, language & theme).
        win.acknowledge_incident("INC-DEMO-001")
        win.add_incident_note("INC-DEMO-001", "Demo içinde eklenen analist notu")
        win.add_incident_tag("INC-DEMO-001", "demo-triage-tag")
        win.i18n_controller.set_language("en")
        win.theme_manager.set_mode(ThemeMode.DARK)
        win.i18n_controller.set_language("tr")
        win.theme_manager.set_mode(ThemeMode.LIGHT)

        demo_inc = win.incident_repo.get("INC-DEMO-001")
        self.assertIsNotNone(demo_inc)
        assert demo_inc is not None
        self.assertEqual(demo_inc.status, IncidentStatus.INVESTIGATING)
        self.assertIn("Demo içinde eklenen analist notu", demo_inc.analyst_notes)

        self.assertTrue(win.demo_controller.exit_demo())
        self.assertFalse(win.demo_controller.is_demo_active)
        self.assertEqual(win.db_path.resolve(), live_db_path.resolve())

        # Verify byte-for-byte SHA-256 identity of real SQLite file (and WAL sidecar if present).
        after_sha = _sha256_file(live_db_path)
        after_wal_sha = _sha256_file(live_wal_path) if live_wal_path.exists() else None
        self.assertEqual(before_sha, after_sha)
        self.assertEqual(before_wal_sha, after_wal_sha)

        # Verify live records remain intact and zero demo records leaked into live DB.
        live_incidents = win.incident_repo.list_incidents(limit=50)
        self.assertEqual([i.id for i in live_incidents], [live_inc.id])
        self.assertEqual(live_incidents[0].status, IncidentStatus.NEW)
        self.assertEqual(live_incidents[0].analyst_notes, "Canlı orijinal not")
        self.assertIsNone(win.incident_repo.get("INC-DEMO-001"))

    # 2. Ekran ve Veri Doğrulaması (+ Demo Modunda Ağ/IMAP Engeli)
    def test_demo_populates_all_screens_and_restores_live_views_on_exit(self) -> None:
        win = self._create_window()
        self.assertEqual(len(win._alert_records_cache), 0)
        self.assertEqual(len(win._analysis_logs_cache), 0)

        self.assertTrue(win.demo_controller.enter_demo())
        # Idempotent re-entry returns True without creating a second demo dir
        first_demo_dir = win.demo_controller.demo_dir_path
        self.assertTrue(win.demo_controller.enter_demo())
        self.assertEqual(win.demo_controller.demo_dir_path, first_demo_dir)

        # AlertsPage: NEW, INVESTIGATING, RESOLVED present
        statuses = {rec["status_code"] for rec in win._alert_records_cache}
        self.assertEqual(statuses, {"NEW", "INVESTIGATING", "RESOLVED"})
        self.assertEqual(win.alerts_page.table.rowCount(), 3)

        # SocLogsPage: 4 seeded analyses (CRITICAL, HIGH, MEDIUM, SAFE)
        self.assertEqual(len(win._analysis_logs_cache), 4)
        self.assertEqual(win.logs_page.table.rowCount(), 4)
        self.assertIn("DEMO", win.logs_page.location_label.text())

        # CveIntelPage: CVEs (including CISA KEV), offline feed imports, external enrichment cache, RFC 2606/5737 IOCs
        self.assertGreaterEqual(len(win._cve_records), 3)
        self.assertTrue(any(bool(c.get("kev_listed")) for c in win._cve_records))
        self.assertEqual(win.cve_page.table.rowCount(), len(win._cve_records))
        self.assertGreaterEqual(len(win.threat_intel_repo.list_feed_imports(limit=20)), 1)

        indicators = win.ioc_repo.search_indicators(query="", limit=50)
        self.assertGreaterEqual(len(indicators), 6)
        demo_values = {ind.value_norm for ind in indicators}
        self.assertIn("login-verify.evil.example", demo_values)
        self.assertIn("198.51.100.42", demo_values)
        self.assertIn("203.0.113.77", demo_values)

        ip_ind = next(i for i in indicators if i.value_norm == "198.51.100.42")
        self.assertGreaterEqual(len(win.threat_intel_repo.list_feed_entries_for_indicator(int(ip_ind.id or 0))), 1)
        self.assertGreaterEqual(len(win.threat_intel_repo.list_enrichments_for_indicator(int(ip_ind.id or 0))), 1)

        # Phishing overview Bento cards reflect demo counts
        self.assertEqual(win.phishing_page.card_history.metric_label.text(), "4")
        self.assertEqual(win.phishing_page.card_alerts.metric_label.text(), "2")  # NEW + INVESTIGATING
        self.assertEqual(win.phishing_page.card_system.metric_label.text(), "3")

        # Network & IMAP live calls are safely blocked in Demo Mode
        with patch("kalkan_ai.ui.desktop.main_window.test_imap_connection") as mock_imap_test, patch(
            "kalkan_ai.ui.desktop.main_window.fetch_recent_emails"
        ) as mock_imap_fetch, patch(
            "kalkan_ai.ui.desktop.main_window.ExternalLookupConsentDialog"
        ) as mock_consent:
            win.test_imap()
            win.scan_imap_inbox()
            win.request_external_ioc_enrichment(int(ip_ind.id or 0), "abuseipdb")
            mock_imap_test.assert_not_called()
            mock_imap_fetch.assert_not_called()
            mock_consent.assert_not_called()

        # Exit restores live views completely
        self.assertTrue(win.demo_controller.exit_demo())
        self.assertEqual(len(win._alert_records_cache), 0)
        self.assertEqual(len(win._analysis_logs_cache), 0)
        self.assertEqual(win.alerts_page.table.rowCount(), 0)
        self.assertEqual(win.logs_page.table.rowCount(), 0)
        self.assertEqual(win.cve_page.table.rowCount(), 0)
        self.assertEqual(win.phishing_page.card_history.metric_label.text(), "0")
        self.assertNotIn("DEMO (izole", win.logs_page.location_label.text())

    # 3. Meşguliyet Koruması (any_busy)
    def test_enter_demo_blocked_when_background_task_busy(self) -> None:
        win = self._create_window()
        win.busy_registry.set_busy("phishing", True, "Analiz yürütülüyor…")

        entered = win.demo_controller.enter_demo()
        self.assertFalse(entered)
        self.assertFalse(win.demo_controller.is_demo_active)
        self.assertIsNone(win.demo_controller.demo_dir_path)
        self.assertTrue(win.topbar.demo_banner.isHidden())

        # Once background work finishes, entering Demo Mode succeeds cleanly.
        win.busy_registry.set_busy("phishing", False)
        self.assertTrue(win.demo_controller.enter_demo())
        self.assertTrue(win.demo_controller.is_demo_active)

    # 4. Windows-Güvenli Temizlik (exit_demo + closeEvent)
    def test_windows_safe_temp_dir_cleanup_on_exit_and_close(self) -> None:
        win = self._create_window()
        win.email_timer.start()
        self.assertTrue(win.email_timer.isActive())

        # First cycle: explicit exit_demo()
        self.assertTrue(win.demo_controller.enter_demo())
        self.assertFalse(win.email_timer.isActive())  # paused while in demo mode
        demo_dir_1 = win.demo_controller.demo_dir_path
        self.assertIsNotNone(demo_dir_1)
        assert demo_dir_1 is not None
        self.assertTrue(demo_dir_1.exists())
        self.assertTrue((demo_dir_1 / "kalkan_demo.sqlite3").exists())

        self.assertTrue(win.demo_controller.exit_demo())
        self.assertFalse(demo_dir_1.exists())
        self.assertTrue(win.email_timer.isActive())  # restored after exiting demo
        # Idempotent second exit call
        self.assertFalse(win.demo_controller.exit_demo())

        # Second cycle: window closeEvent() cleans up active demo temp dir without lock errors
        self.assertTrue(win.demo_controller.enter_demo())
        demo_dir_2 = win.demo_controller.demo_dir_path
        self.assertIsNotNone(demo_dir_2)
        assert demo_dir_2 is not None
        self.assertTrue(demo_dir_2.exists())

        win.close()
        self.app.processEvents()
        self.assertFalse(win.demo_controller.is_demo_active)
        self.assertFalse(demo_dir_2.exists())

    # 5. i18n & retranslate_ui Durum Koruması
    def test_demo_banner_preserves_active_state_across_tr_en_tr_switches(self) -> None:
        win = self._create_window()
        self.assertTrue(win.topbar.demo_banner.isHidden())

        self.assertTrue(win.demo_controller.enter_demo())
        self.assertTrue(win.topbar.is_demo_active)
        self.assertFalse(win.topbar.demo_banner.isHidden())
        self.assertIn("DEMO MODU", win.topbar.demo_banner_label.text())
        self.assertEqual(win.topbar.demo_exit_button.text(), "Demo'dan Çık")

        # Switch TR -> EN while Demo Mode is active
        win.i18n_controller.set_language("en")
        self.assertTrue(win.topbar.is_demo_active)
        self.assertFalse(win.topbar.demo_banner.isHidden())
        self.assertEqual(
            win.topbar.demo_banner_label.text(),
            "DEMO MODE — Isolated Sample Data (Real Database Protected)",
        )
        self.assertEqual(win.topbar.demo_exit_button.text(), "Exit Demo")
        dlg = win.open_settings_dialog()
        self.assertEqual(dlg.demo_toggle_button.text(), "Exit Demo")

        # Switch theme Dark -> Light while Demo Mode is active
        win.theme_manager.set_mode(ThemeMode.DARK)
        self.assertFalse(win.topbar.demo_banner.isHidden())
        win.theme_manager.set_mode(ThemeMode.LIGHT)
        self.assertFalse(win.topbar.demo_banner.isHidden())

        # Switch EN -> TR while Demo Mode is still active
        win.i18n_controller.set_language("tr")
        self.assertTrue(win.topbar.is_demo_active)
        self.assertFalse(win.topbar.demo_banner.isHidden())
        self.assertEqual(
            win.topbar.demo_banner_label.text(),
            "DEMO MODU — İzole Örnek Veri (Gerçek Veritabanı Korunuyor)",
        )
        self.assertEqual(win.topbar.demo_exit_button.text(), "Demo'dan Çık")

    # 6. Sözlük Paritesi & Offscreen Yaşam Döngüsü Güvenliği
    def test_locale_key_parity_and_offscreen_signal_teardown(self) -> None:
        tr_path = resource_path("kalkan_ai", "locales", "tr.json")
        en_path = resource_path("kalkan_ai", "locales", "en.json")
        tr_data = json.loads(tr_path.read_text(encoding="utf-8"))
        en_data = json.loads(en_path.read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))

        for required_key in (
            "demo.banner_text",
            "demo.busy_blocked",
            "demo.button_enter",
            "demo.button_exit",
            "demo.entered_toast",
            "demo.exited_toast",
            "demo.network_disabled",
            "demo.tooltip_enter",
            "demo.tooltip_exit",
        ):
            self.assertIn(required_key, tr_data)
            self.assertIn(required_key, en_data)
            self.assertTrue(str(tr_data[required_key]).strip())
            self.assertTrue(str(en_data[required_key]).strip())

        # Ensure standalone I18nManager resolves demo keys cleanly in both languages
        mgr = I18nManager(language="en")
        self.assertIn("DEMO MODE", mgr.tr("demo.banner_text"))

        # Verify zero stale signal / RuntimeError after widget teardown via cleanup_qt_widgets
        from kalkan_ai.ui.desktop.controllers.demo_controller import DemoModeController
        from kalkan_ai.ui.desktop.widgets.topbar import TopStatusBar

        win = self._create_window()
        self.assertTrue(win.demo_controller.enter_demo())
        demo_dir = win.demo_controller.demo_dir_path
        cleanup_qt_widgets(win)
        self.win = None
        if demo_dir is not None:
            self.assertFalse(demo_dir.exists())

        # Standalone controller disconnected before TopStatusBar deletion must emit cleanly with zero RuntimeError
        standalone_bar = TopStatusBar()
        standalone_ctrl = DemoModeController(window=None, parent=None)
        standalone_ctrl.demo_mode_changed.connect(standalone_bar.set_demo_mode)
        standalone_ctrl.disconnect_all()
        cleanup_qt_widgets(standalone_bar)
        standalone_ctrl.demo_mode_changed.emit(True)
        standalone_ctrl.demo_mode_changed.emit(False)


if __name__ == "__main__":
    unittest.main()
