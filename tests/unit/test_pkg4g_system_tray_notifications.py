"""PAKET 4G unit tests: System Tray manager, SmartNotificationEngine, closeEvent matrix, persistence & i18n."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import SettingsRepository
from kalkan_ai.ui.desktop.controllers.ui_state import (
    TRAY_SETTINGS_KEY,
    TrayPreferencesController,
    TrayPreferencesState,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.tray_manager import SmartNotificationEngine, TrayManager
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg4gSmartNotificationEngine(unittest.TestCase):
    """Verify severity threshold, cooldown deduplication, spam cap, disabled mode, and text sanitization."""

    def test_severity_threshold_cooldown_spam_cap_and_sanitization(self) -> None:
        now = [1000.0]
        eng = SmartNotificationEngine(
            enabled=True,
            cooldown_seconds=120.0,
            max_per_window=3,
            rate_window_seconds=300.0,
            clock=lambda: now[0],
        )

        # Low / medium / info / safe are silently suppressed
        for lvl in ("low", "medium", "info", "safe"):
            dec = eng.evaluate("Test", "Body", severity=lvl, event_key=f"k-{lvl}")
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason, "below_threshold")

        # High alert allowed & sanitized (BiDi removed, URL defanged)
        d1 = eng.evaluate(
            "Kritik\u202e Uyarı",
            "Şüpheli adres: https://evil.example/login",
            severity="high",
            event_key="inc:1",
        )
        self.assertTrue(d1.allowed)
        self.assertNotIn("\u202e", d1.title)
        self.assertIn("hxxps://evil[.]example/login", d1.message)

        # Same event_key inside 120s cooldown -> suppressed
        now[0] += 30.0
        d2 = eng.evaluate("Tekrar", "Aynı olay", severity="critical", event_key="inc:1")
        self.assertFalse(d2.allowed)
        self.assertEqual(d2.reason, "cooldown")

        # Distinct event_keys allowed up to max_per_window=3
        d3 = eng.evaluate("Olay 2", "Mesaj 2", severity="critical", event_key="inc:2")
        self.assertTrue(d3.allowed)
        d4 = eng.evaluate("Olay 3", "Mesaj 3", severity="high", event_key="inc:3")
        self.assertTrue(d4.allowed)

        # 4th notification inside 300s window hits rate limit
        d5 = eng.evaluate("Olay 4", "Mesaj 4", severity="critical", event_key="inc:4")
        self.assertFalse(d5.allowed)
        self.assertEqual(d5.reason, "rate_limited")

        # After sliding window advances past 300s, same key & new keys work again
        now[0] += 310.0
        d6 = eng.evaluate("Olay 1 Tekrar", "Artık izinli", severity="high", event_key="inc:1")
        self.assertTrue(d6.allowed)

        # Disabled engine blocks even critical alerts
        eng.configure(enabled=False)
        d7 = eng.evaluate("Kapalı", "Mesaj", severity="critical", event_key="inc:disabled")
        self.assertFalse(d7.allowed)
        self.assertEqual(d7.reason, "disabled")


class TestPkg4gTrayManagerWindowAndPersistence(unittest.TestCase):
    """Verify offscreen safety, closeEvent matrix, SettingsDialog persistence, and TR/EN retranslate_ui."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_offscreen_tray_manager_safe_startup_retranslate_and_shutdown(self) -> None:
        mgr = TrayManager(i18n=I18nManager(language="tr"), enable_tray=True)
        # Offscreen mode safely degrades without crashing or creating a dangling tray icon
        self.assertFalse(mgr.is_available)
        self.assertFalse(mgr.is_active)
        self.assertEqual(mgr.show_hide_action.text(), "Göster / Gizle")
        self.assertEqual(mgr.alerts_action.text(), "Olaylar")
        self.assertIn("Kapalı", mgr.sentinel_status_action.text())
        self.assertEqual(mgr.quit_action.text(), "Tamamen Çık")

        mgr.set_sentinel_status("watching")
        self.assertIn("İzleniyor", mgr.sentinel_status_action.text())

        mgr.retranslate_ui(I18nManager(language="en"))
        self.assertEqual(mgr.show_hide_action.text(), "Show / Hide")
        self.assertEqual(mgr.alerts_action.text(), "Incidents")
        self.assertEqual(mgr.sentinel_status_action.text(), "Active Sentinel: Watching")
        self.assertEqual(mgr.quit_action.text(), "Quit Completely")

        mgr.shutdown()
        self.assertFalse(mgr.is_active)

    def test_close_event_matrix_and_settings_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_4g_win_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                # Default preference is False (standard close behavior preserved)
                self.assertFalse(win.tray_prefs.current.minimize_to_tray_on_close)
                self.assertTrue(win.tray_prefs.current.smart_notifications_enabled)
                self.assertEqual(win.tray_prefs.current.notification_cooldown_seconds, 120)

                # Inject an active mock tray icon to test full closeEvent behavior matrix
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
                win.tray_manager.quit_requested.connect(win.request_full_quit)
                win.tray_prefs.preferences_changed.connect(win.tray_manager.update_preferences)
                self.assertTrue(win.tray_manager.is_active)

                # Update via SettingsDialog -> persists to SettingsRepository
                dlg = win.open_settings_dialog()
                self.app.processEvents()
                dlg.minimize_to_tray_check.setChecked(True)
                dlg.notification_cooldown_spin.setValue(90)
                self.app.processEvents()
                self.assertTrue(win.tray_prefs.current.minimize_to_tray_on_close)
                self.assertEqual(win.tray_prefs.current.notification_cooldown_seconds, 90)
                persisted = win.settings_repo.get(TRAY_SETTINGS_KEY)
                self.assertTrue(persisted["minimize_to_tray_on_close"])
                self.assertEqual(persisted["notification_cooldown_seconds"], 90)

                # Smart notification sends through mock tray for high severity & updates tooltip on EN switch
                dec = win.tray_manager.notify("Kritik Tehdit", "https://bad.example/x", severity="critical", event_key="e1")
                self.assertTrue(dec.allowed)
                fake_tray.showMessage.assert_called_once()
                win.i18n_controller.set_language("en")
                self.app.processEvents()
                fake_tray.setToolTip.assert_called_with("Kalkan AI | Local SOC")
                self.assertEqual(dlg.minimize_to_tray_check.text(), "Minimize to system tray when window is closed")
                dlg.close()

                # Matrix Case 1: minimize_to_tray=True + tray active + _force_quit=False -> hides & ignores close
                win.show()
                self.app.processEvents()
                ev1 = QCloseEvent()
                win.closeEvent(ev1)
                self.assertFalse(ev1.isAccepted())
                self.assertTrue(win.isHidden())
                self.assertTrue(win.tray_manager.is_active)

                # Matrix Case 2: minimize_to_tray=False -> accepts close
                win.tray_prefs.update(
                    TrayPreferencesState(
                        minimize_to_tray_on_close=False,
                        smart_notifications_enabled=True,
                        notification_cooldown_seconds=90,
                    )
                )
                win.show()
                self.app.processEvents()
                ev2 = QCloseEvent()
                win.closeEvent(ev2)
                self.assertTrue(ev2.isAccepted())
            finally:
                cleanup_qt_widgets(win)

            # Matrix Case 3: Reloaded KalkanWindow restores persisted tray settings; request_full_quit forces close
            # Persist minimize=True directly first
            db = DatabaseManager(cfg.db_path)
            s_repo = SettingsRepository(db)
            TrayPreferencesController(settings_repo=s_repo).update(
                TrayPreferencesState(
                    minimize_to_tray_on_close=True,
                    smart_notifications_enabled=True,
                    notification_cooldown_seconds=60,
                )
            )
            win2 = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                self.assertTrue(win2.tray_prefs.current.minimize_to_tray_on_close)
                self.assertEqual(win2.tray_prefs.current.notification_cooldown_seconds, 60)

                fake_tray2 = MagicMock()
                fake_tray2.isVisible.return_value = True
                win2.tray_manager.shutdown()
                win2.tray_manager = TrayManager(
                    i18n=win2.i18n_controller.i18n,
                    preferences=win2.tray_prefs.current,
                    enable_tray=True,
                    tray_icon=fake_tray2,
                )
                win2._force_quit = True
                ev3 = QCloseEvent()
                win2.closeEvent(ev3)
                self.assertTrue(ev3.isAccepted())
                fake_tray2.hide.assert_called_once()
            finally:
                cleanup_qt_widgets(win2)

    def test_p2_distinct_incidents_with_same_title_do_not_collide_in_cooldown(self):
        """Regression test for P2-07: distinct high/critical incidents sharing title must not suppress each other."""
        from kalkan_ai.services.notification_service import NotificationPayload

        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                fake_tray = MagicMock()
                fake_tray.isVisible.return_value = True
                win.tray_manager.shutdown()
                win.tray_manager = TrayManager(
                    i18n=win.i18n_controller.i18n,
                    preferences=TrayPreferencesState(
                        minimize_to_tray_on_close=False,
                        smart_notifications_enabled=True,
                        notification_cooldown_seconds=120,
                    ),
                    enable_tray=True,
                    tray_icon=fake_tray,
                )
                same_title = "Kalkan AI · Kritik Risk Tespit Edildi"
                p1 = NotificationPayload(
                    level="critical",
                    title=same_title,
                    message="Olay 1",
                    source="email",
                    analysis_id="ANL-1",
                    incident_id="INC-20261226-AAA111",
                    risk_score=95,
                    risk_level="CRITICAL",
                    deduplicated=False,
                    suppressed_by_allowlist=False,
                    created_at="2026-12-26T10:00:00Z",
                )
                p2 = NotificationPayload(
                    level="critical",
                    title=same_title,
                    message="Olay 2",
                    source="email",
                    analysis_id="ANL-2",
                    incident_id="INC-20261226-BBB222",
                    risk_score=96,
                    risk_level="CRITICAL",
                    deduplicated=False,
                    suppressed_by_allowlist=False,
                    created_at="2026-12-26T10:00:05Z",
                )
                win._on_service_notification(p1)
                win._on_service_notification(p2)
                self.assertEqual(fake_tray.showMessage.call_count, 2)
                # Duplicate of p1 within 120s IS still suppressed
                win._on_service_notification(p1)
                self.assertEqual(fake_tray.showMessage.call_count, 2)
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
