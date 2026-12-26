"""Offscreen unit tests for PAKET 5C: Live IOC Watchlist & Scheduled Threat Intel Sync."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    WatchlistRepository,
)
from kalkan_ai.incidents.incident_manager import IncidentManager
from kalkan_ai.intelligence.scheduled_intel_sync import (
    IntelSyncSecurityError,
    ScheduledIntelSyncConfig,
    ScheduledIntelSyncService,
    fetch_verified_json,
    validate_intel_sync_url,
)
from kalkan_ai.services.ioc_importer import IocImporter
from kalkan_ai.services.notification_service import NotificationService
from kalkan_ai.services.watchlist_service import WatchlistService
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg5cWatchlistCrudAndCooldown(unittest.TestCase):
    def test_watchlist_crud_importer_bridge_and_active_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "wl.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            repo = WatchlistRepository(db)
            svc = WatchlistService(repo)

            e1 = svc.add_ioc("Evil-C2[.]XYZ", label="apt", note="Beacon domain", severity="CRITICAL")
            self.assertEqual(e1["ioc_type"], "domain")
            self.assertEqual(e1["value_norm"], "evil-c2.xyz")
            self.assertTrue(e1["enabled"])

            # Import directly from IocImporter result
            imp = IocImporter().parse_csv_text("type,value,description\nipv4,198.51.100.42,Bad IP\n")
            added = svc.import_from_result(imp, severity="HIGH", label="csv_feed")
            self.assertEqual(added, 1)
            self.assertEqual(len(svc.list_entries()), 2)

            # Disable e1 -> excluded from enabled_only
            svc.set_enabled(e1["id"], False)
            active = svc.list_entries(enabled_only=True)
            self.assertEqual(len(active), 1)
            self.assertEqual(active[0]["value_norm"], "198.51.100.42")

            # Delete e1
            self.assertTrue(svc.delete_entry(e1["id"]))
            self.assertEqual(len(svc.list_entries()), 1)
            db.close()

    def test_live_matching_incident_creation_and_cooldown_anti_flooding(self):
        now = [1000.0]
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "wl_match.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            inc_repo = IncidentRepository(db)
            an_repo = AnalysisRepository(db)
            inc_mgr = IncidentManager(inc_repo, analysis_repo=an_repo)
            notif_svc = NotificationService()
            received = []
            notif_svc.register_listener(received.append)

            wl_svc = WatchlistService(
                WatchlistRepository(db),
                cooldown_seconds=120.0,
                clock_fn=lambda: now[0],
            )
            wl_svc.add_ioc("198.51.100.99", label="c2", severity="CRITICAL")

            # First hit creates incident + notification
            hits1 = wl_svc.match_iocs(
                ["198.51.100.99"],
                source="active_sentinel",
                incident_manager=inc_mgr,
                notification_service=notif_svc,
            )
            self.assertEqual(len(hits1), 1)
            self.assertFalse(hits1[0].suppressed_by_cooldown)
            self.assertIsNotNone(hits1[0].incident_id)
            self.assertEqual(len(received), 1)

            # Repeat hit within 120s is suppressed (no alert flooding)
            now[0] += 30.0
            hits2 = wl_svc.match_iocs(
                ["198.51.100.99"],
                source="active_sentinel",
                incident_manager=inc_mgr,
                notification_service=notif_svc,
            )
            self.assertEqual(len(hits2), 1)
            self.assertTrue(hits2[0].suppressed_by_cooldown)
            self.assertEqual(len(received), 1)

            # After cooldown expires, alert fires again
            now[0] += 130.0
            hits3 = wl_svc.match_iocs(
                ["198.51.100.99"],
                source="active_sentinel",
                incident_manager=inc_mgr,
                notification_service=notif_svc,
            )
            self.assertFalse(hits3[0].suppressed_by_cooldown)
            self.assertEqual(len(received), 2)
            db.close()


class TestPkg5cScheduledIntelSync(unittest.TestCase):
    def test_opt_in_default_ssrf_3xx_guard_lock_and_cache_preservation(self):
        # Opt-in default is strictly False
        cfg = ScheduledIntelSyncConfig()
        self.assertFalse(cfg.enabled)

        # URL security validation
        for bad_url in (
            "http://services.nvd.nist.gov/rest/json/cves/2.0",
            "https://evil.example.com/feed.json",
            "https://127.0.0.1/feed.json",
        ):
            with self.assertRaises(IntelSyncSecurityError):
                validate_intel_sync_url(bad_url)

        # 3xx redirect rejected (SSRF protection)
        fake_sess = MagicMock()
        resp_302 = MagicMock()
        resp_302.status_code = 302
        fake_sess.get.return_value = resp_302
        with self.assertRaises(IntelSyncSecurityError):
            fetch_verified_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", session=fake_sess)
        fake_sess.get.assert_called_once()
        self.assertIs(fake_sess.get.call_args.kwargs.get("allow_redirects"), False)

        # Cache preserved on network error after a prior successful sync
        call_num = [0]

        def _sync_fn() -> tuple[int, int]:
            call_num[0] += 1
            if call_num[0] == 1:
                return 25, 4
            raise ConnectionError("network offline")

        svc = ScheduledIntelSyncService(sync_fn=_sync_fn)
        # Disabled by default -> skipped
        st_skip = svc.run_once()
        self.assertEqual(st_skip.last_outcome, "skipped_disabled")

        svc.update_config(ScheduledIntelSyncConfig(enabled=True, interval_minutes=180))
        st_ok = svc.run_once()
        self.assertEqual(st_ok.last_outcome, "success")
        self.assertEqual(st_ok.last_cve_count, 25)
        self.assertEqual(st_ok.last_kev_count, 4)
        first_success_ts = st_ok.last_success_at
        self.assertTrue(bool(first_success_ts))

        # Second run fails -> last_success_at and counts preserved
        st_err = svc.run_once()
        self.assertEqual(st_err.last_outcome, "error")
        self.assertEqual(st_err.last_success_at, first_success_ts)
        self.assertEqual(st_err.last_cve_count, 25)
        self.assertIn("network offline", st_err.last_error)

        # Concurrent overlap guard returns skipped_locked
        entered = threading.Event()
        release = threading.Event()

        def _slow_sync() -> tuple[int, int]:
            entered.set()
            release.wait(timeout=2.0)
            return 10, 1

        slow_svc = ScheduledIntelSyncService(
            sync_fn=_slow_sync,
            config=ScheduledIntelSyncConfig(enabled=True, interval_minutes=60),
        )
        t = threading.Thread(target=slow_svc.run_once)
        t.start()
        self.assertTrue(entered.wait(timeout=2.0))
        st_locked = slow_svc.run_once()
        self.assertEqual(st_locked.last_outcome, "skipped_locked")
        release.set()
        t.join(timeout=2.0)


class TestPkg5cUiAndI18n(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_settings_watchlist_and_sync_controls_and_i18n_parity(self):
        root = Path(__file__).resolve().parents[2]
        tr_data = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))

        i18n = I18nManager()
        dlg = SettingsDialog(i18n=i18n)
        try:
            self.assertFalse(dlg.intel_sync_enabled_check.isChecked())
            i18n.set_language("en")
            dlg.retranslate_ui(i18n)
            self.assertEqual(dlg.watchlist_add_button.text(), "Add to Watchlist")
            self.assertIn("NVD / CISA KEV", dlg.intel_sync_enabled_check.text())
        finally:
            cleanup_qt_widgets(dlg)


if __name__ == "__main__":
    unittest.main()
