"""PAKET 2D unit tests: ThemeManager idempotent QSS, stale cache purge, Tab 1-2 bulk fill, AlertsPage debounce."""
from __future__ import annotations

import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QAbstractItemView, QApplication

from kalkan_ai.core.schemas import IocType
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import IocRepository, ThreatIntelRepository
from kalkan_ai.ui.desktop.pages.alerts_page import AlertsPage
from kalkan_ai.ui.desktop.pages.cve_page import CveIntelPage
from kalkan_ai.ui.desktop.theme.theme_manager import ThemeManager
from kalkan_ai.ui.desktop.theme.tokens import ThemeMode
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg2dPerfAndLifecycle(unittest.TestCase):
    """Deterministic offscreen tests for PAKET 2D performance and Qt lifecycle improvements."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_theme_manager_idempotent_noop_switch_and_force(self) -> None:
        tm = ThemeManager(initial_mode=ThemeMode.LIGHT)
        # Reset stylesheet first to guarantee deterministic baseline
        self.app.setStyleSheet("")

        with patch.object(self.app, "setStyleSheet", wraps=self.app.setStyleSheet) as spy_set:
            # First apply sets LIGHT QSS
            tm.apply_theme(self.app, ThemeMode.LIGHT)
            self.assertEqual(spy_set.call_count, 1)
            self.assertIn("QTabWidget::pane", self.app.styleSheet())
            self.assertIn("QScrollArea", self.app.styleSheet())
            self.assertIn("QScrollBar:vertical", self.app.styleSheet())

            # Repeated apply with same mode is a no-op
            tm.apply_theme(self.app, ThemeMode.LIGHT)
            tm.apply_theme(self.app, "light")
            self.assertEqual(spy_set.call_count, 1)

            # force=True bypasses no-op guard
            tm.apply_theme(self.app, ThemeMode.LIGHT, force=True)
            self.assertEqual(spy_set.call_count, 2)

            # Switching to DARK applies dark QSS
            tm.apply_theme(self.app, ThemeMode.DARK)
            self.assertEqual(spy_set.call_count, 3)

            # Repeated DARK is no-op
            tm.apply_theme(self.app, "dark")
            self.assertEqual(spy_set.call_count, 3)

            # Switch back to LIGHT
            tm.apply_theme(self.app, ThemeMode.LIGHT)
            self.assertEqual(spy_set.call_count, 4)

    def test_purge_stale_external_reputation_old_vs_recent_and_clamp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_pkg2d_purge_") as tmp:
            db = DatabaseManager(Path(tmp) / "purge.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            ioc_repo = IocRepository(db)
            ti_repo = ThreatIntelRepository(db)

            old_ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="198.51.100.1")
            recent_stale_ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="198.51.100.2")
            fresh_ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="198.51.100.3")

            now = datetime.now(timezone.utc)
            old_exp = (now - timedelta(days=120)).isoformat(timespec="seconds")
            recent_exp = (now - timedelta(days=10)).isoformat(timespec="seconds")
            fresh_exp = (now + timedelta(days=2)).isoformat(timespec="seconds")

            ti_repo.upsert_enrichment(
                indicator_id=int(old_ind.id),
                source_key="virustotal",
                verdict="MALICIOUS",
                summary="old",
                expires_at=old_exp,
            )
            ti_repo.upsert_enrichment(
                indicator_id=int(recent_stale_ind.id),
                source_key="virustotal",
                verdict="SUSPICIOUS",
                summary="recent stale",
                expires_at=recent_exp,
            )
            ti_repo.upsert_enrichment(
                indicator_id=int(fresh_ind.id),
                source_key="virustotal",
                verdict="BENIGN",
                summary="fresh",
                expires_at=fresh_exp,
            )

            # Huge max_age_days clamps to 3650 -> deletes 0
            self.assertEqual(ti_repo.purge_stale_external_reputation(max_age_days=999_999), 0)

            # Default 90 days deletes ONLY the 120-day-old row
            deleted = ti_repo.purge_stale_external_reputation(max_age_days=90)
            self.assertEqual(deleted, 1)
            self.assertIsNone(ti_repo.get_enrichment(int(old_ind.id), "virustotal"))
            self.assertIsNotNone(ti_repo.get_enrichment(int(recent_stale_ind.id), "virustotal"))
            self.assertIsNotNone(ti_repo.get_enrichment(int(fresh_ind.id), "virustotal"))

            # Non-positive max_age_days clamps to 1 -> deletes 10-day-old row, preserves fresh row
            deleted2 = ti_repo.purge_stale_external_reputation(max_age_days=0)
            self.assertEqual(deleted2, 1)
            self.assertIsNone(ti_repo.get_enrichment(int(recent_stale_ind.id), "virustotal"))
            self.assertIsNotNone(ti_repo.get_enrichment(int(fresh_ind.id), "virustotal"))

    def test_cve_page_tab1_tab2_bulk_population_restores_flags_and_readonly(self) -> None:
        page = CveIntelPage()
        try:
            imports = [
                {
                    "id": i + 1,
                    "feed_name": f"feed_{i}.csv",
                    "feed_format": "CSV",
                    "record_count": 10,
                    "skipped_count": 0,
                    "imported_at": "2026-12-25T10:00:00+00:00",
                    "imported_by": "desktop_user",
                }
                for i in range(50)
            ]
            entries = [
                {
                    "ioc_type": "domain",
                    "value_norm": f"bad-{i}.example",
                    "verdict": "MALICIOUS",
                    "confidence": 0.9,
                    "summary": "test",
                    "tags": ["phish"],
                }
                for i in range(100)
            ]
            sources = [
                {
                    "source_key": f"src_{i}",
                    "display_name": f"Kaynak {i}",
                    "source_type": "EXTERNAL_REPUTATION",
                    "enabled": False,
                    "requires_api_key": True,
                    "api_key_status": "Ayarlanmamış",
                    "last_success_at": "",
                    "last_error_summary": "",
                }
                for i in range(10)
            ]

            page.set_feed_imports(imports)
            page._selected_feed_import_id = 1
            page.set_feed_entries(1, entries)
            page.set_threat_sources(sources)

            self.assertEqual(page.feed_imports_table.rowCount(), 50)
            self.assertEqual(page.feed_entries_table.rowCount(), 100)
            self.assertEqual(page.sources_table.rowCount(), 10)

            for tbl in (page.feed_imports_table, page.feed_entries_table, page.sources_table):
                self.assertTrue(tbl.updatesEnabled())
                self.assertFalse(tbl.signalsBlocked())
                self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        finally:
            cleanup_qt_widgets(page)

    def test_alerts_page_search_debounce_enter_flush_and_close_timer_cleanup(self) -> None:
        page = AlertsPage()
        try:
            records = [
                {
                    "id": "INC-20261225-0001",
                    "created_at": "2026-12-25T10:00:00+00:00",
                    "risk_level": "CRITICAL",
                    "risk_score": 90,
                    "source": "IMAP",
                    "summary": "Alpha phishing alert",
                    "status_code": "NEW",
                    "related_ids": [],
                    "analyst_notes": "",
                    "result": {},
                },
                {
                    "id": "INC-20261225-0002",
                    "created_at": "2026-12-25T10:01:00+00:00",
                    "risk_level": "MEDIUM",
                    "risk_score": 45,
                    "source": "Manual",
                    "summary": "Beta suspicious link",
                    "status_code": "INVESTIGATING",
                    "related_ids": [],
                    "analyst_notes": "",
                    "result": {},
                },
            ]
            page.set_records(records)
            self.assertEqual(page.table.rowCount(), 2)

            with patch.object(page, "_render_table", wraps=page._render_table) as spy_render:
                # Rapid typing coalesces into a single debounced render
                for partial in ("A", "Al", "Alp", "Alph", "Alpha"):
                    page.search_input.setText(partial)
                self.assertTrue(page._search_debounce_timer.isActive())
                self.assertEqual(spy_render.call_count, 0)

                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and spy_render.call_count == 0:
                    self.app.processEvents()
                    time.sleep(0.01)

                self.assertEqual(spy_render.call_count, 1)
                self.assertEqual(page.table.rowCount(), 1)
                self.assertFalse(page._search_debounce_timer.isActive())

                # Enter flushes immediately without waiting for timer
                page.search_input.setText("Beta")
                self.assertTrue(page._search_debounce_timer.isActive())
                page.search_input.returnPressed.emit()
                self.assertFalse(page._search_debounce_timer.isActive())
                self.assertEqual(spy_render.call_count, 2)
                self.assertEqual(page.table.rowCount(), 1)

            # Closing page stops any active debounce timer
            page.search_input.setText("Alpha")
            self.assertTrue(page._search_debounce_timer.isActive())
            page.close()
            self.assertFalse(page._search_debounce_timer.isActive())
        finally:
            cleanup_qt_widgets(page)


if __name__ == "__main__":
    unittest.main()
