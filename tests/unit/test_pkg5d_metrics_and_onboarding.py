"""Offscreen unit tests for PAKET 5D: SOC Metrics Dashboard & 3-Step Onboarding Wizard."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig, LLM_BACKEND_LLAMA_SERVER, LLM_BACKEND_OLLAMA
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import CveRepository, IncidentRepository, WatchlistRepository
from kalkan_ai.endpoint.hardware_probe import RawHardwareSnapshot
from kalkan_ai.services.hardware_profile import HardwareProfileService
from kalkan_ai.services.local_rag_index import LocalRagIndex
from kalkan_ai.services.soc_metrics_service import SocMetricsService
from kalkan_ai.services.watchlist_service import WatchlistService
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.widgets.onboarding_dialog import OnboardingWizardDialog
from kalkan_ai.ui.desktop.widgets.soc_metrics_card import SocMetricsSummaryCard
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg5dSocMetrics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_empty_state_metrics_and_populated_mttr_mitre_watchlist_rag(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "metrics.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            metrics_svc = SocMetricsService(db)

            # Empty DB produces clean empty state
            empty = metrics_svc.compute_snapshot()
            self.assertTrue(empty.is_empty)
            self.assertEqual(empty.total_incidents, 0)
            self.assertIsNone(empty.mttr_minutes)

            card = SocMetricsSummaryCard()
            i18n = I18nManager()
            try:
                card.retranslate_ui(i18n)
                card.set_snapshot(empty)
                self.assertIn("Henüz SOC kaydı yok", card.cases_kpi_label.text())

                # Populate incidents (1 open, 1 closed with 60m MTTR), watchlist match, and RAG doc
                inc_repo = IncidentRepository(db)
                inc_open = inc_repo.create(
                    source="email",
                    risk_score=85,
                    summary="Urgent phishing link verify account password",
                )
                inc_closed = inc_repo.create(
                    source="event_log",
                    risk_score=90,
                    summary="PowerShell DownloadString IEX cradle detected",
                )
                with db.transaction() as conn:
                    conn.execute(
                        "UPDATE incidents SET created_at = '2026-12-26T10:00:00+00:00', "
                        "case_status = 'closed', status = 'RESOLVED', "
                        "case_updated_at = '2026-12-26T11:00:00+00:00', "
                        "updated_at = '2026-12-26T11:00:00+00:00' WHERE id = ?",
                        (inc_closed.id,),
                    )

                wl = WatchlistService(WatchlistRepository(db))
                e = wl.add_ioc("198.51.100.55", severity="HIGH")
                wl.match_iocs(["198.51.100.55"], source="test")

                rag = LocalRagIndex(db, incident_repo=inc_repo, cve_repo=CveRepository(db))
                rag.upsert_document(source_type="incident", source_id=inc_open.id, title="T", body="B")

                snap = metrics_svc.compute_snapshot()
                self.assertFalse(snap.is_empty)
                self.assertEqual(snap.total_incidents, 2)
                self.assertEqual(snap.open_and_investigating, 1)
                self.assertEqual(snap.case_status_counts["closed"], 1)
                self.assertAlmostEqual(snap.mttr_minutes or 0.0, 60.0, places=1)
                self.assertEqual(snap.watchlist_active_entries, 1)
                self.assertEqual(snap.watchlist_total_matches, 1)
                self.assertEqual(snap.rag_total_documents, 1)
                self.assertGreaterEqual(len(snap.top_mitre_techniques), 1)

                card.set_snapshot(snap)
                self.assertIn("1 / 2", card.cases_kpi_label.text())
                i18n.set_language("en")
                card.retranslate_ui(i18n)
                self.assertEqual(card.title_label.text(), "SOC Metrics Summary")
                self.assertIn("Open/Investigating", card.cases_kpi_label.text())
            finally:
                cleanup_qt_widgets(card)
                db.close()

    def test_demo_mode_metrics_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            live_db = DatabaseManager(Path(tmp) / "live.sqlite3")
            demo_db = DatabaseManager(Path(tmp) / "demo.sqlite3")
            MigrationRunner(live_db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            MigrationRunner(demo_db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            IncidentRepository(demo_db).create(source="demo", risk_score=90, summary="Demo only")

            live_snap = SocMetricsService(live_db).compute_snapshot()
            demo_snap = SocMetricsService(demo_db).compute_snapshot()
            self.assertEqual(live_snap.total_incidents, 0)
            self.assertEqual(demo_snap.total_incidents, 1)
            live_db.close()
            demo_db.close()


class TestPkg5dOnboardingWizardAndI18n(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_three_step_onboarding_transitions_retranslate_and_window_sync(self):
        # Verify tr.json == en.json parity
        root = Path(__file__).resolve().parents[2]
        tr_data = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))

        hw_svc = HardwareProfileService(
            probe_fn=lambda: RawHardwareSnapshot(
                total_ram_gb=16.0,
                available_ram_gb=10.0,
                gpu_name="NVIDIA RTX 4060",
                gpu_vram_gb=8.0,
                gpu_vendor="nvidia",
                cpu_cores=8,
            )
        )
        i18n = I18nManager()
        wiz = OnboardingWizardDialog(hardware_service=hw_svc, i18n=i18n)
        try:
            self.assertEqual(wiz.current_step, 0)
            self.assertFalse(wiz.back_button.isEnabled())
            self.assertFalse(wiz.intel_sync_check.isChecked())  # opt-in default False

            wiz.go_next()
            self.assertEqual(wiz.current_step, 1)
            idx_ls = wiz.backend_combo.findData(LLM_BACKEND_LLAMA_SERVER)
            self.assertGreaterEqual(idx_ls, 0)
            wiz.backend_combo.setCurrentIndex(idx_ls)

            wiz.go_next()
            self.assertEqual(wiz.current_step, 2)
            wiz.minimize_to_tray_check.setChecked(True)

            # Retranslate TR -> EN preserves step and selections
            i18n.set_language("en")
            wiz.retranslate_ui(i18n)
            self.assertEqual(wiz.current_step, 2)
            self.assertEqual(wiz.finish_button.text(), "Finish")
            self.assertEqual(wiz.step_indicator_label.text(), "Step 3 / 3")

            received: list[dict] = []
            wiz.onboarding_completed.connect(received.append)
            prefs = wiz.finish_wizard()
            self.assertEqual(len(received), 1)
            self.assertEqual(prefs["llm_backend"], LLM_BACKEND_LLAMA_SERVER)
            self.assertTrue(prefs["minimize_to_tray_on_close"])
            self.assertFalse(prefs["intel_sync_enabled"])
        finally:
            cleanup_qt_widgets(wiz)

        # Verify KalkanWindow.open_onboarding_wizard() syncs backend & tray prefs cleanly
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                win.hardware_profile_service = hw_svc
                win.refresh_status = MagicMock()
                dlg = win.open_onboarding_wizard(show=False)
                idx_ol = dlg.backend_combo.findData(LLM_BACKEND_OLLAMA)
                dlg.backend_combo.setCurrentIndex(idx_ol)
                dlg.finish_wizard()
                self.assertEqual(win.llm_client.backend, LLM_BACKEND_OLLAMA)
                win.refresh_status.assert_called()
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
