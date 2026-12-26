"""PAKET 4F unit tests: Case Management migration m008, metadata/notes CRUD, audit, UI, i18n, and Demo Mode isolation."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.schemas import IncidentStatus, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import (
    DEFAULT_MIGRATIONS,
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
    MIGRATION_005,
    MIGRATION_006,
    MIGRATION_007,
    MIGRATION_008,
)
from kalkan_ai.database.repositories import AnalysisRepository, IncidentRepository
from kalkan_ai.incidents.incident_manager import IncidentManager
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg4fCaseManagementMigrationAndRepo(unittest.TestCase):
    """Verify m008 backward compatibility, idempotency, validation, notes CRUD, sanitization, and filtering."""

    def test_migration_008_backward_compat_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m008_") as tmp:
            db = DatabaseManager(Path(tmp) / "v7.sqlite3")
            m1_to_7 = (
                MIGRATION_001,
                MIGRATION_002,
                MIGRATION_003,
                MIGRATION_004,
                MIGRATION_005,
                MIGRATION_006,
                MIGRATION_007,
            )
            r7 = MigrationRunner(db, m1_to_7).migrate(create_backup=False)
            self.assertEqual(r7.applied_versions, [1, 2, 3, 4, 5, 6, 7])

            # Insert an incident before migration 008
            repo = IncidentRepository(db)
            legacy_inc = repo.create(
                source="LegacyV7",
                risk_score=90,
                summary="Kritik v7 olayı",
                risk_level=RiskLevel.CRITICAL,
                status=IncidentStatus.INVESTIGATING,
            )

            # Upgrade v7 -> v8+ with backup
            r8 = MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=True)
            self.assertIn(8, r8.applied_versions)
            self.assertEqual(r8.skipped_versions, [1, 2, 3, 4, 5, 6, 7])
            self.assertIsNotNone(r8.backup)
            assert r8.backup is not None
            self.assertTrue(r8.backup.integrity_ok)

            # Backfilled case_status and case_priority match existing incident state
            migrated = repo.get(legacy_inc.id)
            assert migrated is not None
            self.assertEqual(migrated.case_status, "investigating")
            self.assertEqual(migrated.case_priority, "critical")
            self.assertEqual(migrated.case_tags, [])
            self.assertTrue(bool(migrated.case_updated_at))

            # Idempotent re-run skips all migrations cleanly
            r8_repeat = MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            self.assertEqual(r8_repeat.applied_versions, [])
            self.assertEqual(r8_repeat.skipped_versions, [m.version for m in DEFAULT_MIGRATIONS])

            # Direct idempotent apply_008 check on already-migrated connection
            with db.connection() as conn:
                res = MIGRATION_008.apply(conn)
            self.assertEqual(res["case_columns_added"], 0)
            self.assertEqual(res["case_tables_ensured"], 2)

    def test_case_metadata_validation_audit_notes_sanitization_and_filtering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_4f_repo_") as tmp:
            db = DatabaseManager(Path(tmp) / "soc.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            inc_repo = IncidentRepository(db)
            anl_repo = AnalysisRepository(db)
            mgr = IncidentManager(inc_repo, anl_repo)

            inc_a = inc_repo.create(source="Mail", risk_score=85, summary="Olay A", risk_level=RiskLevel.HIGH)
            inc_b = inc_repo.create(source="Endpoint", risk_score=35, summary="Olay B", risk_level=RiskLevel.MEDIUM)

            # Deterministic ValueError on invalid status/priority
            with self.assertRaises(ValueError):
                mgr.update_case_status(inc_a.id, "invalid_state")
            with self.assertRaises(ValueError):
                mgr.update_case_priority(inc_a.id, "urgent_p0")
            with self.assertRaises(ValueError):
                mgr.filter_incidents(case_status="unknown")
            with self.assertRaises(ValueError):
                mgr.filter_incidents(case_priority="extreme")

            # Valid status/priority/tags update writes both case_audit_log and audit_logs
            updated = mgr.update_case_metadata(
                inc_a.id,
                case_status="contained",
                case_priority="critical",
                case_tags="Phishing, \u202eC2-Server, phishing,  VIP ",
                actor="analyst_1",
            )
            self.assertEqual(updated.case_status, "contained")
            self.assertEqual(updated.case_priority, "critical")
            self.assertEqual(updated.case_tags, ["phishing", "c2-server", "vip"])
            self.assertEqual(updated.status, IncidentStatus.INVESTIGATING)

            case_audits = mgr.list_case_audit_log(inc_a.id)
            audit_fields = {a["field_name"] for a in case_audits}
            self.assertTrue({"case_status", "case_priority", "case_tags"}.issubset(audit_fields))

            sys_audits = anl_repo.list_audit_logs_for_target("incident", inc_a.id, limit=20)
            sys_actions = {a["action"] for a in sys_audits}
            self.assertTrue({"case_status_changed", "case_priority_changed", "case_tags_updated"}.issubset(sys_actions))

            # Filtering by case_status, case_priority, and tag
            self.assertEqual([i.id for i in mgr.filter_incidents(case_status="contained")], [inc_a.id])
            self.assertEqual([i.id for i in mgr.filter_incidents(case_priority="critical")], [inc_a.id])
            self.assertEqual([i.id for i in mgr.filter_incidents(tag="c2-server")], [inc_a.id])
            self.assertEqual([i.id for i in mgr.filter_incidents(case_status="open", case_priority="medium")], [inc_b.id])

            # Structured analyst notes CRUD + BiDi/invisible char & secret sanitization
            with self.assertRaises(ValueError):
                mgr.add_case_note(inc_a.id, "   \u200b\u202e   ")

            note = mgr.add_case_note(
                inc_a.id,
                "Analist\u200b\u202e bulgusu: https://evil.example/a password=SuperSecret123!",
                author="soc\u202e_analyst",
            )
            self.assertNotIn("\u200b", note["body"])
            self.assertNotIn("\u202e", note["body"])
            self.assertNotIn("SuperSecret123!", note["body"])
            self.assertNotIn("\u202e", note["author"])

            notes = mgr.list_case_notes(inc_a.id)
            self.assertEqual(len(notes), 1)
            self.assertEqual(notes[0]["id"], note["id"])

            # Delete note & verify audit record
            self.assertTrue(mgr.delete_case_note(note["id"], actor="analyst_1"))
            self.assertEqual(mgr.list_case_notes(inc_a.id), [])
            audit_fields_after = [a["field_name"] for a in mgr.list_case_audit_log(inc_a.id)]
            self.assertIn("note_added", audit_fields_after)
            self.assertIn("note_deleted", audit_fields_after)


class TestPkg4fCaseManagementUiAndDemo(unittest.TestCase):
    """Verify AlertsPage Case Management UI, filters, retranslate_ui state preservation, and Demo Mode isolation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_alerts_page_case_ui_retranslate_and_demo_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_4f_ui_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                inc1 = win.incident_repo.create(
                    source="E-posta",
                    risk_score=90,
                    summary="Vaka testi 1",
                    risk_level=RiskLevel.CRITICAL,
                )
                inc2 = win.incident_repo.create(
                    source="Mesaj",
                    risk_score=30,
                    summary="Vaka testi 2",
                    risk_level=RiskLevel.LOW,
                )
                win._reload_all_views()
                ap = win.alerts_page

                # Select inc1 and update case metadata via UI controls
                self.assertTrue(ap.select_incident_by_id(inc1.id))
                self.app.processEvents()
                ap.case_status_combo.setCurrentIndex(ap.case_status_combo.findData("contained"))
                ap.case_priority_combo.setCurrentIndex(ap.case_priority_combo.findData("high"))
                ap.case_tags_input.setText("ransomware, triage")
                ap.save_case_btn.click()
                self.app.processEvents()

                saved = win.incident_repo.get(inc1.id)
                assert saved is not None
                self.assertEqual(saved.case_status, "contained")
                self.assertEqual(saved.case_priority, "high")
                self.assertEqual(saved.case_tags, ["ransomware", "triage"])

                # Add structured note via UI with HTML/URL payload -> sanitized & defanged in notes_table
                ap.note_input.setText("<b>Kontrol</b> https://phish.invalid/login")
                ap.add_note_btn.click()
                self.app.processEvents()
                self.assertEqual(ap.notes_table.rowCount(), 1)
                self.assertIn("hxxps://phish[.]invalid/login", ap.notes_table.item(0, 2).text())

                # Filter by case_status='contained' shows only inc1
                ap.case_status_filter_combo.setCurrentIndex(ap.case_status_filter_combo.findData("contained"))
                self.app.processEvents()
                self.assertEqual(ap.table.rowCount(), 1)

                # Switch TR -> EN preserves active case filter, selected incident, case combos, and notes
                win.i18n_controller.set_language("en")
                self.app.processEvents()
                self.assertEqual(ap.case_status_filter_combo.currentData(), "contained")
                self.assertEqual(ap.table.rowCount(), 1)
                self.assertEqual(ap.selected_record_id(), inc1.id)
                self.assertEqual(ap.case_status_combo.currentData(), "contained")
                self.assertEqual(ap.case_priority_combo.currentData(), "high")
                self.assertEqual(ap.notes_table.rowCount(), 1)
                self.assertEqual(ap.save_case_btn.text(), "Save Case")
                self.assertEqual(ap.table.horizontalHeaderItem(5).text(), "Priority")

                # Delete note via UI
                ap.notes_table.selectRow(0)
                self.assertTrue(ap.delete_note_btn.isEnabled())
                ap.delete_note_btn.click()
                self.app.processEvents()
                self.assertEqual(ap.notes_table.rowCount(), 0)

                # Reset filter -> both incidents visible
                ap.case_status_filter_combo.setCurrentIndex(0)
                self.app.processEvents()
                self.assertEqual(ap.table.rowCount(), 2)
                self.assertIn(inc2.id, [ap.table.item(r, 0).data(256) for r in range(ap.table.rowCount())])

                # Theme switch succeeds cleanly
                ap.apply_theme(DARK_TOKENS)
                ap.apply_theme(LIGHT_TOKENS)

                # Demo Mode isolation: notes/updates in Demo Mode NEVER leak to live DB
                live_notes_before = win.incident_repo.list_all_incident_notes()
                self.assertTrue(win.demo_controller.enter_demo())
                self.app.processEvents()
                self.assertTrue(ap.select_incident_by_id("INC-DEMO-001"))
                self.app.processEvents()
                self.assertGreaterEqual(ap.notes_table.rowCount(), 1)
                ap.note_input.setText("Demo izole analist notu")
                ap.add_note_btn.click()
                self.app.processEvents()
                self.assertGreaterEqual(len(win.incident_repo.list_incident_notes("INC-DEMO-001")), 2)

                win.demo_controller.exit_demo()
                self.app.processEvents()
                self.assertEqual(win.incident_repo.list_all_incident_notes(), live_notes_before)
                self.assertIsNone(win.incident_repo.get("INC-DEMO-001"))
            finally:
                cleanup_qt_widgets(win)

    def test_p2_note_delete_legacy_sync_and_alerts_page_980x660_layout(self):
        """Regression tests for P2-03 (legacy analyst_notes sync), P2-08 (980x660 scroll), P2-10 (tab counts)."""
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "case_reg.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            inc_repo = IncidentRepository(db)
            an_repo = AnalysisRepository(db)
            mgr = IncidentManager(inc_repo, analysis_repo=an_repo)

            inc = inc_repo.create(source="email", risk_score=82, summary="Sync test")
            mgr.add_note(inc.id, "Silinecek gizli not", actor="analyst")
            notes = inc_repo.list_incident_notes(inc.id)
            self.assertEqual(len(notes), 1)
            self.assertIn("Silinecek gizli not", inc_repo.get(inc.id).analyst_notes)

            self.assertTrue(mgr.delete_case_note(notes[0]["id"], actor="analyst"))
            self.assertEqual(inc_repo.list_incident_notes(inc.id), [])
            self.assertNotIn("Silinecek gizli not", inc_repo.get(inc.id).analyst_notes)
            db.close()

        # P2-08 & P2-10: AlertsPage workflow_tab uses QScrollArea at 980x660 and preserves tab counts on retranslate
        from PySide6.QtWidgets import QScrollArea
        from kalkan_ai.core.i18n import I18nManager
        from kalkan_ai.ui.desktop.pages.alerts_page import AlertsPage

        i18n = I18nManager()
        ap = AlertsPage()
        try:
            ap.retranslate_ui(i18n)
            ap.resize(980, 660)
            ap.show()
            self.app.processEvents()
            self.assertIsInstance(ap.detail_tabs.widget(3), QScrollArea)
            ap.detail_tabs.setCurrentIndex(3)
            self.app.processEvents()
            self.assertGreaterEqual(ap.tags_table.minimumHeight(), 80)
            self.assertGreaterEqual(ap.tasks_table.minimumHeight(), 80)
            self.assertGreaterEqual(ap.notes_table.minimumHeight(), 80)

            ap.set_records([
                {
                    "id": "INC-LAYOUT-1",
                    "created_at": "2026-12-26T10:00:00Z",
                    "source": "email",
                    "summary": "Layout test",
                    "risk_level": "HIGH",
                    "risk_score": 80,
                    "status_code": "NEW",
                    "case_status": "open",
                    "case_priority": "high",
                    "case_tags": [],
                    "result": {},
                }
            ])
            ap.select_incident_by_id("INC-LAYOUT-1")
            ap._last_ioc_links = [{"id": 1}]
            ap._last_audit_logs = [{"action": "test"}]
            ap._last_notes = [{"id": 1, "body": "x", "author": "a", "created_at": ""}]
            i18n.set_language("en")
            ap.retranslate_ui(i18n)
            self.assertIn("(1)", ap.detail_tabs.tabText(1))
            self.assertIn("(1)", ap.detail_tabs.tabText(2))
            self.assertIn("(1)", ap.detail_tabs.tabText(3))

            # Final UI polish checks: Stretch Summary col, ResizeToContents Priority col, no tab scroll buttons, 2 QMenus
            from PySide6.QtWidgets import QHeaderView

            hdr = ap.table.horizontalHeader()
            self.assertFalse(hdr.stretchLastSection())
            self.assertEqual(hdr.sectionResizeMode(3), QHeaderView.ResizeMode.Stretch)
            self.assertEqual(hdr.sectionResizeMode(5), QHeaderView.ResizeMode.ResizeToContents)
            self.assertFalse(ap.detail_tabs.usesScrollButtons())
            self.assertEqual(ap.status_actions_btn.text(), "Status Actions")
            self.assertEqual(ap.export_menu_btn.text(), "Export")
            self.assertIsNotNone(ap.status_actions_btn.menu())
            self.assertIsNotNone(ap.export_menu_btn.menu())
            # IOC & CVE tab scroll container, readable table heights, and wrapped notice row
            self.assertIsInstance(ap.detail_tabs.widget(1), QScrollArea)
            self.assertTrue(ap.evidence_notice_label.wordWrap())
            self.assertGreaterEqual(ap.ioc_evidence_table.minimumHeight(), 125)
            self.assertGreaterEqual(ap.ioc_local_feed_table.minimumHeight(), 125)
            self.assertGreaterEqual(ap.ioc_external_enrich_table.minimumHeight(), 125)
            self.assertGreaterEqual(ap.cve_evidence_table.minimumHeight(), 125)
        finally:
            cleanup_qt_widgets(ap)


if __name__ == "__main__":
    unittest.main()
