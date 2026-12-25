"""PAKET 1 unit, migration, security, and PySide6 UI tests for incident workflows & confirmed CVE impact."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QLabel, QTableWidget

from kalkan_ai.ai.soc_assistant import SocAssistant, SocReadOnlyToolbox
from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CveRecord,
    IncidentStatus,
    RiskLevel,
)
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import (
    DEFAULT_MIGRATIONS,
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
    MIGRATION_005,
)
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
)
from kalkan_ai.incidents.correlation_engine import CorrelationEngine
from kalkan_ai.incidents.incident_manager import CONFIRMED_IMPACT_SOURCE_CATEGORIES
from kalkan_ai.services.analysis_service import AnalysisService
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from kalkan_ai.ui.desktop.widgets.dialogs import ConfirmSystemImpactDialog
from tests.qt_cleanup import cleanup_qt_widgets

_HTML_ATTACK = '<b>SAHTE</b><a href="https://evil.invalid">Tikla</a><img src="http://evil.invalid/x.png">'


class TestPkg1Migration005(unittest.TestCase):
    """Verify v4 -> v5 migration backup, upgrade, data preservation, idempotency, and rollback."""

    def test_v4_to_v5_upgrade_with_backup_idempotency_and_data_preservation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m005_") as tmp:
            db = DatabaseManager(Path(tmp) / "v4.sqlite3")
            m1_to_4 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004)
            r4 = MigrationRunner(db, m1_to_4).migrate(create_backup=False)
            self.assertEqual(r4.applied_versions, [1, 2, 3, 4])

            inc_repo = IncidentRepository(db)
            cve_repo = CveRepository(db)
            inc = inc_repo.create(source="LegacyV4", risk_score=85, summary="v4 olay", risk_level=RiskLevel.CRITICAL)
            cve_repo.upsert(CveRecord(cve_id="CVE-2024-3094", description="XZ"))
            inc_repo.link_cve(incident_id=inc.id, cve_id="CVE-2024-3094", evidence_source="test")

            # Upgrade v4 -> v5 with verified online backup
            m1_to_5 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004, MIGRATION_005)
            r5 = MigrationRunner(db, m1_to_5).migrate(create_backup=True)
            self.assertEqual(r5.applied_versions, [5])
            self.assertEqual(r5.skipped_versions, [1, 2, 3, 4])
            self.assertIsNotNone(r5.backup)
            assert r5.backup is not None
            self.assertTrue(r5.backup.integrity_ok)

            # Existing v4 data is preserved intact
            self.assertIsNotNone(inc_repo.get(inc.id))
            self.assertEqual(len(inc_repo.list_cve_links(inc.id)), 1)

            # Idempotent re-run skips all 5 migrations
            r5_repeat = MigrationRunner(db, m1_to_5).migrate(create_backup=False)
            self.assertEqual(r5_repeat.applied_versions, [])
            self.assertEqual(r5_repeat.skipped_versions, [1, 2, 3, 4, 5])

    def test_m005_failure_rolls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m005_rb_") as tmp:
            db = DatabaseManager(Path(tmp) / "v4_rb.sqlite3")
            MigrationRunner(db, (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004)).migrate(
                create_backup=False
            )

            def _failing_apply(conn):
                conn.execute("CREATE TABLE incident_tags (id INTEGER PRIMARY KEY)")
                raise RuntimeError("simulated m005 mid-migration failure")

            bad_m5 = MIGRATION_005.__class__(
                version=5,
                name="m005_incident_workflows",
                checksum=MIGRATION_005.checksum,
                apply=_failing_apply,
            )
            with self.assertRaises(DatabaseMigrationError):
                MigrationRunner(db, (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004, bad_m5)).migrate(
                    create_backup=False
                )

            # Table must NOT exist after rollback
            with db.connection() as conn:
                row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='incident_tags'"
                ).fetchone()
            self.assertIsNone(row)


class TestPkg1IncidentWorkflowsAndUi(unittest.TestCase):
    """End-to-end tests for manual confirmed CVE impact, tags, tasks, notes, cluster nav, and PySide6 UI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg1_")
        self.config = AppConfig(data_dir=Path(self._tmp.name) / "data")
        self.window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)
        self.window.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2024-3094",
                published="2024-03-29T17:15:00Z",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
                cvss_version="3.1",
                kev_listed=True,
                description="XZ Utils backdoor test record",
            )
        )

    def tearDown(self) -> None:
        win = getattr(self, "window", None)
        self.window = None
        cleanup_qt_widgets(win)
        self._tmp.cleanup()

    def _seed_incident(self, msg: str) -> str:
        out = self.window.analysis_service.analyze_message(msg, use_llm=False, actor="test")
        assert out.incident_decision is not None
        return out.incident_decision.incident.id

    def test_manual_confirmed_system_impact_authorization_source_validation_and_rollback(self) -> None:
        inc_id = self._seed_incident(
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!"
        )
        mgr = self.window.incident_manager

        # 1. analyst_confirmed=False MUST fail even with actor='desktop_user'
        with self.assertRaises(PermissionError):
            mgr.record_confirmed_system_impact(
                incident_id=inc_id,
                cve_id="CVE-2024-3094",
                evidence_summary="Yerel sürüm 5.6.0 envanterde doğrulandı.",
                evidence_source_category="MANUAL_INVENTORY_REVIEW",
                actor="desktop_user",
                analyst_confirmed=False,
            )

        # 2. Automated / LLM actors MUST be rejected even if analyst_confirmed=True
        for forbidden_actor in ("", "system", "llm", "lm_studio", "soc_assistant", "correlation_engine", "auto", "llm:qwen"):
            with self.assertRaises(PermissionError, msg=f"Should reject actor={forbidden_actor!r}"):
                mgr.record_confirmed_system_impact(
                    incident_id=inc_id,
                    cve_id="CVE-2024-3094",
                    evidence_summary="Yerel sürüm 5.6.0 envanterde doğrulandı.",
                    evidence_source_category="MANUAL_INVENTORY_REVIEW",
                    actor=forbidden_actor,
                    analyst_confirmed=True,
                )

        # 3. Controlled evidence_source_category validation (invalid category & missing OTHER detail)
        with self.assertRaises(ValueError):
            mgr.record_confirmed_system_impact(
                incident_id=inc_id,
                cve_id="CVE-2024-3094",
                evidence_summary="Yerel sürüm 5.6.0 envanterde doğrulandı.",
                evidence_source_category="UNTRUSTED_FREEFORM",
                actor="desktop_user",
                analyst_confirmed=True,
            )
        with self.assertRaises(ValueError):
            mgr.record_confirmed_system_impact(
                incident_id=inc_id,
                cve_id="CVE-2024-3094",
                evidence_summary="Yerel sürüm 5.6.0 envanterde doğrulandı.",
                evidence_source_category="OTHER_ANALYST_EVIDENCE",
                evidence_source_detail="",
                actor="desktop_user",
                analyst_confirmed=True,
            )

        # 4. Short evidence_summary (<10 chars) MUST be rejected
        with self.assertRaises(ValueError):
            mgr.record_confirmed_system_impact(
                incident_id=inc_id,
                cve_id="CVE-2024-3094",
                evidence_summary="kısa",
                evidence_source_category="PATCH_VERIFICATION",
                actor="desktop_user",
                analyst_confirmed=True,
            )

        # 5. Audit failure MUST roll back the AFFECTED_SYSTEM link completely
        with patch.object(self.window.analysis_repo, "log_audit", side_effect=RuntimeError("audit write failed")):
            with self.assertRaises(RuntimeError):
                mgr.record_confirmed_system_impact(
                    incident_id=inc_id,
                    cve_id="CVE-2024-3094",
                    evidence_summary="Yerel sürüm 5.6.0 envanterde doğrulandı.",
                    evidence_source_category="MANUAL_INVENTORY_REVIEW",
                    actor="desktop_user",
                    analyst_confirmed=True,
                )
        links_after_rb = self.window.incident_repo.list_cve_links(inc_id)
        self.assertEqual([l.relation_type for l in links_after_rb], ["CVE_TEXT_MENTION"])

        # 6. Valid OTHER_ANALYST_EVIDENCE with secret redaction succeeds atomically
        confirmed = mgr.record_confirmed_system_impact(
            incident_id=inc_id,
            cve_id="CVE-2024-3094",
            evidence_summary="Sunucuda XZ 5.6.0 tespit edildi parola: SecretPass99!",
            evidence_source_category="OTHER_ANALYST_EVIDENCE",
            evidence_source_detail="api_key=SYNTH_KEY_9999 yerel yama raporu",
            relation_type="AFFECTED_SYSTEM",
            actor="desktop_user",
            analyst_confirmed=True,
        )
        self.assertTrue(confirmed.is_confirmed_system_impact)
        self.assertEqual(confirmed.origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(confirmed.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertNotIn("SecretPass99!", confirmed.evidence_summary)
        self.assertNotIn("SYNTH_KEY_9999", confirmed.evidence_source)
        self.assertLessEqual(len(confirmed.evidence_source), 120)

        # Original CVE_TEXT_MENTION remains separate and NOT confirmed system impact
        all_links = self.window.incident_repo.list_cve_links(inc_id)
        mention = next(l for l in all_links if l.relation_type == "CVE_TEXT_MENTION")
        self.assertFalse(mention.is_confirmed_system_impact)

        # Audit entry written
        audits = self.window.analysis_repo.list_audit_logs_for_target("incident", inc_id, limit=20)
        self.assertIn("incident_cve_impact_confirmed", [a["action"] for a in audits])

        # Architectural boundary: non-UI classes do NOT expose manual impact confirmation
        for cls_obj in (SocAssistant, SocReadOnlyToolbox, CorrelationEngine, AnalysisService):
            self.assertFalse(hasattr(cls_obj, "record_confirmed_system_impact"))
        self.assertEqual(
            CONFIRMED_IMPACT_SOURCE_CATEGORIES,
            frozenset({
                "MANUAL_INVENTORY_REVIEW",
                "PATCH_VERIFICATION",
                "ENDPOINT_SECURITY_REVIEW",
                "OTHER_ANALYST_EVIDENCE",
            }),
        )

    def test_tags_tasks_notes_audit_rollback_and_cluster_navigation_ui(self) -> None:
        inc_1 = self._seed_incident(
            "Acil! 1. bildirim: CVE-2024-3094 için https://ortak-saldiri.xyz/a adresinden şifrenizi girin."
        )
        inc_2 = self._seed_incident(
            "Acil! 2. bildirim: CVE-2024-3094 için https://ortak-saldiri.xyz/b adresinden şifrenizi girin."
        )
        score_before = self.window.incident_repo.get(inc_1).risk_score

        # Cluster summary returns related incident without altering score
        cluster = self.window.incident_manager.correlation_engine.build_incident_cluster_summary(inc_1)
        self.assertIn(inc_2, cluster["shared_ioc_incidents"])
        self.assertIn(inc_2, cluster["shared_cve_incidents"])
        self.assertFalse(cluster["standalone_proof"])

        # Audit failure rolls back tag and task creation
        with patch.object(self.window.analysis_repo, "log_audit", side_effect=RuntimeError("audit fail")):
            with self.assertRaises(RuntimeError):
                self.window.incident_manager.add_tag(inc_1, "phishing", actor="desktop_user")
            with self.assertRaises(RuntimeError):
                self.window.incident_manager.add_task(inc_1, "Oturumları kontrol et", actor="desktop_user")
        self.assertEqual(self.window.incident_repo.list_tags(inc_1), [])
        self.assertEqual(self.window.incident_repo.list_tasks(inc_1), [])

        # UI workflow: select inc_1, add tag/task/note via AlertsPage, verify tables & audit
        self.window._reload_all_views()
        self.assertTrue(self.window.alerts_page.select_incident_by_id(inc_1))
        self.app.processEvents()

        self.window.alerts_page.tag_input.setText("kritik-vaka")
        self.window.alerts_page.add_tag_btn.click()
        self.window.alerts_page.task_input.setText(f"İncele {_HTML_ATTACK}")
        self.window.alerts_page.add_task_btn.click()
        self.window.alerts_page.note_input.setText("İlk triyaj tamamlandı.")
        self.window.alerts_page.add_note_btn.click()
        self.app.processEvents()

        self.assertEqual(self.window.alerts_page.tags_table.rowCount(), 1)
        self.assertEqual(self.window.alerts_page.tasks_table.rowCount(), 1)

        # Toggle task completion via UI
        self.window.alerts_page.tasks_table.selectRow(0)
        self.window.alerts_page.toggle_task_btn.click()
        self.app.processEvents()
        self.assertEqual(self.window.alerts_page.tasks_table.item(0, 0).text(), "Tamamlandı")

        # HTML tooltip safety + defang + read-only table enforcement on new tables
        task_tip = self.window.alerts_page.tasks_table.item(0, 1).toolTip()
        self.assertIn("&lt;img", task_tip)
        self.assertIn("hxxps://evil[.]invalid", task_tip)
        for tbl in (self.window.alerts_page.tags_table, self.window.alerts_page.tasks_table):
            self.assertIsInstance(tbl, QTableWidget)
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
            self.assertEqual(tbl.selectionBehavior(), QAbstractItemView.SelectionBehavior.SelectRows)

        # Jump to related incident via multi-incident CVE row clears old tags/tasks (stale isolation!)
        self.window.alerts_page.cve_evidence_table.selectRow(0)
        self.window.alerts_page._on_cve_evidence_selected()
        self.assertTrue(self.window.alerts_page.jump_related_btn.isEnabled())
        self.window.alerts_page.jump_related_btn.click()
        self.app.processEvents()
        self.assertEqual(self.window.alerts_page.selected_record_id(), inc_2)
        self.assertEqual(self.window.alerts_page.tags_table.rowCount(), 0)
        self.assertEqual(self.window.alerts_page.tasks_table.rowCount(), 0)

        # ConfirmSystemImpactDialog validation & PlainText safety
        dlg = ConfirmSystemImpactDialog(
            incident_id=inc_1,
            cve_choices=["CVE-2024-3094"],
            suggested_cve_id="CVE-2024-3094",
            parent=self.window,
        )
        try:
            self.assertFalse(dlg.confirm_cb.isChecked())
            self.assertFalse(dlg.save_btn.isEnabled())
            dlg.summary_input.setText("Envanterde XZ 5.6.0 sürümü doğrulandı.")
            self.assertFalse(dlg.save_btn.isEnabled())  # checkbox still unchecked
            dlg.confirm_cb.setChecked(True)
            self.assertTrue(dlg.save_btn.isEnabled())
            # Switching to OTHER_ANALYST_EVIDENCE disables save until detail is provided
            other_idx = dlg.source_combo.findData("OTHER_ANALYST_EVIDENCE")
            dlg.source_combo.setCurrentIndex(other_idx)
            self.assertFalse(dlg.save_btn.isEnabled())
            dlg.source_detail_input.setText("Yama yönetim raporu #42")
            self.assertTrue(dlg.save_btn.isEnabled())
            for lbl in dlg.findChildren(QLabel):
                self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)
        finally:
            dlg.close()

        # Theme switch + score invariance
        self.window.alerts_page.apply_theme(DARK_TOKENS)
        self.window.alerts_page.apply_theme(LIGHT_TOKENS)
        self.assertEqual(self.window.incident_repo.get(inc_1).risk_score, score_before)

    def test_p2_1_anonymize_sensitive_fields_scrubs_tags_tasks_and_evidence_atomically(self) -> None:
        inc_id = self._seed_incident(
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin."
        )
        mgr = self.window.incident_manager
        mgr.add_tag(inc_id, "ahmet-yilmaz-vakasi", actor="desktop_user")
        mgr.add_tag(inc_id, "srv-fin-01-muhasebe", actor="desktop_user")
        mgr.add_task(inc_id, "Ahmet Yılmaz'ın aktif oturumlarını kontrol et", actor="desktop_user")

        # 1. Real SQLite rollback test: trigger aborts audit_logs insert mid-transaction -> ALL tables roll back
        with self.window.db.connection() as conn:
            conn.execute(
                """CREATE TRIGGER trg_fail_anon_audit
                   BEFORE INSERT ON audit_logs
                   WHEN NEW.action = 'anonymize_sensitive_fields'
                   BEGIN
                       SELECT RAISE(ABORT, 'simulated audit failure');
                   END"""
            )
        try:
            with self.assertRaises(Exception):
                self.window.analysis_repo.anonymize_sensitive_fields()
        finally:
            with self.window.db.connection() as conn:
                conn.execute("DROP TRIGGER IF EXISTS trg_fail_anon_audit")

        # Nothing was scrubbed because the entire SQLite transaction rolled back
        tags_before = [t["tag"] for t in self.window.incident_repo.list_tags(inc_id)]
        self.assertIn("ahmet-yilmaz-vakasi", tags_before)
        self.assertIn("srv-fin-01-muhasebe", tags_before)
        self.assertIn("Ahmet", self.window.incident_repo.list_tasks(inc_id)[0]["title"])

        # 2. Successful anonymization scrubs tags (UNIQUE-safe), tasks, IOC & CVE evidence_summary while preserving FKs
        report = self.window.analysis_repo.anonymize_sensitive_fields()
        self.assertEqual(report["incident_tags"], 2)
        self.assertEqual(report["incident_tasks"], 1)
        self.assertGreaterEqual(report["incident_ioc_links"], 1)
        self.assertEqual(report["incident_cve_links"], 1)

        anon_tags = self.window.incident_repo.list_tags(inc_id)
        self.assertEqual(len(anon_tags), 2)
        for t in anon_tags:
            self.assertTrue(t["tag"].startswith("[ANONYMIZED-"))
            self.assertNotIn("ahmet", t["tag"].lower())
            self.assertNotIn("srv-fin", t["tag"].lower())

        anon_tasks = self.window.incident_repo.list_tasks(inc_id)
        self.assertEqual(len(anon_tasks), 1)
        self.assertEqual(anon_tasks[0]["title"], "[ANONYMIZED]")

        anon_ioc_links = self.window.incident_repo.list_indicator_links(inc_id)
        self.assertGreaterEqual(len(anon_ioc_links), 1)
        self.assertTrue(all(l.evidence_summary == "[ANONYMIZED]" for l in anon_ioc_links))

        anon_cve_links = self.window.incident_repo.list_cve_links(inc_id)
        self.assertEqual(len(anon_cve_links), 1)
        self.assertEqual(anon_cve_links[0].cve_id, "CVE-2024-3094")
        self.assertEqual(anon_cve_links[0].evidence_summary, "[ANONYMIZED]")

        # 3. Idempotent re-run succeeds without UNIQUE violations and preserves FK integrity
        report_2 = self.window.analysis_repo.anonymize_sensitive_fields()
        self.assertEqual(report_2["incident_tags"], 2)
        self.assertEqual(len(self.window.incident_repo.list_tags(inc_id)), 2)
        with self.window.db.connection() as conn:
            fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(fk_issues, [])

    def test_p2_2_rejected_system_impact_cannot_be_reconfirmed_with_false_success(self) -> None:
        inc_id = self._seed_incident(
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!"
        )
        mgr = self.window.incident_manager

        # Confirm via KalkanWindow -> verify UI table renders 'Doğrulanmış Etki'
        self.window._reload_all_views()
        self.window.alerts_page.select_incident_by_id(inc_id)
        self.app.processEvents()
        self.window.confirm_incident_cve_impact(
            incident_id=inc_id,
            cve_id="CVE-2024-3094",
            evidence_summary="Envanterde XZ 5.6.0 sürümü doğrulandı.",
            evidence_source_category="MANUAL_INVENTORY_REVIEW",
            relation_type="AFFECTED_SYSTEM",
            analyst_confirmed=True,
        )
        self.app.processEvents()
        cve_tbl = self.window.alerts_page.cve_evidence_table
        impact_texts = [cve_tbl.item(r, 6).text() for r in range(cve_tbl.rowCount())]
        self.assertIn("Doğrulanmış Etki", impact_texts)
        self.assertIn("Etki Kanıtı Değil", impact_texts)  # CVE_TEXT_MENTION remains separate

        # Now analyst REJECTS the AFFECTED_SYSTEM link
        impact_link = next(
            l for l in self.window.incident_repo.list_cve_links(inc_id) if l.relation_type == "AFFECTED_SYSTEM"
        )
        mgr.review_cve_link(int(impact_link.id), approve=False, actor="desktop_user", note="Yanlış eşleşme")

        audits_before = [
            a for a in self.window.analysis_repo.list_audit_logs_for_target("incident", inc_id, limit=50)
            if a["action"] == "incident_cve_impact_confirmed"
        ]

        # Re-attempting record_confirmed_system_impact MUST raise ValueError and write NO new confirmation audit
        with self.assertRaises(ValueError):
            mgr.record_confirmed_system_impact(
                incident_id=inc_id,
                cve_id="CVE-2024-3094",
                evidence_summary="Tekrar doğrulama denemesi envanter kaydı.",
                evidence_source_category="MANUAL_INVENTORY_REVIEW",
                relation_type="AFFECTED_SYSTEM",
                actor="desktop_user",
                analyst_confirmed=True,
            )

        audits_after = [
            a for a in self.window.analysis_repo.list_audit_logs_for_target("incident", inc_id, limit=50)
            if a["action"] == "incident_cve_impact_confirmed"
        ]
        self.assertEqual(len(audits_after), len(audits_before))
        still_rejected = next(
            l for l in self.window.incident_repo.list_cve_links(inc_id) if l.relation_type == "AFFECTED_SYSTEM"
        )
        self.assertEqual(still_rejected.approval_status, AssociationApprovalStatus.REJECTED)
        self.assertFalse(still_rejected.is_confirmed_system_impact)

    def test_p2_3_and_p3_atomic_rollbacks_input_clearing_and_tag_tooltip_defang(self) -> None:
        inc_1 = self._seed_incident(
            "ACİL GÜVENLİK UYARISI: 1. vaka — hesabınız bloke edilmeden önce şifrenizi ve doğrulama kodunuzu hemen paylaşın!"
        )
        inc_2 = self._seed_incident(
            "ACİL GÜVENLİK UYARISI: 2. vaka — hesabınız bloke edilmeden önce şifrenizi ve doğrulama kodunuzu hemen paylaşın!"
        )
        mgr = self.window.incident_manager

        # 1. transition_status & add_note roll back atomically on audit failure
        with patch.object(self.window.analysis_repo, "log_audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                mgr.transition_status(inc_1, IncidentStatus.INVESTIGATING, analyst_notes="Gizli not", actor="desktop_user")
            with self.assertRaises(RuntimeError):
                mgr.add_note(inc_1, "Kaydedilmemesi gereken not", actor="desktop_user")
        inc_state = self.window.incident_repo.get(inc_1)
        assert inc_state is not None
        self.assertEqual(inc_state.status, IncidentStatus.NEW)
        self.assertEqual(inc_state.analyst_notes, "")

        # 2. remove_tag & toggle_task roll back atomically on audit failure
        mgr.add_tag(inc_1, "https://evil.invalid", actor="desktop_user")
        task = mgr.add_task(inc_1, "Görev kontrolü", actor="desktop_user")
        with patch.object(self.window.analysis_repo, "log_audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                mgr.remove_tag(inc_1, "https://evil.invalid", actor="desktop_user")
            with self.assertRaises(RuntimeError):
                mgr.toggle_task(int(task["id"]), True, actor="desktop_user")
        self.assertEqual(len(self.window.incident_repo.list_tags(inc_1)), 1)
        self.assertFalse(self.window.incident_repo.list_tasks(inc_1)[0]["completed"])

        # 3. Tag tooltip is defanged & HTML-escaped; switching incidents clears draft QLineEdits
        self.window._reload_all_views()
        self.window.alerts_page.select_incident_by_id(inc_1)
        self.app.processEvents()
        tag_tip = self.window.alerts_page.tags_table.item(0, 0).toolTip()
        self.assertIn("hxxps://evil[.]invalid", tag_tip)
        self.assertNotIn("https://evil.invalid", tag_tip)

        self.window.alerts_page.tag_input.setText("yarim-etiket")
        self.window.alerts_page.task_input.setText("yarim-gorev")
        self.window.alerts_page.note_input.setText("yarim-not")

        self.window.alerts_page.select_incident_by_id(inc_2)
        self.app.processEvents()
        self.assertEqual(self.window.alerts_page.tag_input.text(), "")
        self.assertEqual(self.window.alerts_page.task_input.text(), "")
        self.assertEqual(self.window.alerts_page.note_input.text(), "")


if __name__ == "__main__":
    unittest.main()
