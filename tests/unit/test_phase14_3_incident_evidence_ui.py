"""PHASE 14.3 unit, integration, security, and PySide6 offscreen UI tests for Incident IOC/CVE evidence & audit."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QLabel, QTableWidget

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CveRecord,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets

_HTML_ATTACK = '<b>SAHTE</b><a href="https://evil.invalid">Tikla</a><img src="http://evil.invalid/x.png">'


class TestPhase143IncidentEvidenceUi(unittest.TestCase):
    """Real Qt + real SQLite behavioral tests for PHASE 14.3 incident evidence visibility and analyst review."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_p14_3_")
        self.data_dir = Path(self._tmp.name) / "data"
        self.config = AppConfig(data_dir=self.data_dir)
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

    def _select_incident_row(self, incident_id: str) -> int:
        tbl = self.window.alerts_page.table
        for row in range(tbl.rowCount()):
            item = tbl.item(row, 0)
            if item and str(item.data(Qt.ItemDataRole.UserRole) or "") == incident_id:
                tbl.selectRow(row)
                self.window.alerts_page._on_row_clicked(row, 0)
                self.app.processEvents()
                return row
        self.fail(f"Incident row not found in AlertsPage table: {incident_id}")

    def test_ioc_and_cve_evidence_displayed_on_demand_for_selected_incident(self) -> None:
        msg = (
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için hemen "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin."
        )
        outcome = self.window.analysis_service.analyze_message(msg, use_llm=False, actor="test")
        assert outcome.incident_decision is not None
        inc_id = outcome.incident_decision.incident.id

        # Reloading views must NOT eagerly populate evidence before an incident is selected
        self.window._reload_all_views()
        self.app.processEvents()
        self.assertEqual(self.window.alerts_page.ioc_evidence_table.rowCount(), 0)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.rowCount(), 0)
        self.assertEqual(self.window.alerts_page.audit_table.rowCount(), 0)

        # Selecting the incident loads IOC, CVE, and audit details on-demand
        self._select_incident_row(inc_id)
        ioc_tbl = self.window.alerts_page.ioc_evidence_table
        cve_tbl = self.window.alerts_page.cve_evidence_table
        audit_tbl = self.window.alerts_page.audit_table

        self.assertGreaterEqual(ioc_tbl.rowCount(), 1)
        self.assertEqual(cve_tbl.rowCount(), 1)
        self.assertGreaterEqual(audit_tbl.rowCount(), 1)

        # IOC values are defanged (zero-click safety)
        ioc_texts = [ioc_tbl.item(r, 0).text() for r in range(ioc_tbl.rowCount())]
        self.assertTrue(any("[.]" in t for t in ioc_texts))
        self.assertFalse(any("https://" in t for t in ioc_texts))

        # CVE row enforces CVE_TEXT_MENTION / EVIDENCE_ONLY / not confirmed impact
        self.assertEqual(cve_tbl.item(0, 0).text(), "CVE-2024-3094")
        self.assertIn("10.0", cve_tbl.item(0, 1).text())
        self.assertIn("KEV", cve_tbl.item(0, 1).text())
        self.assertEqual(cve_tbl.item(0, 2).text(), "Metin Referansı")
        self.assertEqual(cve_tbl.item(0, 5).text(), "Yalnızca Kanıt")
        self.assertEqual(cve_tbl.item(0, 6).text(), "Etki Kanıtı Değil")

    def test_analyst_approve_and_reject_flow_writes_audit_preserves_score_and_cve_semantics(self) -> None:
        msg = (
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için hemen "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin."
        )
        outcome = self.window.analysis_service.analyze_message(msg, use_llm=False, actor="test")
        assert outcome.incident_decision is not None
        inc_id = outcome.incident_decision.incident.id
        score_before = outcome.analysis.risk_score

        self.window._reload_all_views()
        self._select_incident_row(inc_id)

        ioc_tbl = self.window.alerts_page.ioc_evidence_table
        cve_tbl = self.window.alerts_page.cve_evidence_table
        ioc_link_id = int(ioc_tbl.item(0, 0).data(Qt.ItemDataRole.UserRole))
        cve_link_id = int(cve_tbl.item(0, 0).data(Qt.ItemDataRole.UserRole))

        # Select IOC row and click Approve -> routes strictly through IncidentManager.review_indicator_link
        ioc_tbl.selectRow(0)
        self.window.alerts_page._on_ioc_evidence_selected()
        self.assertTrue(self.window.alerts_page.approve_evidence_btn.isEnabled())
        self.assertTrue(self.window.alerts_page.reject_evidence_btn.isEnabled())
        self.window.alerts_page.approve_evidence_btn.click()
        self.app.processEvents()

        ioc_links = self.window.incident_repo.list_indicator_links(inc_id)
        approved_ioc = next(l for l in ioc_links if l.id == ioc_link_id)
        self.assertEqual(approved_ioc.origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(approved_ioc.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(approved_ioc.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertEqual(approved_ioc.approved_by, "desktop_user")

        # Select CVE row and click Approve -> EVEN APPROVED CVE_TEXT_MENTION is NOT confirmed system impact
        cve_tbl.selectRow(0)
        self.window.alerts_page._on_cve_evidence_selected()
        self.window.alerts_page.approve_evidence_btn.click()
        self.app.processEvents()

        cve_links = self.window.incident_repo.list_cve_links(inc_id)
        approved_cve = next(l for l in cve_links if l.id == cve_link_id)
        self.assertEqual(approved_cve.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertEqual(approved_cve.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertFalse(approved_cve.is_confirmed_system_impact)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.item(0, 5).text(), "Onaylandı")
        self.assertEqual(self.window.alerts_page.cve_evidence_table.item(0, 6).text(), "Etki Kanıtı Değil")

        # Now reject the CVE link and verify status & audit trail update
        cve_tbl.selectRow(0)
        self.window.alerts_page._on_cve_evidence_selected()
        self.window.alerts_page.reject_evidence_btn.click()
        self.app.processEvents()

        rejected_cve = self.window.incident_repo.list_cve_links(inc_id)[0]
        self.assertEqual(rejected_cve.approval_status, AssociationApprovalStatus.REJECTED)
        self.assertEqual(rejected_cve.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.item(0, 5).text(), "Reddedildi")

        # Audit logs recorded in SQLite AND rendered in Denetim Geçmişi tab
        audits = self.window.analysis_repo.list_audit_logs_for_target("incident", inc_id, limit=50)
        actions = [a["action"] for a in audits]
        self.assertIn("incident_ioc_link_reviewed", actions)
        self.assertIn("incident_cve_link_reviewed", actions)
        self.assertEqual(self.window.alerts_page.audit_table.rowCount(), len(audits))

        # Deterministic risk score MUST NOT change after analyst evidence review
        inc_after = self.window.incident_repo.get(inc_id)
        assert inc_after is not None
        self.assertEqual(inc_after.risk_score, score_before)

    def test_audit_failure_rolls_back_evidence_review_completely(self) -> None:
        msg = (
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!"
        )
        outcome = self.window.analysis_service.analyze_message(msg, use_llm=False, actor="test")
        assert outcome.incident_decision is not None
        inc_id = outcome.incident_decision.incident.id
        cve_link_id = int(self.window.incident_repo.list_cve_links(inc_id)[0].id)

        with patch.object(self.window.analysis_repo, "log_audit", side_effect=RuntimeError("audit db error")):
            self.window.review_incident_evidence("cve", cve_link_id, True)

        # Link MUST remain unchanged (AUTO_DETECTED / EVIDENCE_ONLY) due to atomic rollback
        unchanged = self.window.incident_repo.list_cve_links(inc_id)[0]
        self.assertEqual(unchanged.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(unchanged.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertEqual(unchanged.approved_by, "")

    def test_switching_incidents_clears_stale_evidence_and_guards_stale_responses(self) -> None:
        # Incident A: has IOC + CVE
        out_a = self.window.analysis_service.analyze_message(
            "Acil! CVE-2024-3094 yaması için https://hesap-dogrula.xyz/giris adresinden şifrenizi girin.",
            use_llm=False,
            actor="test",
        )
        # Incident B: has NO IOC and NO CVE
        out_b = self.window.analysis_service.analyze_message(
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce şifrenizi ve doğrulama kodunuzu hemen paylaşın!",
            use_llm=False,
            actor="test",
        )
        assert out_a.incident_decision is not None and out_b.incident_decision is not None
        inc_a = out_a.incident_decision.incident.id
        inc_b = out_b.incident_decision.incident.id

        self.window._reload_all_views()
        self._select_incident_row(inc_a)
        self.assertGreaterEqual(self.window.alerts_page.ioc_evidence_table.rowCount(), 1)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.rowCount(), 1)

        # Switch to Incident B -> old IOC and CVE rows MUST be completely cleared
        self._select_incident_row(inc_b)
        self.assertEqual(self.window.alerts_page.ioc_evidence_table.rowCount(), 0)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.rowCount(), 0)
        self.assertFalse(self.window.alerts_page.approve_evidence_btn.isEnabled())
        self.assertFalse(self.window.alerts_page.reject_evidence_btn.isEnabled())

        # Stale payload for Incident A arriving while Incident B is selected MUST be ignored
        stale_cve = self.window.incident_repo.list_cve_links_detailed(inc_a)
        self.window.alerts_page.set_incident_evidence(inc_a, ioc_links=[], cve_links=stale_cve, audit_logs=[])
        self.assertEqual(self.window.alerts_page.cve_evidence_table.rowCount(), 0)

    def test_multi_incident_same_ioc_and_cve_keep_independent_approvals_and_counts(self) -> None:
        out_1 = self.window.analysis_service.analyze_message(
            "Acil! 1. bildirim: CVE-2024-3094 için https://ortak-saldiri.xyz/login adresinden şifrenizi girin.",
            use_llm=False,
            actor="test",
        )
        out_2 = self.window.analysis_service.analyze_message(
            "Acil! 2. bildirim: CVE-2024-3094 için https://ortak-saldiri.xyz/verify adresinden şifrenizi girin.",
            use_llm=False,
            actor="test",
        )
        assert out_1.incident_decision is not None and out_2.incident_decision is not None
        inc_1 = out_1.incident_decision.incident.id
        inc_2 = out_2.incident_decision.incident.id
        self.assertNotEqual(inc_1, inc_2)

        # Both incidents share domain IOC and CVE-2024-3094
        cve_1 = self.window.incident_repo.list_cve_links_detailed(inc_1)
        cve_2 = self.window.incident_repo.list_cve_links_detailed(inc_2)
        self.assertEqual(len(cve_1), 1)
        self.assertEqual(len(cve_2), 1)
        self.assertEqual(cve_1[0]["linked_incident_count"], 2)
        self.assertEqual(cve_1[0]["other_incident_ids"], [inc_2])

        # Shared domain IOC reports linked_incident_count == 2 and list_incidents_for_indicator returns 2
        ioc_1 = self.window.incident_repo.list_indicator_links_detailed(inc_1)
        shared_domain = next(x for x in ioc_1 if x["ioc_type"] == "domain")
        self.assertEqual(shared_domain["linked_incident_count"], 2)
        self.assertEqual(shared_domain["other_incident_ids"], [inc_2])
        self.assertEqual(len(self.window.incident_repo.list_incidents_for_indicator(shared_domain["indicator_id"])), 2)

        # Reject CVE link ONLY on inc_1 -> inc_2 MUST remain EVIDENCE_ONLY
        self.window.review_incident_evidence("cve", int(cve_1[0]["id"]), False)
        self.assertEqual(
            self.window.incident_repo.list_cve_links(inc_1)[0].approval_status,
            AssociationApprovalStatus.REJECTED,
        )
        self.assertEqual(
            self.window.incident_repo.list_cve_links(inc_2)[0].approval_status,
            AssociationApprovalStatus.EVIDENCE_ONLY,
        )

        # UI displays multi-incident indicator on inc_1
        self.window._reload_all_views()
        self._select_incident_row(inc_1)
        self.assertEqual(self.window.alerts_page.cve_evidence_table.item(0, 7).text(), "Bu + 1 diğer olay")

    def test_html_xss_tooltip_safety_readonly_tables_and_theme_switch(self) -> None:
        out = self.window.analysis_service.analyze_message(
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!",
            use_llm=False,
            actor="test",
        )
        assert out.incident_decision is not None
        inc_id = out.incident_decision.incident.id

        # Inject an HTML-attack payload into a synthetic CVE link summary & audit note
        link, _ = self.window.incident_repo.link_cve(
            incident_id=inc_id,
            cve_id="CVE-2024-3094",
            relation_type="LLM_HYPOTHESIS",
            origin=AssociationOrigin.LLM_SUGGESTED,
            evidence_summary=_HTML_ATTACK,
            evidence_source=f"src:{_HTML_ATTACK}",
        )
        self.window.incident_manager.review_cve_link(int(link.id), approve=False, actor="analist", note=_HTML_ATTACK)

        self.window._reload_all_views()
        self._select_incident_row(inc_id)

        # 1. All new tables are strictly read-only with SelectRows
        for tbl in (
            self.window.alerts_page.ioc_evidence_table,
            self.window.alerts_page.cve_evidence_table,
            self.window.alerts_page.audit_table,
        ):
            self.assertIsInstance(tbl, QTableWidget)
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
            self.assertEqual(tbl.selectionBehavior(), QAbstractItemView.SelectionBehavior.SelectRows)

        # 2. Notice label enforces PlainText
        self.assertEqual(self.window.alerts_page.evidence_notice_label.textFormat(), Qt.TextFormat.PlainText)

        # 3. Tooltips escape raw HTML tags AND defang URLs (no raw <img, <a href, or live https://)
        cve_tbl = self.window.alerts_page.cve_evidence_table
        tips = [cve_tbl.item(r, c).toolTip() for r in range(cve_tbl.rowCount()) for c in (0, 3) if cve_tbl.item(r, c)]
        html_tips = [t for t in tips if "&lt;img" in t or "&lt;a" in t]
        self.assertGreaterEqual(len(html_tips), 1)
        summary_tips = [cve_tbl.item(r, 0).toolTip() for r in range(cve_tbl.rowCount()) if cve_tbl.item(r, 0)]
        self.assertTrue(any("hxxps://evil[.]invalid" in t for t in summary_tips))
        for tip in tips:
            self.assertNotIn('<img src="http://evil.invalid/x.png">', tip)
            self.assertNotIn('<a href="https://evil.invalid">', tip)

        # 4. Light <-> Dark theme switching succeeds cleanly
        self.window.alerts_page.apply_theme(DARK_TOKENS)
        self.window.alerts_page.apply_theme(LIGHT_TOKENS)
        self.app.processEvents()

    def test_single_click_loads_incident_evidence_once_and_repo_limits_work(self) -> None:
        out_1 = self.window.analysis_service.analyze_message(
            "Acil! 1. bildirim: CVE-2024-3094 için https://tek-yukleme.xyz/a adresinden şifrenizi girin.",
            use_llm=False,
            actor="test",
        )
        out_2 = self.window.analysis_service.analyze_message(
            "Acil! 2. bildirim: CVE-2024-3094 için https://tek-yukleme.xyz/b adresinden şifrenizi girin.",
            use_llm=False,
            actor="test",
        )
        assert out_1.incident_decision is not None and out_2.incident_decision is not None
        inc_1 = out_1.incident_decision.incident.id

        self.window._reload_all_views()
        self.app.processEvents()

        # Verify selecting + clicking a row emits incident_selected strictly ONCE (no duplicate load)
        emitted: list[str] = []
        self.window.alerts_page.incident_selected.connect(emitted.append)
        try:
            self._select_incident_row(inc_1)
            self.assertEqual(emitted, [inc_1])
        finally:
            self.window.alerts_page.incident_selected.disconnect(emitted.append)

        # Verify optional bounded limit parameter works across all 3 repository methods
        ioc_all = self.window.incident_repo.list_indicator_links_detailed(inc_1)
        self.assertGreaterEqual(len(ioc_all), 2)
        self.assertEqual(len(self.window.incident_repo.list_indicator_links_detailed(inc_1, limit=1)), 1)
        self.assertEqual(len(self.window.incident_repo.list_cve_links_detailed(inc_1, limit=1)), 1)

        shared_domain = next(x for x in ioc_all if x["ioc_type"] == "domain")
        self.assertEqual(
            len(self.window.incident_repo.list_incidents_for_indicator(shared_domain["indicator_id"], limit=1)),
            1,
        )


if __name__ == "__main__":
    unittest.main()
