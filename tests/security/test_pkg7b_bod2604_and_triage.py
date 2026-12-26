"""PAKET 7B Security Tests: BOD 26-04 KEV Prioritization & 5-Step Non-Destructive Forensic Triage Playbook."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.schemas import CveRecord
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.engines.mitre_mapper import BOD2604_PLAYBOOK_ID, MitrePlaybookMapper
from kalkan_ai.intelligence.bod2604_classifier import (
    CRITICAL_CWE_IDS,
    classify_kev_bod2604,
)
from kalkan_ai.intelligence.cisa_kev_client import CisaKevApiError, parse_kev_payload
from kalkan_ai.intelligence.cve_analyzer import CveAnalyzer
from kalkan_ai.ui.desktop.widgets.mitre_playbook_panel import MitrePlaybookPanel


class TestPkg7bBod2604Classifier(unittest.TestCase):
    def test_3day_window_boundaries_0_3_4_days(self) -> None:
        ref = date(2026, 6, 15)

        # 0 days (same day dueDate) -> urgent_3day
        r0 = classify_kev_bod2604(
            {"cveID": "CVE-2026-0001", "dateAdded": "2026-06-10", "dueDate": "2026-06-10"},
            today=ref,
        )
        self.assertTrue(r0.is_urgent_3day)
        self.assertEqual(r0.window_days, 0)
        self.assertEqual(r0.window_status, "urgent_3day")
        self.assertEqual(r0.priority_tier, "BOD-26-04-CRITICAL")
        self.assertTrue(r0.forensic_triage_required)
        self.assertEqual(r0.recommended_playbook_id, BOD2604_PLAYBOOK_ID)

        # 3 days (exact boundary) -> urgent_3day
        r3 = classify_kev_bod2604(
            {"cveID": "CVE-2026-0002", "dateAdded": "2026-06-10", "dueDate": "2026-06-13"},
            today=ref,
        )
        self.assertTrue(r3.is_urgent_3day)
        self.assertEqual(r3.window_days, 3)
        self.assertEqual(r3.window_status, "urgent_3day")

        # 4 days (outside 3-day window) -> standard
        r4 = classify_kev_bod2604(
            {"cveID": "CVE-2026-0003", "dateAdded": "2026-06-10", "dueDate": "2026-06-14"},
            today=ref,
        )
        self.assertFalse(r4.is_urgent_3day)
        self.assertEqual(r4.window_days, 4)
        self.assertEqual(r4.window_status, "standard")
        self.assertEqual(r4.priority_tier, "STANDARD")

    def test_reversed_malformed_missing_future_and_oversized_inputs_never_crash(self) -> None:
        ref = date(2026, 6, 15)

        # Reversed dates (dueDate < dateAdded)
        rev = classify_kev_bod2604(
            {"cveID": "CVE-2026-0010", "dateAdded": "2026-06-15", "dueDate": "2026-06-10"},
            today=ref,
        )
        self.assertFalse(rev.is_urgent_3day)
        self.assertIsNone(rev.window_days)
        self.assertEqual(rev.window_status, "invalid_reversed")

        # Malformed / missing / wrong-type dates
        for bad_entry in (
            None,
            [],
            "invalid",
            {"cveID": "CVE-2026-0011"},
            {"cveID": "CVE-2026-0012", "dateAdded": "2026-02-30", "dueDate": "2026-03-02"},
            {"cveID": "CVE-2026-0013", "dateAdded": 20260610, "dueDate": None},
            {"cveID": "CVE-2026-0014", "dateAdded": "not-a-date", "dueDate": "still-bad"},
        ):
            res = classify_kev_bod2604(bad_entry, today=ref)
            self.assertFalse(res.is_urgent_3day)
            self.assertIsNone(res.window_days)
            self.assertEqual(res.window_status, "unknown")

        # Future date handled gracefully
        fut = classify_kev_bod2604(
            {"cveID": "CVE-2026-0015", "dateAdded": "2099-01-01", "dueDate": "2099-01-03"},
            today=ref,
        )
        self.assertTrue(fut.date_added_in_future)
        self.assertTrue(fut.is_urgent_3day)
        self.assertEqual(fut.window_days, 2)

        # Oversized notes field (120 KB) does not crash and stays bounded
        big = classify_kev_bod2604(
            {
                "cveID": "CVE-2026-0016",
                "dateAdded": "2026-06-10",
                "dueDate": "2026-06-20",
                "notes": ("forensic triage " + ("A" * 120_000)),
                "cwes": ["CWE-78", "CWE-99999"],
            },
            today=ref,
        )
        self.assertTrue(big.forensic_triage_required)
        self.assertIn("forensic triage", big.forensic_hints)
        self.assertEqual(big.critical_cwes, ("CWE-78",))

    def test_forensic_hints_critical_cwes_and_kev_pipeline_enrichment(self) -> None:
        payload = {
            "dateReleased": "2026-06-15",
            "catalogVersion": "2026.06.15",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-7777",
                    "dateAdded": "2026-06-12",
                    "dueDate": "2026-06-15",
                    "requiredAction": "Conduct forensic triage and collect evidence of compromise immediately.",
                    "notes": "Linked to CWE-78 and CWE-306 active exploitation.",
                    "cwes": ["CWE-89", "CWE-798"],
                },
                "malformed-entry-ignored",
            ],
        }
        snap = parse_kev_payload(payload)
        self.assertIn("CVE-2026-7777", snap.entries)
        bod = snap.entries["CVE-2026-7777"]["bod_26_04"]
        self.assertTrue(bod["is_urgent_3day"])
        self.assertEqual(bod["window_days"], 3)
        self.assertTrue(bod["forensic_triage_required"])
        self.assertIn("forensic triage", bod["forensic_hints"])
        self.assertIn("evidence", bod["forensic_hints"])
        self.assertIn("compromise", bod["forensic_hints"])
        self.assertEqual(set(bod["critical_cwes"]), set(CRITICAL_CWE_IDS))

        # CveAnalyzer.record_to_dict propagates bod_26_04 cleanly
        rec = CveRecord(
            cve_id="CVE-2026-7777",
            description="Critical edge appliance RCE",
            cvss_score=9.8,
            cvss_severity="CRITICAL",
            kev_listed=True,
            kev_due_date="2026-06-15",
        )
        as_dict = CveAnalyzer.record_to_dict(rec, kev_entry=snap.entries["CVE-2026-7777"])
        self.assertIsNotNone(as_dict["bod_26_04"])
        self.assertTrue(as_dict["bod_26_04"]["is_urgent_3day"])

        # Malformed top-level KEV JSON still raises CisaKevApiError safely
        with self.assertRaises(CisaKevApiError):
            parse_kev_payload({"vulnerabilities": "not-a-list"})


class TestPkg7bForensicTriagePlaybookAndUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_5_step_playbook_mapping_persistence_and_demo_mode_isolation(self) -> None:
        mapper = MitrePlaybookMapper()
        pb = mapper.get_bod2604_playbook()
        self.assertIsNotNone(pb)
        assert pb is not None
        self.assertEqual(pb.technique_id, BOD2604_PLAYBOOK_ID)
        self.assertEqual(len(pb.playbook_steps), 5)

        # Auto-maps when incident carries BOD 26-04 urgent 3-day assessment
        matches = mapper.map_incident({
            "risk_level": "CRITICAL",
            "risk_score": 95,
            "summary": "CISA KEV edge vulnerability detected",
            "bod_26_04": {"is_urgent_3day": True, "window_days": 2},
        })
        self.assertTrue(any(m.technique_id == BOD2604_PLAYBOOK_ID for m in matches))

        # Does NOT map on benign/SAFE records
        safe_matches = mapper.map_incident({
            "risk_level": "SAFE",
            "risk_score": 0,
            "summary": "Routine weekly maintenance notice",
        })
        self.assertEqual(safe_matches, [])

        # Persistence & Demo Mode DB isolation
        with tempfile.TemporaryDirectory() as tmp:
            real_db = DatabaseManager(Path(tmp) / "real.sqlite3")
            demo_db = DatabaseManager(Path(tmp) / "demo.sqlite3")
            MigrationRunner(real_db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            MigrationRunner(demo_db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            try:
                real_repo = IncidentRepository(real_db)
                demo_repo = IncidentRepository(demo_db)

                real_inc = real_repo.create(source="cve_kev", risk_score=90, summary="Real KEV case")
                demo_inc = demo_repo.create(source="demo_kev", risk_score=90, summary="Demo KEV case")

                # Persist steps in Demo Mode DB
                for step in pb.playbook_steps[:3]:
                    demo_repo.set_playbook_step(demo_inc.id, BOD2604_PLAYBOOK_ID, step.id, True)

                demo_prog = demo_repo.get_playbook_progress(demo_inc.id)
                self.assertEqual(sum(1 for v in demo_prog.values() if v), 3)

                # Real DB must remain completely untouched by Demo Mode toggles
                self.assertEqual(real_repo.get_playbook_progress(real_inc.id), {})
                self.assertEqual(real_repo.get_playbook_progress(demo_inc.id), {})

                # Persist all 5 steps in Real DB and verify reload
                for step in pb.playbook_steps:
                    real_repo.set_playbook_step(real_inc.id, BOD2604_PLAYBOOK_ID, step.id, True)
                real_prog = real_repo.get_playbook_progress(real_inc.id)
                self.assertEqual(sum(1 for v in real_prog.values() if v), 5)
            finally:
                real_db.close()
                demo_db.close()

    def test_playbook_panel_retranslate_ui_preserves_state_and_i18n_parity(self) -> None:
        mapper = MitrePlaybookMapper()
        matches = mapper.map_incident({
            "risk_level": "CRITICAL",
            "risk_score": 95,
            "summary": "BOD 26-04 urgent KEV forensic triage required",
            "bod_26_04": {"is_urgent_3day": True, "window_days": 3},
        })
        i18n_tr = I18nManager(language="tr")
        panel = MitrePlaybookPanel(i18n=i18n_tr)
        try:
            pb = mapper.get_bod2604_playbook()
            assert pb is not None
            initial_progress = {
                (BOD2604_PLAYBOOK_ID, pb.playbook_steps[0].id): True,
                (BOD2604_PLAYBOOK_ID, pb.playbook_steps[1].id): True,
            }
            panel.set_incident_data("INC-BOD-7B", matches, progress=initial_progress)
            self.assertEqual(panel.progress_counts(), (2, 5))
            self.assertIn("Adli Triyaj", panel.bod2604_banner.text())
            self.assertIn("Kapsam Belirleme", panel._checkboxes[(BOD2604_PLAYBOOK_ID, pb.playbook_steps[0].id)].text())

            # Switch to English via retranslate_ui and verify translation + preserved 2/5 state
            i18n_en = I18nManager(language="en")
            panel.retranslate_ui(i18n_en)
            self.assertEqual(panel.progress_counts(), (2, 5))
            self.assertIn("Forensic Triage", panel.bod2604_banner.text())
            self.assertIn("Scope Identification", panel._checkboxes[(BOD2604_PLAYBOOK_ID, pb.playbook_steps[0].id)].text())
            self.assertTrue(panel._checkboxes[(BOD2604_PLAYBOOK_ID, pb.playbook_steps[0].id)].isChecked())
            self.assertFalse(panel._checkboxes[(BOD2604_PLAYBOOK_ID, pb.playbook_steps[4].id)].isChecked())
        finally:
            panel.close()
            panel.deleteLater()

        # Verify tr.json == en.json parity
        root = Path(__file__).resolve().parents[2]
        tr_data = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))


if __name__ == "__main__":
    unittest.main()
