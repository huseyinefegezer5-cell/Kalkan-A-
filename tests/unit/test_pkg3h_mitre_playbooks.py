"""Offscreen unit tests for FAZ 4 / PAKET 3H: MITRE ATT&CK Mapping, SOC Playbook Cards & MIGRATION_007."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QLabel

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.resources import resource_path
from kalkan_ai.core.schemas import RiskLevel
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
)
from kalkan_ai.database.repositories import IncidentRepository
from kalkan_ai.engines.mitre_mapper import MitrePlaybookMapper
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestPkg3hMitrePlaybooks(unittest.TestCase):
    """Zero-network deterministic offscreen unit tests for PAKET 3H."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3h_")
        self.tmp_dir = Path(self._tmp.name)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    # 1. MIGRATION_007 Güvenliği, Veri Koruma & İdempotency
    def test_migration_007_safety_data_preservation_and_idempotency(self) -> None:
        db = DatabaseManager(self.tmp_dir / "v6_upgrade.sqlite3")
        try:
            m1_to_6 = (
                MIGRATION_001,
                MIGRATION_002,
                MIGRATION_003,
                MIGRATION_004,
                MIGRATION_005,
                MIGRATION_006,
            )
            r6 = MigrationRunner(db, m1_to_6).migrate(create_backup=False)
            self.assertEqual(r6.applied_versions, [1, 2, 3, 4, 5, 6])

            # Seed pre-existing v6 incident + tag + task
            inc_repo = IncidentRepository(db)
            inc = inc_repo.create(
                source="LegacyV6",
                risk_score=88,
                summary="Oltalama bağlantısı tespit edildi",
                risk_level=RiskLevel.CRITICAL,
            )
            inc_repo.add_tag(inc.id, "phishing")
            inc_repo.add_task(inc.id, "İlk inceleme")

            # Upgrade v6 -> v7 with verified backup
            m1_to_7 = (*m1_to_6, MIGRATION_007)
            r7 = MigrationRunner(db, m1_to_7).migrate(create_backup=True)
            self.assertEqual(r7.applied_versions, [7])
            self.assertEqual(r7.skipped_versions, [1, 2, 3, 4, 5, 6])
            self.assertIsNotNone(r7.backup)
            assert r7.backup is not None
            self.assertTrue(r7.backup.integrity_ok)

            # Verify existing v6 rows remain intact
            self.assertIsNotNone(inc_repo.get(inc.id))
            self.assertEqual(len(inc_repo.list_tags(inc.id)), 1)
            self.assertEqual(len(inc_repo.list_tasks(inc.id)), 1)

            # Verify table, index, and FK integrity
            with db.connection() as conn:
                tables = {
                    str(r["name"])
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                indexes = {
                    str(r["name"])
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
                }
                fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertIn("incident_playbook_progress", tables)
            self.assertIn("idx_inc_playbook_prog_incident", indexes)
            self.assertEqual(fk_errors, [])

            # Idempotent re-run succeeds with 0 applied and 7 skipped
            r7_repeat = MigrationRunner(db, m1_to_7).migrate(create_backup=False)
            self.assertEqual(r7_repeat.applied_versions, [])
            self.assertEqual(r7_repeat.skipped_versions, [1, 2, 3, 4, 5, 6, 7])
            self.assertEqual(MIGRATION_007.version, 7)
        finally:
            db.close()

    # 2. Katalog, resources.py Yüklemesi, TR/EN Paritesi & Süreç İçi Önbellek
    def test_mitre_catalog_resource_loading_bilingual_fields_and_cache(self) -> None:
        m1 = MitrePlaybookMapper()
        m2 = MitrePlaybookMapper()
        self.assertEqual(m1.load_warning, "")
        self.assertIs(m1.catalog, m2.catalog)

        required_ids = {
            "T1566.002",
            "T1566.001",
            "T1598",
            "T1059.001",
            "T1543.003",
            "T1070.001",
            "T1110",
            "T1136.001",
            "T1071",
            "T1204",
        }
        self.assertTrue(required_ids.issubset(set(m1.catalog.keys())))

        for tid in required_ids:
            tech = m1.catalog[tid]
            self.assertTrue(tech.tactic_tr and tech.tactic_en, f"Missing tactic on {tid}")
            self.assertTrue(tech.name_tr and tech.name_en, f"Missing name on {tid}")
            self.assertTrue(tech.summary_tr and tech.summary_en, f"Missing summary on {tid}")
            self.assertGreaterEqual(len(tech.playbook_steps), 4, f"Expected >=4 playbook steps on {tid}")
            for step in tech.playbook_steps:
                self.assertTrue(step.id and step.phase and step.title_tr and step.title_en)
                self.assertTrue(step.detail_tr and step.detail_en)

    # 3. Deterministik MITRE Eşleme Doğruluğu & Güvenli Kayıtta Sıfır Yanlış Pozitif
    def test_deterministic_mitre_mapping_and_zero_false_positives_on_safe(self) -> None:
        mapper = MitrePlaybookMapper()

        # Phishing link + credential harvesting
        m_phish = mapper.map_incident(
            {
                "risk_level": "CRITICAL",
                "risk_score": 95,
                "source": "IMAP",
                "summary": "Acil şifrenizi doğrulayın https://login-verify.evil.example",
                "result": {"saldiri_kategorisi": "Oltalama", "durum": "TEHLIKELI"},
            }
        )
        phish_ids = {m.technique_id for m in m_phish}
        self.assertIn("T1566.002", phish_ids)
        self.assertIn("T1598", phish_ids)

        # Suspicious .eml attachment + double extension
        m_att = mapper.map_incident(
            {
                "risk_level": "HIGH",
                "risk_score": 80,
                "source": "Yerel .eml",
                "summary": "Tehlikeli çift uzantılı e-posta eki: fatura.pdf.exe",
                "result": {"durum": "TEHLIKELI"},
            }
        )
        att_ids = {m.technique_id for m in m_att}
        self.assertIn("T1566.001", att_ids)
        self.assertIn("T1204", att_ids)

        # PowerShell -EncodedCommand / Event 4104
        m_ps = mapper.map_incident(
            {
                "risk_level": "HIGH",
                "risk_score": 85,
                "event_id": 4104,
                "summary": "powershell.exe -EncodedCommand SQBFAFgA",
            }
        )
        self.assertIn("T1059.001", {m.technique_id for m in m_ps})

        # Event 7045 (Windows Service)
        m_svc = mapper.map_incident({"risk_level": "HIGH", "event_id": 7045, "summary": "Yeni servis kuruldu"})
        self.assertIn("T1543.003", {m.technique_id for m in m_svc})

        # Event 104 / 1102 (Clear Windows Event Logs)
        m_clr = mapper.map_incident({"risk_level": "CRITICAL", "event_id": 1102, "summary": "Audit log was cleared"})
        self.assertIn("T1070.001", {m.technique_id for m in m_clr})

        # Event 4625 (Brute Force)
        m_bf = mapper.map_incident({"risk_level": "HIGH", "event_id": 4625, "summary": "Kaba kuvvet oturum denemesi"})
        self.assertIn("T1110", {m.technique_id for m in m_bf})

        # Event 4720 (Local Account)
        m_acct = mapper.map_incident({"risk_level": "HIGH", "event_id": 4720, "summary": "Yeni yerel hesap"})
        self.assertIn("T1136.001", {m.technique_id for m in m_acct})

        # IOC Threat Match -> T1071
        m_ioc = mapper.map_incident(
            {"risk_level": "HIGH", "risk_score": 75, "summary": "Şüpheli ağ trafiği"},
            ioc_links=[{"ioc_type": "ip", "value_norm": "198.51.100.42", "review_status": "APPROVED"}],
        )
        self.assertIn("T1071", {m.technique_id for m in m_ioc})

        # SAFE / benign and allowlisted records MUST yield empty MITRE list (zero false positives)
        self.assertEqual(
            mapper.map_incident(
                {
                    "risk_level": "SAFE",
                    "risk_score": 0,
                    "summary": "Haftalık toplantı notları",
                    "result": {"durum": "GUVENLI", "risk_skoru": 0},
                }
            ),
            [],
        )
        self.assertEqual(
            mapper.map_incident(
                {
                    "risk_level": "MEDIUM",
                    "risk_score": 30,
                    "summary": "Beyaz listedeki gönderici https://example.com",
                    "result": {"beyaz_liste": True},
                }
            ),
            [],
        )

    # 4. Playbook İlerleme Kalıcılığı, Toplu Sayaç & Demo Modu İzolasyonu
    def test_playbook_progress_persistence_batch_counts_and_demo_mode_isolation(self) -> None:
        db = DatabaseManager(self.tmp_dir / "pb_persist.sqlite3")
        try:
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            repo = IncidentRepository(db)
            inc1 = repo.create(source="Manual", risk_score=90, summary="Phishing link", risk_level=RiskLevel.CRITICAL)
            inc2 = repo.create(source="Manual", risk_score=80, summary="PowerShell -enc", risk_level=RiskLevel.HIGH)

            self.assertEqual(repo.get_playbook_progress(inc1.id), {})
            self.assertEqual(repo.get_completed_counts([]), {})

            repo.set_playbook_step(inc1.id, "T1566.002", "verify_url_offline", True)
            repo.set_playbook_step(inc1.id, "T1566.002", "check_click_exposure", True)
            repo.set_playbook_step(inc2.id, "T1059.001", "inspect_scriptblock", True)

            prog1 = repo.get_playbook_progress(inc1.id)
            self.assertTrue(prog1[("T1566.002", "verify_url_offline")])
            self.assertTrue(prog1[("T1566.002", "check_click_exposure")])
            self.assertEqual(repo.get_completed_counts([inc1.id, inc2.id]), {inc1.id: 2, inc2.id: 1})

            # Toggle back to False
            repo.set_playbook_step(inc1.id, "T1566.002", "check_click_exposure", False)
            self.assertFalse(repo.get_playbook_progress(inc1.id)[("T1566.002", "check_click_exposure")])
            self.assertEqual(repo.get_completed_counts([inc1.id, inc2.id]), {inc1.id: 1, inc2.id: 1})
        finally:
            db.close()

        # Demo Mode isolation: toggling playbook steps in Demo Mode must NOT touch real DB SHA-256
        live_dir = self.tmp_dir / "live_isolation"
        live_dir.mkdir(parents=True, exist_ok=True)
        self.win = KalkanWindow(config=AppConfig(data_dir=live_dir), auto_check_status=False, enable_tray=False)
        live_db_path = self.win.db_path
        with self.win.db.connection() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        sha_before = _sha256_file(live_db_path)

        self.assertTrue(self.win.demo_controller.enter_demo())
        demo_incidents = self.win.incident_repo.list_incidents(limit=10)
        self.assertGreater(len(demo_incidents), 0)
        demo_inc = max(demo_incidents, key=lambda i: i.risk_score)
        demo_inc_id = demo_inc.id
        self.win.alerts_page.select_incident_by_id(demo_inc_id)
        self.app.processEvents()

        # Toggle first playbook step inside Demo Mode
        cbs = list(self.win.alerts_page.mitre_panel._checkboxes.values())
        self.assertGreater(len(cbs), 0)
        cbs[0].setChecked(True)
        self.app.processEvents()
        self.assertTrue(any(self.win.incident_repo.get_playbook_progress(demo_inc_id).values()))

        self.assertTrue(self.win.demo_controller.exit_demo())
        with self.win.db.connection() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        sha_after = _sha256_file(live_db_path)
        self.assertEqual(sha_before, sha_after)

    # 5. UI Sanitization, Canlı Durum Korumalı retranslate_ui, Locale Paritesi & Temiz Kapanış
    def test_ui_sanitization_i18n_live_state_preservation_locale_parity_and_cleanup(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        mitre_keys = [k for k in tr_data if k.startswith("mitre.")]
        self.assertGreaterEqual(len(mitre_keys), 10)

        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        inc = self.win.incident_repo.create(
            source="IMAP",
            risk_score=92,
            summary="Şifrenizi doğrulayın\u202e\u200b https://evil.example/login",
            risk_level=RiskLevel.CRITICAL,
        )
        self.win._reload_all_views()
        self.win.alerts_page.select_incident_by_id(inc.id)
        self.app.processEvents()

        panel = self.win.alerts_page.mitre_panel
        self.assertGreaterEqual(self.win.alerts_page.detail_tabs.count(), 5)
        self.assertIn("T1566.002", panel.matched_technique_ids)
        self.assertIn("T1598", panel.matched_technique_ids)

        # Verify no BiDi / zero-width chars leak into any label inside MitrePlaybookPanel
        for lbl in panel.findChildren(QLabel):
            txt = lbl.text()
            self.assertNotIn("\u202e", txt)
            self.assertNotIn("\u200b", txt)

        # Check first step and verify persistence + progress counter
        key0 = next(iter(panel._checkboxes.keys()))
        panel._checkboxes[key0].setChecked(True)
        self.app.processEvents()
        done_tr, total_tr = panel.progress_counts()
        self.assertEqual(done_tr, 1)
        self.assertGreaterEqual(total_tr, 8)
        self.assertIn(f"1/{total_tr}", panel.progress_badge.text())
        self.assertTrue(self.win.incident_repo.get_playbook_progress(inc.id).get(key0))

        # Switch TR -> EN -> TR preserves checked state, progress counter & mapped techniques
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()
        self.assertIn("MITRE ATT&CK", panel.title_label.text())
        self.assertIn(f"Progress: 1/{total_tr}", panel.progress_badge.text())
        self.assertTrue(panel._checkboxes[key0].isChecked())

        self.win.i18n_controller.set_language("tr")
        self.app.processEvents()
        self.assertIn(f"İlerleme: 1/{total_tr}", panel.progress_badge.text())
        self.assertTrue(panel._checkboxes[key0].isChecked())

        # Light/Dark theme switch succeeds cleanly
        self.win.alerts_page.apply_theme(DARK_TOKENS)
        self.win.alerts_page.apply_theme(LIGHT_TOKENS)


if __name__ == "__main__":
    unittest.main()
