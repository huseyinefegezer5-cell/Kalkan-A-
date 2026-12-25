"""Offscreen unit tests for FAZ 2 / PAKET 3D: Drag-and-Drop File & .eml Static Analysis + Local Rule Engine."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat as stat_mod
import sys
import tempfile
import time
import unittest
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.resources import resource_path
from kalkan_ai.core.schemas import IocType
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import IocRepository, ThreatIntelRepository
from kalkan_ai.engines.file_static_analyzer import (
    EmlStaticSummary,
    ExtractedFileIoc,
    FileStaticAnalysisReport,
    FileStaticAnalyzer,
    HIGH_ENTROPY_THRESHOLD,
    MAX_FILE_SIZE_BYTES,
)
from kalkan_ai.engines.local_rule_engine import LocalRuleEngine, RuleMatch
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from kalkan_ai.ui.desktop.widgets.drop_analyzer_panel import DropAnalyzerPanel
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg3dFileStatic(unittest.TestCase):
    """Zero-network deterministic offscreen tests for PAKET 3D."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3d_")
        self.tmp_dir = Path(self._tmp.name)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    def _wait_for(self, predicate, *, timeout_s: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        self.app.processEvents()
        return bool(predicate())

    # 1. Yerel Desen Kural Motoru (resource_path + _MEIPASS + 5 kural ailesi + masum metin)
    def test_local_rule_engine_resource_loading_matches_and_clean_text(self) -> None:
        engine = LocalRuleEngine()
        self.assertGreaterEqual(engine.rules_loaded, 5)
        self.assertEqual(engine.load_warning, "")

        # Verify PyInstaller _MEIPASS resolution works identically
        fake_meipass = self.tmp_dir / "meipass_bundle"
        target_rules = fake_meipass / "kalkan_ai" / "data" / "local_static_rules.json"
        target_rules.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(resource_path("kalkan_ai", "data", "local_static_rules.json"), target_rules)
        with patch.object(sys, "_MEIPASS", str(fake_meipass), create=True):
            bundled_engine = LocalRuleEngine()
            self.assertEqual(bundled_engine.rules_path, target_rules)
            self.assertEqual(bundled_engine.rules_loaded, engine.rules_loaded)

        # Match each rule family
        ps_ids = {m.rule_id for m in engine.scan_bytes(b"powershell.exe -enc SQBFAFgA FromBase64String").matches}
        self.assertIn("KALKAN_PS_ENCODED", ps_ids)

        macro_ids = {m.rule_id for m in engine.scan_bytes(b"Sub AutoOpen()\r\nMsgBox 1\r\nEnd Sub").matches}
        self.assertIn("KALKAN_OFFICE_MACRO_AUTOEXEC", macro_ids)

        pdf_ids = {m.rule_id for m in engine.scan_bytes(b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript >> >>").matches}
        self.assertIn("KALKAN_PDF_ACTIVE_ACTIONS", pdf_ids)

        hta_ids = {m.rule_id for m in engine.scan_bytes(b'var sh = new ActiveXObject("WScript.Shell");').matches}
        self.assertIn("KALKAN_SUSPICIOUS_SCRIPT_HTA", hta_ids)

        pe_ids = {m.rule_id for m in engine.scan_bytes(b"MZ\x90\x00VirtualAlloc\x00CreateRemoteThread\x00").matches}
        self.assertIn("KALKAN_PE_INJECTION_APIS", pe_ids)

        # Innocent plain text -> 0 matches
        clean = engine.scan_bytes(b"Merhaba, haftalik toplanti notlari ekte yer almaktadir. Tesekkurler.")
        self.assertEqual(clean.matches, ())

        # Corrupt JSON rule file never crashes
        bad_rules = self.tmp_dir / "corrupt_rules.json"
        bad_rules.write_text("{not valid json", encoding="utf-8")
        corrupt_engine = LocalRuleEngine(rules_path=bad_rules)
        self.assertEqual(corrupt_engine.rules_loaded, 0)
        self.assertTrue(bool(corrupt_engine.load_warning))

    # 2. Masquerading (MZ + .pdf) & Shannon Entropisi
    def test_masquerading_pe_as_pdf_and_shannon_entropy_contrast(self) -> None:
        analyzer = FileStaticAnalyzer()

        # Synthetic PE binary masquerading as .pdf
        fake_pdf = self.tmp_dir / "fatura.pdf"
        fake_pdf.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00VirtualAlloc\x00WriteProcessMemory\x00CreateRemoteThread\x00")
        rep_masq = analyzer.analyze(fake_pdf)
        self.assertTrue(rep_masq.ok)
        self.assertEqual(rep_masq.magic_type, "pe_executable")
        self.assertTrue(rep_masq.extension_mismatch)
        self.assertEqual(rep_masq.risk_level, "CRITICAL")
        self.assertIn("KALKAN_PE_INJECTION_APIS", {m.rule_id for m in rep_masq.rule_matches})

        # High-entropy random bytes (> 7.2) vs low-entropy repetitive text
        high_ent_file = self.tmp_dir / "packed_blob.bin"
        high_ent_file.write_bytes(os.urandom(32_768))
        rep_high = analyzer.analyze(high_ent_file)
        self.assertTrue(rep_high.ok)
        self.assertGreater(rep_high.shannon_entropy, HIGH_ENTROPY_THRESHOLD)
        self.assertTrue(rep_high.high_entropy)
        self.assertFalse(rep_high.naturally_compressed)

        low_ent_file = self.tmp_dir / "plain_notes.txt"
        low_ent_file.write_bytes(b"AAAA" * 4096)
        rep_low = analyzer.analyze(low_ent_file)
        self.assertTrue(rep_low.ok)
        self.assertLess(rep_low.shannon_entropy, 1.0)
        self.assertFalse(rep_low.high_entropy)
        self.assertEqual(rep_low.risk_level, "SAFE")

    # 3. Boyut (25 MB) & Hata Sınırları (dizin, PermissionError)
    def test_oversized_file_directory_and_permission_error_handled_safely(self) -> None:
        analyzer = FileStaticAnalyzer()
        sample = self.tmp_dir / "oversized.bin"
        sample.write_bytes(b"small placeholder")

        # 26 MB mocked stat -> rejected BEFORE Path.open is ever called
        fake_stat = SimpleNamespace(st_mode=stat_mod.S_IFREG | 0o644, st_size=MAX_FILE_SIZE_BYTES + 1024 * 1024)
        with patch("kalkan_ai.engines.file_static_analyzer.os.stat", return_value=fake_stat), patch.object(
            Path, "open", side_effect=AssertionError("Oversized file MUST NOT be opened!")
        ):
            rep_big = analyzer.analyze(sample)
        self.assertFalse(rep_big.ok)
        self.assertEqual(rep_big.error_code, "too_large")

        # Directory path rejected cleanly
        rep_dir = analyzer.analyze(self.tmp_dir)
        self.assertFalse(rep_dir.ok)
        self.assertEqual(rep_dir.error_code, "not_regular_file")

        # PermissionError handled cleanly without crashing
        with patch("kalkan_ai.engines.file_static_analyzer.os.stat", side_effect=PermissionError("denied")):
            rep_perm = analyzer.analyze(sample)
        self.assertFalse(rep_perm.ok)
        self.assertEqual(rep_perm.error_code, "permission_denied")

    # 4. .eml Statik Analizi (From/Reply-To, SPF/DKIM/DMARC, Gövde IOC, Ek SHA-256 & Denetim)
    def test_eml_static_analysis_headers_auth_iocs_and_attachments(self) -> None:
        msg = EmailMessage()
        msg["From"] = "Finans <finans@kurum.example>"
        msg["Reply-To"] = "destek@saldirgan.example"
        msg["Return-Path"] = "<bounce@saldirgan.example>"
        msg["Subject"] = "Acil Fatura Onayi"
        msg["Date"] = "Fri, 25 Dec 2026 10:00:00 +0300"
        msg["Authentication-Results"] = "mx.kurum.example; spf=fail dkim=none dmarc=fail"
        msg.set_content(
            "Lutfen faturanizi inceleyin: https://billing-alert.evil.example/pay\n"
            "Sunucu IP: 198.51.100.42\n"
        )
        att_payload = b'MZ\x90\x00CreateObject("WScript.Shell")\n'
        att_sha256 = hashlib.sha256(att_payload).hexdigest()
        msg.add_attachment(
            att_payload,
            maintype="application",
            subtype="octet-stream",
            filename="fatura_2026.pdf.exe",
        )

        eml_path = self.tmp_dir / "phish_sample.eml"
        eml_path.write_bytes(msg.as_bytes())

        rep = FileStaticAnalyzer().analyze(eml_path)
        self.assertTrue(rep.ok)
        self.assertIsNotNone(rep.eml_details)
        assert rep.eml_details is not None
        self.assertTrue(rep.eml_details.reply_to_mismatch)
        self.assertEqual(rep.eml_details.spf_status, "fail")
        self.assertEqual(rep.eml_details.dkim_status, "none")
        self.assertEqual(rep.eml_details.dmarc_status, "fail")
        self.assertEqual(len(rep.eml_details.attachments), 1)
        att = rep.eml_details.attachments[0]
        self.assertEqual(att.filename, "fatura_2026.pdf.exe")
        self.assertEqual(att.sha256, att_sha256)
        self.assertTrue(att.dangerous)
        self.assertTrue(att.double_extension)
        self.assertIn("KALKAN_SUSPICIOUS_SCRIPT_HTA", {m.rule_id for m in att.rule_matches})

        ioc_vals = {(i.ioc_type, i.value_norm) for i in rep.extracted_iocs}
        self.assertIn(("domain", "billing-alert.evil.example"), ioc_vals)
        self.assertIn(("ip", "198.51.100.42"), ioc_vals)
        self.assertIn(rep.risk_level, {"HIGH", "CRITICAL"})

    # 5. Salt Okunur Yerel IOC & Feed Çapraz Kontrolü (+ Demo Mode Rebinding)
    def test_local_ioc_and_feed_cross_check_and_demo_mode_rebinding(self) -> None:
        db_path = self.tmp_dir / "intel_test.sqlite3"
        db = DatabaseManager(db_path)
        MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        ioc_repo = IocRepository(db)
        ti_repo = ThreatIntelRepository(db)

        sample_file = self.tmp_dir / "payload.txt"
        sample_file.write_bytes(b"Connect to https://login-verify.evil.example/c2 for config\n")
        sample_sha = hashlib.sha256(sample_file.read_bytes()).hexdigest()

        ind_sha = ioc_repo.ensure_indicator(ioc_type=IocType.SHA256, value_norm=sample_sha)
        ind_dom = ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="login-verify.evil.example")
        imp = ti_repo.create_feed_import(
            feed_name="local_test_feed.csv",
            feed_format="CSV",
            file_sha256="b" * 64,
            record_count=2,
        )
        ti_repo.add_feed_entry(
            feed_import_id=int(imp["id"]),
            indicator_id=int(ind_sha.id or 0),
            verdict="MALICIOUS",
            confidence=0.95,
            summary="Bilinen zararli dosya hash",
        )
        ti_repo.add_feed_entry(
            feed_import_id=int(imp["id"]),
            indicator_id=int(ind_dom.id or 0),
            verdict="MALICIOUS",
            confidence=0.90,
            summary="Bilinen zararli alan adi",
        )

        rep = FileStaticAnalyzer(ioc_repo=ioc_repo, threat_intel_repo=ti_repo).analyze(sample_file)
        self.assertTrue(rep.ok)
        self.assertEqual(rep.risk_level, "CRITICAL")
        matched_vals = {m.value_norm: m for m in rep.local_intel_matches}
        self.assertIn(sample_sha, matched_vals)
        self.assertIn("login-verify.evil.example", matched_vals)
        self.assertEqual(matched_vals[sample_sha].feed_verdicts, ("MALICIOUS",))
        db.close()

        # Verify DemoModeController rebinds AnalysisToolsController repos & async analysis uses demo SQLite
        live_dir = self.tmp_dir / "live_app"
        win = KalkanWindow(config=AppConfig(data_dir=live_dir), auto_check_status=False, enable_tray=False)
        self.win = win
        live_ioc_repo = win.ioc_repo
        self.assertIs(win.analysis_tools._ioc_repo, live_ioc_repo)

        self.assertTrue(win.demo_controller.enter_demo())
        self.assertIs(win.analysis_tools._ioc_repo, win.ioc_repo)
        self.assertIsNot(win.analysis_tools._ioc_repo, live_ioc_repo)

        completed: list[FileStaticAnalysisReport] = []
        win.analysis_tools.file_analysis_completed.connect(completed.append)
        self.assertTrue(win.analysis_tools.analyze_file_static(str(sample_file)))
        self.assertTrue(self._wait_for(lambda: len(completed) == 1))
        # Demo DB seeds login-verify.evil.example in threat_feed_entries!
        demo_matched = {m.value_norm for m in completed[0].local_intel_matches}
        self.assertIn("login-verify.evil.example", demo_matched)

        self.assertTrue(win.demo_controller.exit_demo())
        self.assertIs(win.analysis_tools._ioc_repo, live_ioc_repo)

    # 6. UI Sanitization, i18n Durum Koruması & Offscreen Temizlik
    def test_drop_panel_sanitization_i18n_state_preservation_and_cleanup(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertTrue(any(k.startswith("file_analyzer.") for k in tr_data))

        panel = DropAnalyzerPanel(tokens=LIGHT_TOKENS, i18n=I18nManager(language="tr"))
        for tbl in (panel.rules_table, panel.eml_attachments_table, panel.ioc_table):
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assertEqual(panel.identity_summary_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(panel.eml_summary_label.textFormat(), Qt.TextFormat.PlainText)

        # Dropping a directory must be rejected cleanly
        self.assertFalse(panel.submit_file_path(str(self.tmp_dir)))

        # Render malicious BiDi + XSS filename, .eml subject, and URL IOC
        fake_report = FileStaticAnalysisReport(
            file_path="C:/tmp/test.eml",
            file_name="fatura\u202e<img src=x onerror=alert(1)>.eml",
            file_extension=".eml",
            size_bytes=2048,
            sha256="c" * 64,
            sha1="d" * 40,
            md5="e" * 32,
            magic_type="eml_message",
            extension_mismatch=False,
            shannon_entropy=4.2,
            rule_matches=(
                RuleMatch(
                    rule_id="KALKAN_PS_ENCODED",
                    name="Encoded PowerShell",
                    severity="high",
                    category="script_execution",
                    tags=("powershell",),
                    mitre_id="T1059.001",
                    description_tr="TR aciklama",
                    description_en="EN description",
                    matched_patterns=("-enc",),
                ),
            ),
            extracted_iocs=(
                ExtractedFileIoc(ioc_type="url", value_norm="https://evil.example/\u202e<b>x</b>", source="eml_body"),
            ),
            eml_details=EmlStaticSummary(
                from_header="spoof@evil.example",
                reply_to="other@phish.example",
                return_path="<b@evil.example>",
                subject="Urgent\u202e<script>alert(1)</script>",
                date="2026-12-25",
                reply_to_mismatch=True,
                spf_status="fail",
                dkim_status="none",
                dmarc_status="fail",
                auth_results_raw="spf=fail",
                attachments=(),
            ),
            risk_level="HIGH",
        )
        panel.show_report(fake_report)
        self.assertFalse(panel.eml_card.isHidden())
        self.assertNotIn("\u202e", panel.identity_summary_label.text())
        self.assertNotIn("\u202e", panel.eml_summary_label.text())
        url_cell = panel.ioc_table.item(1, 1).text()
        self.assertNotIn("\u202e", url_cell)
        self.assertIn("hxxps://evil[.]example", url_cell)

        # Live-state-preserving retranslate_ui: TR -> EN -> TR must keep rendered report intact
        panel.retranslate_ui(I18nManager(language="en"))
        self.assertEqual(panel.browse_button.text(), "Select File…")
        self.assertIn("c" * 64, panel.identity_summary_label.text())
        self.assertEqual(panel.rules_table.rowCount(), 1)
        self.assertFalse(panel.eml_card.isHidden())

        panel.apply_theme(DARK_TOKENS)
        panel.retranslate_ui(I18nManager(language="tr"))
        self.assertEqual(panel.browse_button.text(), "Dosya Seç…")
        self.assertIn("c" * 64, panel.identity_summary_label.text())
        self.assertEqual(panel.rules_table.rowCount(), 1)

        cleanup_qt_widgets(panel)


if __name__ == "__main__":
    unittest.main()
