"""Offscreen unit tests for PAKET 5B: Sigma-Lite Rule Studio & STIX 2.1 / CSV IOC Importer."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine, RuleValidationError
from kalkan_ai.services.ioc_importer import (
    IocImporter,
    IocImportLimitError,
    normalize_ioc,
)
from kalkan_ai.services.rule_studio_service import RuleStudioService
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg5bRuleStudioAndReDoS(unittest.TestCase):
    def test_valid_rule_crud_dry_run_and_builtin_protection(self):
        engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        studio = RuleStudioService(engine)

        created = studio.save_rule({
            "id": "CUSTOM-C2-01",
            "title": "Suspicious Encoded PowerShell",
            "description": "Detects -EncodedCommand usage",
            "target": "event_log",
            "severity": "HIGH",
            "match_mode": "any_of",
            "patterns": ["regex:(?:^|\\s)-encodedcommand\\b", "FromBase64String"],
            "not_patterns": ["BenignTestHarness"],
        })
        self.assertEqual(created.id, "CUSTOM-C2-01")
        self.assertFalse(created.builtin)

        # Dry-run match
        hit = studio.dry_run("CUSTOM-C2-01", "powershell.exe -EncodedCommand SQBFAFgA")
        self.assertTrue(hit.matched)
        self.assertEqual(hit.severity, "HIGH")
        self.assertFalse(hit.timed_out)

        # Dry-run suppressed by not_patterns
        suppressed = studio.dry_run("CUSTOM-C2-01", "powershell.exe -EncodedCommand ABC BenignTestHarness")
        self.assertFalse(suppressed.matched)
        self.assertTrue(suppressed.suppressed_by_not_pattern)

        # Dry-run miss
        miss = studio.dry_run("CUSTOM-C2-01", "normal system startup event")
        self.assertFalse(miss.matched)

        # Delete custom rule works; built-in rule is protected
        self.assertTrue(studio.delete_rule("CUSTOM-C2-01"))
        self.assertIsNone(studio.get_rule("CUSTOM-C2-01"))
        with self.assertRaises(RuleValidationError):
            studio.delete_rule("KALKAN-PS-001")

    def test_redos_and_invalid_schema_rejected(self):
        engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        studio = RuleStudioService(engine)

        for evil_pattern in (
            "regex:(a+)+$",
            "regex:(.*)*foo",
            "regex:(a|aa)+",
            "regex:([a-z]+){2,}",
            "regex:\\1+",
            "x" * 300,
        ):
            with self.assertRaises(RuleValidationError):
                studio.validate_rule({
                    "id": "CUSTOM-BAD-1",
                    "title": "Evil",
                    "target": "event_log",
                    "severity": "HIGH",
                    "patterns": [evil_pattern],
                })

        with self.assertRaises(RuleValidationError):
            studio.validate_rule({
                "id": "bad id with spaces",
                "title": "Bad",
                "target": "event_log",
                "severity": "HIGH",
                "patterns": ["abc"],
            })


class TestPkg5bIocImporter(unittest.TestCase):
    def test_csv_normalization_dedup_and_quarantine(self):
        md5_val = "d41d8cd98f00b204e9800998ecf8427e"
        sha1_val = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sha256_val = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        csv_text = "\n".join([
            "type,value,verdict,description,tags",
            "ipv4,185.199.110.42,MALICIOUS,C2 IP,c2;botnet",
            "ipv6,2001:0db8:0000:0000:0000:0000:0000:0001,MALICIOUS,IPv6 C2,c2",
            "domain,Evil-Domain[.]XYZ,MALICIOUS,Phishing domain,phishing",
            "url,hxxps://evil.example/login?token=TOPSECRET123&a=1,MALICIOUS,Credential lure,phishing",
            f"md5,{md5_val.upper()},MALICIOUS,Dropper MD5,malware",
            f"sha1,{sha1_val.upper()},MALICIOUS,Dropper SHA1,malware",
            f"sha256,{sha256_val.upper()},MALICIOUS,Dropper SHA256,malware",
            "domain,evil-domain.xyz,MALICIOUS,Duplicate domain,phishing",
            "ipv4,not-an-ip,MALICIOUS,Corrupt IP,bad",
            "domain,=CMD|' /C calc'!A0,MALICIOUS,CSV injection,bad",
        ])

        importer = IocImporter()
        res = importer.parse_csv_text(csv_text, source_name="test.csv")
        self.assertEqual(res.valid_count, 7)
        self.assertEqual(res.duplicate_count, 1)
        self.assertEqual(res.quarantined_count, 2)
        self.assertEqual(len(res.errors), 2)

        by_type = {r.ioc_type: r.value_norm for r in res.valid_records}
        self.assertEqual(by_type["ipv4"], "185.199.110.42")
        self.assertEqual(by_type["ipv6"], "2001:db8::1")
        self.assertEqual(by_type["domain"], "evil-domain.xyz")
        self.assertNotIn("TOPSECRET123", by_type["url"])
        self.assertEqual(by_type["md5"], md5_val)
        self.assertEqual(by_type["sha1"], sha1_val)
        self.assertEqual(by_type["sha256"], sha256_val)

    def test_stix21_bundle_import_quarantine_and_size_limit(self):
        bundle = {
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {
                    "type": "identity",
                    "id": "identity--22222222-2222-4222-8222-222222222222",
                    "name": "Feed",
                },
                {
                    "type": "indicator",
                    "id": "indicator--33333333-3333-4333-8333-333333333333",
                    "pattern": "[ipv4-addr:value = '198.51.100.77']",
                    "name": "Bad IP",
                },
                {
                    "type": "indicator",
                    "id": "indicator--44444444-4444-4444-8444-444444444444",
                    "pattern": "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
                    "name": "Bad Hash",
                },
                {
                    "type": "indicator",
                    "id": "indicator--55555555-5555-4555-8555-555555555555",
                    "pattern": "[unsupported:foo = 'bar']",
                    "name": "Poisoned pattern",
                },
            ],
        }
        importer = IocImporter()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "feed.json"
            p.write_text(json.dumps(bundle), encoding="utf-8")
            res = importer.import_file(p)
            self.assertEqual(res.source_format, "stix21")
            self.assertEqual(res.valid_count, 2)
            self.assertEqual(res.quarantined_count, 1)

            # Enforce file size cap cleanly
            tiny_importer = IocImporter(max_file_bytes=1024, max_records=2)
            big = Path(tmp) / "too_big.csv"
            big.write_text("type,value\n" + ("ipv4,1.2.3.4\n" * 200), encoding="utf-8")
            with self.assertRaises(IocImportLimitError):
                tiny_importer.import_file(big)

            # Enforce record count cap cleanly
            with self.assertRaises(IocImportLimitError):
                tiny_importer.parse_csv_text("type,value\nipv4,1.1.1.1\nipv4,2.2.2.2\nipv4,3.3.3.3\n")


class TestPkg5bRuleStudioUiAndI18n(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_settings_rule_studio_save_dry_run_delete_and_i18n_parity(self):
        # Verify tr.json == en.json parity
        root = Path(__file__).resolve().parents[2]
        tr_data = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))

        i18n = I18nManager()
        engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        dlg = SettingsDialog(i18n=i18n, demo_active=True, rule_engine=engine)
        try:
            dlg.rule_id_edit.setText("CUSTOM-UI-01")
            dlg.rule_title_edit.setText("Suspicious WScript")
            dlg.rule_patterns_edit.setText("wscript.exe, regex:\\bcscript\\b")
            ok_save, _ = dlg.save_studio_rule()
            self.assertTrue(ok_save)
            self.assertIsNotNone(engine.get_rule("CUSTOM-UI-01"))

            dlg.rule_dry_run_input.setText("cmd.exe /c wscript.exe payload.vbs")
            matched, msg = dlg.run_studio_dry_run()
            self.assertTrue(matched)
            self.assertIn("CUSTOM-UI-01", msg)

            ok_del, _ = dlg.delete_selected_rule()
            self.assertTrue(ok_del)
            self.assertIsNone(engine.get_rule("CUSTOM-UI-01"))

            i18n.set_language("en")
            dlg.retranslate_ui(i18n)
            self.assertEqual(dlg.rule_save_button.text(), "Save Rule")
            self.assertEqual(dlg.rule_delete_button.text(), "Delete Rule")
            self.assertEqual(dlg.rule_dry_run_button.text(), "Run Dry-Run")
        finally:
            cleanup_qt_widgets(dlg)


if __name__ == "__main__":
    unittest.main()
