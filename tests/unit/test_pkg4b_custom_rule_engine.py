"""Unit & offscreen UI tests for PAKET 4B: Custom Detection Rule Engine (Sigma / YARA-Lite)."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.endpoint.event_log_summarizer import WindowsEventLogSummarizer
from kalkan_ai.endpoint.system_inventory import CollectionStatus, CommandResult
from kalkan_ai.rules import (
    MAX_PATTERN_LEN,
    CustomRuleEngine,
    RuleValidationError,
    builtin_soc_rules,
    validate_rule_dict,
)
from kalkan_ai.ui.desktop.pages.endpoint_page import EndpointPage
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class TestCustomRuleEngine(unittest.TestCase):
    """Core Sigma/YARA-lite evaluation, ReDoS validation, and Demo/Temp isolation tests."""

    def test_builtin_rules_present_and_match_modes_with_not_patterns(self) -> None:
        self.assertGreaterEqual(len(builtin_soc_rules()), 8)
        engine = CustomRuleEngine(rules_path=None, demo_mode=True)

        # any_of + regex + plain text + not_patterns
        engine.add_or_update_rule(
            {
                "id": "USER-ANY-01",
                "title": "Custom AnyOf Rule",
                "description": "Matches either token unless excluded.",
                "target": "event_log",
                "severity": "HIGH",
                "mitre_technique": "T1059.001",
                "match_mode": "any_of",
                "patterns": ["secret_beacon", "regex:\\bcustom_dropper_\\d+\\b"],
                "not_patterns": ["benign_override"],
            },
            persist=False,
        )
        engine.add_or_update_rule(
            {
                "id": "USER-ALL-02",
                "title": "Custom AllOf Rule",
                "description": "Requires both tokens.",
                "target": "event_log",
                "severity": "CRITICAL",
                "mitre_technique": "T1105",
                "match_mode": "all_of",
                "patterns": ["alpha_stage", "regex:\\bbeta_payload\\b"],
                "not_patterns": [],
            },
            persist=False,
        )

        # Match any_of via regex
        hits1 = engine.evaluate("Detected custom_dropper_42 in script", target="event_log")
        self.assertTrue(any(h.rule_id == "USER-ANY-01" for h in hits1))

        # Excluded by not_patterns
        hits_excl = engine.evaluate("Detected custom_dropper_42 with benign_override", target="event_log")
        self.assertFalse(any(h.rule_id == "USER-ANY-01" for h in hits_excl))

        # all_of partial -> no match
        hits_part = engine.evaluate("Only alpha_stage present", target="event_log")
        self.assertFalse(any(h.rule_id == "USER-ALL-02" for h in hits_part))

        # all_of complete -> match
        hits_all = engine.evaluate("Found alpha_stage and BETA_PAYLOAD", target="event_log")
        self.assertTrue(any(h.rule_id == "USER-ALL-02" for h in hits_all))

    def test_redos_oversized_pattern_and_malformed_json_rejected(self) -> None:
        # Catastrophic backtracking / nested quantifiers rejected
        for bad_regex in ("regex:(a+)+$", "regex:(.*)*foo", "regex:(\\w+){2,5}+", "regex:([a-z]+)*"):
            with self.assertRaises(RuleValidationError):
                validate_rule_dict(
                    {
                        "id": "BAD-REDOS",
                        "title": "ReDoS",
                        "target": "event_log",
                        "severity": "HIGH",
                        "patterns": [bad_regex],
                    }
                )

        # Oversized pattern (> 256 chars) rejected
        with self.assertRaises(RuleValidationError):
            validate_rule_dict(
                {
                    "id": "BAD-LEN",
                    "title": "Too long",
                    "target": "event_log",
                    "severity": "LOW",
                    "patterns": ["A" * (MAX_PATTERN_LEN + 1)],
                }
            )

        # Malformed JSON file import rejected cleanly
        engine = CustomRuleEngine(rules_path=None, demo_mode=True)
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = pathlib.Path(tmp) / "broken.json"
            bad_file.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(RuleValidationError):
                engine.import_json_file(bad_file)

    def test_persistence_in_temp_dir_and_demo_mode_never_writes_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules_file = pathlib.Path(tmp) / "custom_rules.json"
            eng1 = CustomRuleEngine(rules_path=rules_file, demo_mode=False)
            eng1.set_rule_enabled("KALKAN-PS-001", False)
            eng1.add_or_update_rule(
                {
                    "id": "USER-PERSIST-01",
                    "title": "Persisted Rule",
                    "description": "Saved in temp dir only.",
                    "target": "event_log",
                    "severity": "MEDIUM",
                    "mitre_technique": "T1059",
                    "patterns": ["unique_persist_token"],
                }
            )
            self.assertTrue(rules_file.is_file())

            # Reload from temp file
            eng2 = CustomRuleEngine(rules_path=rules_file, demo_mode=False)
            self.assertFalse(eng2.get_rule("KALKAN-PS-001").enabled)
            self.assertIsNotNone(eng2.get_rule("USER-PERSIST-01"))

            # Demo Mode engine MUST NOT touch disk
            demo_path = pathlib.Path(tmp) / "demo_should_not_exist.json"
            eng_demo = CustomRuleEngine(rules_path=demo_path, demo_mode=True)
            eng_demo.set_rule_enabled("KALKAN-PS-001", False)
            self.assertFalse(demo_path.exists())

    def test_event_log_summarizer_runs_custom_rules_on_deobfuscated_ps_and_boosts_upward(self) -> None:
        engine = CustomRuleEngine(rules_path=None, demo_mode=True)
        engine.add_or_update_rule(
            {
                "id": "USER-DEOBF-99",
                "title": "Custom Decoded Payload Rule",
                "description": "Matches custom token inside decoded PowerShell.",
                "target": "event_log",
                "severity": "CRITICAL",
                "mitre_technique": "T1059.001",
                "patterns": ["kalkan_custom_beacon_marker"],
            },
            persist=False,
        )

        # Encoded command containing the custom marker (even without IEX/DownloadString)
        b64 = base64.b64encode("Write-Output 'kalkan_custom_beacon_marker'".encode("utf-16-le")).decode("ascii")
        mock_payloads = {
            "eventlog_system_24h": CommandResult(status=CollectionStatus.COLLECTED, stdout="[]"),
            "eventlog_powershell_24h": CommandResult(
                status=CollectionStatus.COLLECTED,
                stdout=json.dumps([
                    {
                        "TimeCreated": "2026-12-25T21:00:00Z",
                        "Id": 4104,
                        "LevelDisplayName": "Information",
                        "ProviderName": "Microsoft-Windows-PowerShell",
                        "Message": f"powershell.exe -EncodedCommand {b64}",
                    }
                ]),
            ),
            "eventlog_security_24h": CommandResult(status=CollectionStatus.COLLECTED, stdout="[]"),
            "eventlog_sysmon_24h": CommandResult(
                status=CollectionStatus.ERROR,
                stderr="No log was found",
            ),
        }

        summarizer = WindowsEventLogSummarizer(
            platform_name="win32",
            ps_runner=lambda cid: mock_payloads[cid],
            rule_engine=engine,
        )
        report = summarizer.collect_and_summarize()

        self.assertGreaterEqual(report.custom_rule_matches_count, 1)
        self.assertEqual(len(report.events), 1)
        ev = report.events[0]
        self.assertEqual(ev.severity, "CRITICAL")
        self.assertTrue(ev.high_risk)
        self.assertTrue(any(m["rule_id"] == "USER-DEOBF-99" for m in ev.matched_rules))

        # Verify EndpointPage displays matched rule safely via sanitize_ui_text
        _get_app()
        page = EndpointPage()
        page.retranslate_ui(I18nManager(language="tr"))
        page.show_event_log_report(report)
        self.assertFalse(page.evlog_rules_badge.isHidden())
        self.assertIn("Sigma-Lite:", page.evlog_rules_badge.text())
        tip = page.evlog_table.item(0, 5).toolTip()
        self.assertIn("USER-DEOBF-99", tip)
        page.deleteLater()

    def test_settings_dialog_rules_ui_toggle_import_export_and_retranslate(self) -> None:
        _get_app()
        with tempfile.TemporaryDirectory() as tmp:
            rules_path = pathlib.Path(tmp) / "custom_rules.json"
            engine = CustomRuleEngine(rules_path=rules_path, demo_mode=False)
            dlg = SettingsDialog(
                i18n=I18nManager(language="tr"),
                demo_active=False,
                rule_engine=engine,
            )
            self.assertEqual(dlg.category_list.count(), 5)
            self.assertGreaterEqual(dlg.rules_table.rowCount(), 9)

            # Toggle first rule
            dlg.rules_table.selectRow(0)
            first_id = dlg._selected_rule_id()
            before_state = engine.get_rule(first_id).enabled
            self.assertTrue(dlg.toggle_selected_rule())
            self.assertEqual(engine.get_rule(first_id).enabled, not before_state)

            # Export to temp JSON
            export_file = pathlib.Path(tmp) / "exported.json"
            ok_exp, _ = dlg.export_rules_to_path(export_file)
            self.assertTrue(ok_exp)
            self.assertTrue(export_file.is_file())

            # Import valid custom rule JSON
            import_file = pathlib.Path(tmp) / "new_rules.json"
            import_file.write_text(
                json.dumps([
                    {
                        "id": "USER-UI-IMPORT-01",
                        "title": "UI Imported Rule",
                        "description": "Imported via SettingsDialog",
                        "target": "event_log",
                        "severity": "HIGH",
                        "mitre_technique": "T1059",
                        "patterns": ["ui_imported_marker"],
                    }
                ]),
                encoding="utf-8",
            )
            ok_imp, _ = dlg.import_rules_from_path(import_file)
            self.assertTrue(ok_imp)
            self.assertIsNotNone(engine.get_rule("USER-UI-IMPORT-01"))

            # Import invalid ReDoS JSON rejected cleanly
            bad_imp_file = pathlib.Path(tmp) / "bad_redos.json"
            bad_imp_file.write_text(
                json.dumps([
                    {
                        "id": "USER-BAD-REDOS",
                        "title": "Bad ReDoS",
                        "target": "event_log",
                        "severity": "HIGH",
                        "patterns": ["regex:(a+)+$"],
                    }
                ]),
                encoding="utf-8",
            )
            ok_bad, err_msg = dlg.import_rules_from_path(bad_imp_file)
            self.assertFalse(ok_bad)
            self.assertTrue(err_msg)

            # Retranslate TR -> EN
            dlg.retranslate_ui(I18nManager(language="en"))
            self.assertEqual(dlg.rules_section_label.text(), "Custom Detection Rules (Sigma-Lite)")
            self.assertIn("Export", dlg.rules_export_button.text())
            dlg.close()
            dlg.deleteLater()


if __name__ == "__main__":
    unittest.main()
