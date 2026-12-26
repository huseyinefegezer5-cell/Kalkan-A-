"""PAKET 9A Security Tests: Hypothesis Continuous Fuzzing, S7-S9 Active Gates & CycloneDX SBOM."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hypothesis import HealthCheck, given, settings, strategies as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.engines.clickfix_normalizer import (
    MAX_CLICKFIX_INPUT_BYTES,
    analyze_clickfix,
    normalize_clickfix_text,
)
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.engines.vscode_tasks_scanner import scan_tasks_json_text
from kalkan_ai.reporting.stix_exporter import (
    Stix21Exporter,
    escape_stix_pattern_value,
    format_stix_timestamp,
    validate_stix21_bundle,
)
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine
from kalkan_ai.services.ioc_importer import (
    VALID_IOC_TYPES,
    IocImporter,
    IocImportLimitError,
    normalize_ioc,
)
from scripts import generate_sbom, security_gate

_FUZZ_SETTINGS = settings(
    max_examples=40,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)

_ADVERSARIAL_CHARS = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    " \t\r\n:/\\.[]{}()'\"=+-@!#$%^&*?|~`<>,;"
    "\u202e\u200b\ufeff\u0430\u0435\u043e\u0441\u0456\u0000\u001b"
)

_adversarial_text = st.one_of(
    st.text(max_size=600),
    st.text(alphabet=_ADVERSARIAL_CHARS, max_size=600),
)

_json_primitives = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-10_000, 10_000),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=80),
)
_json_values = st.recursive(
    _json_primitives,
    lambda children: st.one_of(
        st.lists(children, max_size=6),
        st.dictionaries(st.text(max_size=24), children, max_size=6),
    ),
    max_leaves=25,
)


class TestPkg9aHypothesisFuzzing(unittest.TestCase):
    """Continuous property-based fuzzing across all security-critical parsers & engines."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.phishing = PhishingEngine()
        cls.rule_engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        cls.ioc_importer = IocImporter()
        cls.stix_exporter = Stix21Exporter()

    @_FUZZ_SETTINGS
    @given(text=_adversarial_text)
    def test_fuzz_prescan_never_crashes_and_bounds_score(self, text: str) -> None:
        result = self.phishing.prescan(text)
        self.assertIsInstance(result, dict)
        score = result.get("risk_score")
        self.assertIsInstance(score, (int, float))
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)
        self.assertIn(result.get("risk_label"), {"GUVENLI", "SUPHELI", "TEHLIKELI"})

    @_FUZZ_SETTINGS
    @given(text=_adversarial_text)
    def test_fuzz_clickfix_normalizer_strips_bidi_and_bounds_risk(self, text: str) -> None:
        norm = normalize_clickfix_text(text)
        self.assertEqual(norm.normalized_text, strip_bidi_controls(norm.normalized_text))
        self.assertLessEqual(len(norm.normalized_text.encode("utf-8", errors="ignore")), MAX_CLICKFIX_INPUT_BYTES * 2)

        analysis = analyze_clickfix(text)
        self.assertGreaterEqual(analysis.risk_points, 0)
        self.assertLessEqual(analysis.risk_points, 85)
        self.assertEqual(analysis.normalized_text, strip_bidi_controls(analysis.normalized_text))

    @_FUZZ_SETTINGS
    @given(
        text=_adversarial_text,
        target=st.sampled_from(["event_log", "process", "email", "file"]),
    )
    def test_fuzz_custom_rule_engine_evaluate_never_crashes(self, text: str, target: str) -> None:
        matches = self.rule_engine.evaluate(text, target=target)
        self.assertIsInstance(matches, list)
        for m in matches:
            self.assertIn(m.severity, {"LOW", "MEDIUM", "HIGH", "CRITICAL"})

    @_FUZZ_SETTINGS
    @given(pattern=st.text(alphabet="abc()[]+*?\\|.{},0123456789^$", max_size=80))
    def test_fuzz_custom_rule_engine_pattern_validation_safe(self, pattern: str) -> None:
        try:
            self.rule_engine.add_or_update_rule(
                {
                    "id": "FUZZ-TEST-001",
                    "title": "Fuzz Rule",
                    "target": "event_log",
                    "severity": "LOW",
                    "match_mode": "any_of",
                    "patterns": [f"regex:{pattern}"],
                    "enabled": True,
                }
            )
        except ValueError:
            return
        # If accepted, evaluating against an adversarial string must finish safely
        res = self.rule_engine.evaluate("a" * 40 + "!", target="event_log")
        self.assertIsInstance(res, list)

    @_FUZZ_SETTINGS
    @given(raw_csv=_adversarial_text)
    def test_fuzz_ioc_importer_csv_never_crashes(self, raw_csv: str) -> None:
        try:
            result = self.ioc_importer.parse_csv_text(raw_csv, source_name="fuzz.csv")
        except IocImportLimitError:
            return
        for rec in result.valid_records:
            self.assertIn(rec.ioc_type, VALID_IOC_TYPES)
            self.assertTrue(rec.value_norm)

    @_FUZZ_SETTINGS
    @given(payload=st.one_of(_adversarial_text, _json_values.map(lambda v: json.dumps(v))))
    def test_fuzz_ioc_importer_stix_json_never_crashes(self, payload: str) -> None:
        try:
            result = self.ioc_importer.parse_stix_json_text(payload, source_name="fuzz.stix.json")
        except (IocImportLimitError, ValueError):
            return
        for rec in result.valid_records:
            self.assertIn(rec.ioc_type, VALID_IOC_TYPES)

    @_FUZZ_SETTINGS
    @given(
        raw_val=_adversarial_text,
        hint=st.sampled_from(["", "ip", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]),
    )
    def test_fuzz_normalize_ioc_safe(self, raw_val: str, hint: str) -> None:
        try:
            ioc_type, norm_val = normalize_ioc(raw_val, hinted_type=hint)
        except ValueError:
            return
        self.assertIn(ioc_type, VALID_IOC_TYPES)
        self.assertEqual(norm_val, strip_bidi_controls(norm_val))

    @_FUZZ_SETTINGS
    @given(payload=st.one_of(_adversarial_text, _json_values.map(lambda v: json.dumps(v))))
    def test_fuzz_vscode_tasks_scanner_never_crashes(self, payload: str) -> None:
        report = scan_tasks_json_text(payload, file_path=".vscode/tasks.json")
        self.assertIn(report.risk_level, {"SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
        dumped = json.dumps(report.to_dict(), ensure_ascii=False)
        self.assertEqual(dumped, strip_bidi_controls(dumped))

    @_FUZZ_SETTINGS
    @given(
        summary=_adversarial_text,
        ioc_val=st.text(max_size=120),
        ts_raw=st.text(max_size=40),
        arbitrary_bundle=_json_values,
    )
    def test_fuzz_stix21_exporter_and_validator_never_crash(
        self,
        summary: str,
        ioc_val: str,
        ts_raw: str,
        arbitrary_bundle: object,
    ) -> None:
        ts = format_stix_timestamp(ts_raw)
        self.assertTrue(ts.endswith("Z"))

        escaped = escape_stix_pattern_value(ioc_val)
        self.assertEqual(escaped, strip_bidi_controls(escaped))

        # Arbitrary JSON passed to validator must never crash
        ok, errs = validate_stix21_bundle(arbitrary_bundle)
        self.assertIsInstance(ok, bool)
        self.assertIsInstance(errs, list)

        bundle = self.stix_exporter.build_bundle(
            incident={
                "id": "INC-FUZZ-001",
                "risk_level": "HIGH",
                "summary": summary,
                "created_at": ts_raw,
            },
            ioc_links=[
                {"ioc_type": "domain", "value": "evil.example.com"},
                {"ioc_type": "url", "value": ioc_val},
            ],
            notes=[{"id": 1, "author": "fuzz", "body": summary}],
            demo_mode=True,
        )
        valid, val_errs = validate_stix21_bundle(bundle)
        self.assertTrue(valid, f"STIX bundle invalid: {val_errs}")
        dumped = json.dumps(bundle, ensure_ascii=False)
        self.assertEqual(dumped, strip_bidi_controls(dumped))


class TestPkg9aMiniRedTeamAndSbom(unittest.TestCase):
    """Mini Red-Team adversarial tests for PAKET 9A (DoS, ReDoS, STIX escape, SBOM, S7-S9 gates)."""

    def test_redteam_deeply_nested_json_dos_rejected(self) -> None:
        deep_json = "[" * 80 + "]" * 80
        # 1. vscode_tasks_scanner must reject cleanly without RecursionError
        vs_rep = scan_tasks_json_text(deep_json, file_path=".vscode/tasks.json")
        self.assertFalse(vs_rep.ok)
        self.assertEqual(vs_rep.error_code, "json_depth_exceeded")

        # 2. ioc_importer must raise IocImportLimitError cleanly without RecursionError
        importer = IocImporter()
        with self.assertRaises(IocImportLimitError):
            importer.parse_stix_json_text(deep_json, source_name="dos.json")

    def test_redteam_redos_nested_quantifiers_blocked(self) -> None:
        engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        malicious_patterns = (
            "regex:(a+)+$",
            "regex:((a|aa)+)+b",
            r"regex:(\w+){2,}+",
            "regex:(.*)*evil",
        )
        for pat in malicious_patterns:
            with self.assertRaises(ValueError, msg=f"ReDoS pattern should be rejected: {pat}"):
                engine.add_or_update_rule(
                    {
                        "id": "REDTEAM-REDOS",
                        "title": "ReDoS",
                        "target": "event_log",
                        "severity": "HIGH",
                        "match_mode": "any_of",
                        "patterns": [pat],
                        "enabled": True,
                    }
                )

    def test_redteam_stix_pattern_injection_and_secret_redaction(self) -> None:
        exporter = Stix21Exporter()
        poisoned_summary = "Leak\u202e token Bearer sk-proj-supersecret1234567890abcdef"
        bundle = exporter.build_bundle(
            incident={
                "id": "INC-REDTEAM-9A",
                "risk_level": "CRITICAL",
                "summary": poisoned_summary,
            },
            ioc_links=[{"ioc_type": "url", "value": "https://evil.example/a' OR '1'='1\\path\u202e"}],
            notes=[{"id": 1, "author": "redteam", "body": poisoned_summary}],
            demo_mode=True,
        )
        valid, errs = validate_stix21_bundle(bundle)
        self.assertTrue(valid, f"STIX validation failed: {errs}")
        dumped = json.dumps(bundle, ensure_ascii=False)
        self.assertNotIn("\u202e", dumped)
        self.assertNotIn("sk-proj-supersecret1234567890abcdef", dumped)

    def test_redteam_sbom_valid_no_bidi_and_blocks_path_traversal(self) -> None:
        sbom = generate_sbom.build_cyclonedx_sbom(root=PROJECT_ROOT)
        valid, errs = generate_sbom.validate_cyclonedx_sbom(sbom)
        self.assertTrue(valid, f"SBOM validation errors: {errs}")
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertGreaterEqual(len(sbom["components"]), 10)

        # Verify docs/SBOM.cdx.json exists and is valid
        sbom_file = PROJECT_ROOT / "docs" / "SBOM.cdx.json"
        self.assertTrue(sbom_file.is_file(), "docs/SBOM.cdx.json must exist")
        loaded = json.loads(sbom_file.read_text(encoding="utf-8"))
        ok_disk, errs_disk = generate_sbom.validate_cyclonedx_sbom(loaded)
        self.assertTrue(ok_disk, f"On-disk SBOM invalid: {errs_disk}")

        # Verify path traversal outside allowed_root is rejected
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "safe_dir"
            allowed.mkdir()
            escaped = Path(tmp) / "escaped.cdx.json"
            with self.assertRaises(ValueError):
                generate_sbom.write_sbom(escaped, root=PROJECT_ROOT, allowed_root=allowed)

    def test_redteam_vex_pillow_imagemath_unreachable(self) -> None:
        # Confirm AST reachability guard for CVE-2026-137940 (pillow PIL.ImageMath)
        self.assertTrue(
            generate_sbom.verify_symbol_not_imported(PROJECT_ROOT, "ImageMath"),
            "kalkan_ai/ must not import PIL.ImageMath",
        )

    def test_redteam_ioc_importer_bare_cr_csv_never_crashes(self) -> None:
        # Regression for Hypothesis-discovered crash on bare CR (`\r0`, `\n\r0`) in CSV text
        importer = IocImporter()
        for raw_csv in ("\r0", "\n\r0", "value,type\r\n\"unterminated"):
            res = importer.parse_csv_text(raw_csv, source_name="malformed.csv")
            self.assertEqual(res.source_format, "csv")

    def test_redteam_stix_timestamp_overflow_handled_safely(self) -> None:
        # Adversarial extreme ISO-8601 offsets that trigger OverflowError in astimezone(utc)
        for extreme_ts in ("9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00"):
            formatted = format_stix_timestamp(extreme_ts)
            self.assertTrue(formatted.endswith("Z"))

    def test_redteam_s7_s9_fail_closed_when_tool_missing(self) -> None:
        # S7-S9 must FAIL (not SKIPPED) when mandatory tools are unavailable in PAKET 9A+
        with patch.object(security_gate, "_resolve_python_tool_cmd", return_value=None):
            s7 = security_gate.check_s7_bandit(PROJECT_ROOT)
            s8 = security_gate.check_s8_pip_audit(PROJECT_ROOT)
            s9 = security_gate.check_s9_ruff(PROJECT_ROOT)
            self.assertEqual(s7.status, "FAIL")
            self.assertEqual(s8.status, "FAIL")
            self.assertEqual(s9.status, "FAIL")


if __name__ == "__main__":
    unittest.main()
