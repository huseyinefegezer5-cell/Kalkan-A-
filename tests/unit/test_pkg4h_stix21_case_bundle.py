"""PAKET 4H unit tests: OASIS STIX 2.1 bundle generation/validation and verifiable Case Bundle (.zip) export."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.reporting.case_bundle_exporter import (
    CASE_BUNDLE_FILES,
    CaseBundleExporter,
    sanitize_archive_filename,
    verify_case_bundle_zip,
)
from kalkan_ai.reporting.stix_exporter import (
    Stix21Exporter,
    build_stix_pattern,
    escape_stix_pattern_value,
    validate_stix21_bundle,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg4hStix21Exporter(unittest.TestCase):
    """Verify STIX 2.1 bundle schema, special-char pattern escaping, object_refs, and validator catches."""

    def test_stix21_patterns_and_special_character_escaping(self) -> None:
        self.assertEqual(escape_stix_pattern_value("a'b\\c"), "a\\'b\\\\c")

        pat_ip, sco_ip = build_stix_pattern("ip", "198.51.100.42")
        self.assertEqual(pat_ip, "[ipv4-addr:value = '198.51.100.42']")
        self.assertEqual(sco_ip["type"], "ipv4-addr")

        pat_dom, sco_dom = build_stix_pattern("domain", "evil[.]example")
        self.assertEqual(pat_dom, "[domain-name:value = 'evil.example']")
        self.assertEqual(sco_dom["type"], "domain-name")

        pat_url, sco_url = build_stix_pattern("url", "hxxps://evil[.]example/p?q='a\\b'")
        self.assertEqual(pat_url, "[url:value = 'https://evil.example/p?q=\\'a\\\\b\\'']")
        self.assertEqual(sco_url["type"], "url")

        sha = "a" * 64
        pat_sha, sco_sha = build_stix_pattern("sha256", sha)
        self.assertEqual(pat_sha, f"[file:hashes.'SHA-256' = '{sha}']")
        self.assertEqual(sco_sha["type"], "file")

        pat_mail, sco_mail = build_stix_pattern("email", "attacker@evil.example")
        self.assertEqual(pat_mail, "[email-addr:value = 'attacker@evil.example']")
        self.assertEqual(sco_mail["type"], "email-addr")

    def test_stix21_bundle_generation_object_refs_and_validator_negative_cases(self) -> None:
        exporter = Stix21Exporter()
        incident = {
            "id": "INC-20261226-STIX01",
            "created_at": "2026-12-26T01:00:00+00:00",
            "case_updated_at": "2026-12-26T01:30:00+00:00",
            "source": "E-posta Tarama",
            "risk_level": "CRITICAL",
            "risk_score": 94,
            "summary": "Kimlik avı bağlantısı ve zararlı ek dosya tespit edildi.",
            "case_status": "contained",
            "case_priority": "critical",
            "case_tags": ["phishing", "attachment"],
        }
        iocs = [
            {"ioc_type": "ip", "value_norm": "198.51.100.42", "evidence_summary": "C2 IP"},
            {"ioc_type": "domain", "value_norm": "login-verify.evil.example", "evidence_summary": "Phishing domain"},
            {"ioc_type": "url", "value_norm": "https://login-verify.evil.example/a?x='1'", "evidence_summary": "Lure URL"},
            {"ioc_type": "sha256", "value_norm": "b" * 64, "evidence_summary": "Dropper hash"},
            {"ioc_type": "email", "value_norm": "spoof@evil.example", "evidence_summary": "Sender"},
        ]
        notes = [
            {
                "id": 10,
                "author": "soc_analyst",
                "body": "Oturumlar incelendi, kapsam altına alındı.",
                "created_at": "2026-12-26T01:15:00+00:00",
                "updated_at": "2026-12-26T01:15:00+00:00",
            }
        ]
        bundle = exporter.build_bundle(incident, ioc_links=iocs, notes=notes, demo_mode=False)
        ok, errs = validate_stix21_bundle(bundle)
        self.assertTrue(ok, f"Unexpected STIX validation errors: {errs}")

        types = {o["type"] for o in bundle["objects"]}
        self.assertTrue(
            {"identity", "indicator", "observed-data", "note", "report", "relationship"}.issubset(types)
        )
        # All 5 indicators + notes + relationships exist and report references them
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(indicators), 5)
        notes_objs = [o for o in bundle["objects"] if o["type"] == "note"]
        self.assertGreaterEqual(len(notes_objs), 2)
        self.assertTrue(any("Oturumlar incelendi" in n["content"] for n in notes_objs))

        # Validator rejects broken object_refs & wrong spec_version
        broken = json.loads(json.dumps(bundle))
        report_obj = next(o for o in broken["objects"] if o["type"] == "report")
        report_obj["object_refs"].append("indicator--00000000-0000-0000-0000-000000000000")
        ok_broken, errs_broken = validate_stix21_bundle(broken)
        self.assertFalse(ok_broken)
        self.assertTrue(any("broken object_ref" in e for e in errs_broken))

        bad_spec = json.loads(json.dumps(bundle))
        bad_spec["objects"][0]["spec_version"] = "2.0"
        ok_spec, _ = validate_stix21_bundle(bad_spec)
        self.assertFalse(ok_spec)


class TestPkg4hCaseBundleZipAndUi(unittest.TestCase):
    """Verify Case Bundle .zip contents, exact SHA-256 manifest match, Zip Slip guard, and UI/Demo integration."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_zip_slip_filename_sanitizer(self) -> None:
        safe = sanitize_archive_filename("../../etc/passwd\x00.zip")
        self.assertNotIn("..", safe)
        self.assertNotIn("/", safe)
        self.assertNotIn("\\", safe)

    def test_end_to_end_stix_and_case_bundle_export_with_notes_timeline_and_demo_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_4h_ui_") as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "data")
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                # Enter Demo Mode to verify Demo Mode compatibility + Phase 1 notes + 4D timeline
                self.assertTrue(win.demo_controller.enter_demo())
                self.app.processEvents()
                ap = win.alerts_page
                self.assertTrue(ap.select_incident_by_id("INC-DEMO-001"))
                self.app.processEvents()

                self.assertTrue(ap.export_stix_btn.isEnabled())
                self.assertTrue(ap.export_bundle_btn.isEnabled())

                stix_path = Path(tmp) / "demo_stix21.json"
                exported_stix = ap.export_selected_stix(file_path=str(stix_path))
                self.assertEqual(exported_stix, stix_path)
                self.assertTrue(stix_path.is_file())
                stix_data = json.loads(stix_path.read_text(encoding="utf-8"))
                stix_ok, stix_errs = validate_stix21_bundle(stix_data)
                self.assertTrue(stix_ok, f"Demo STIX validation failed: {stix_errs}")
                # Demo label stamped
                rep = next(o for o in stix_data["objects"] if o["type"] == "report")
                self.assertIn("demo-mode", rep["labels"])

                # Export full Case Bundle (.zip)
                zip_path = Path(tmp) / "demo_case_bundle.zip"
                exported_zip = ap.export_selected_case_bundle(file_path=str(zip_path))
                self.assertEqual(exported_zip, zip_path)
                self.assertTrue(zip_path.is_file())

                ok_zip, zip_errs = verify_case_bundle_zip(zip_path)
                self.assertTrue(ok_zip, f"Case bundle verification failed: {zip_errs}")

                with zipfile.ZipFile(zip_path, "r") as zf:
                    names = set(zf.namelist())
                    self.assertEqual(names, set(CASE_BUNDLE_FILES))
                    manifest = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
                    self.assertTrue(manifest["demo_mode"])
                    self.assertEqual(manifest["incident_id"], "INC-DEMO-001")
                    for fname in ("stix21_bundle.json", "incident_report.html", "timeline.json", "case_metadata_and_notes.json"):
                        raw = zf.read(fname)
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), manifest["files"][fname]["sha256"])

                    html_doc = zf.read("incident_report.html").decode("utf-8")
                    self.assertIn("DEMO", html_doc)

                    case_meta = json.loads(zf.read("case_metadata_and_notes.json").decode("utf-8"))
                    self.assertEqual(case_meta["incident_id"], "INC-DEMO-001")
                    self.assertGreaterEqual(len(case_meta["notes"]), 1)

                    tl_doc = json.loads(zf.read("timeline.json").decode("utf-8"))
                    self.assertEqual(tl_doc["anchor_incident_id"], "INC-DEMO-001")
                    self.assertGreaterEqual(len(tl_doc["entries"]), 1)

                # Retranslate TR -> EN updates new export button labels
                win.i18n_controller.set_language("en")
                self.app.processEvents()
                self.assertEqual(ap.export_stix_btn.text(), "Export STIX 2.1 JSON")
                self.assertEqual(ap.export_bundle_btn.text(), "Export Case Bundle (.zip)")

                win.demo_controller.exit_demo()
            finally:
                cleanup_qt_widgets(win)

    def test_p1_p2_stix_url_secret_masking_timestamp_validation_and_bundle_hardening(self):
        """Regression tests for P1-04 (URL secret leak), P2-02 (extra file & bad size_bytes), P2-09 (IP & timestamps), P3-01."""
        exporter = Stix21Exporter()
        secret_url = "https://evil.example/login?token=SUPER_SECRET_123&api_key=KEY999&a=1"
        bundle = exporter.build_bundle(
            {
                "id": "INC-SEC-REG-1",
                "created_at": "2026-12-26T12:00:00Z",
                "updated_at": "2026-12-25T12:00:00Z",  # reversed timestamp should be clamped
                "risk_level": "HIGH",
                "risk_score": "not-an-int",  # P3-02 safe int
                "summary": "Secret URL test",
            },
            ioc_links=[
                {"ioc_type": "url", "value_norm": secret_url},
                {"ioc_type": "ip", "value_norm": "not-an-ip"},  # P2-09 skipped
            ],
        )
        ok, errs = validate_stix21_bundle(bundle)
        self.assertTrue(ok, errs)
        serialized = json.dumps(bundle)
        self.assertNotIn("SUPER_SECRET_123", serialized)
        self.assertNotIn("KEY999", serialized)
        self.assertNotIn("not-an-ip", serialized)

        # P2-09: Validator rejects reversed timestamps directly
        bad_bundle = json.loads(serialized)
        for obj in bad_bundle["objects"]:
            if obj["type"] == "observed-data":
                obj["last_observed"] = "2020-01-01T00:00:00.000Z"
                break
        ok_rev, errs_rev = validate_stix21_bundle(bad_bundle)
        self.assertFalse(ok_rev)
        self.assertTrue(any("last_observed" in e for e in errs_rev))

        # P3-01: Windows reserved device name neutralized
        self.assertNotEqual(sanitize_archive_filename("CON.zip").upper(), "CON.ZIP")

        # P2-02: Extra file & non-int size_bytes rejected cleanly without ValueError
        from kalkan_ai.reporting.incident_report_exporter import IncidentReportData

        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "bundle.zip"
            cb = CaseBundleExporter()
            rep = IncidentReportData(
                incident_id="INC-CB-REG",
                created_at="2026-12-26T12:00:00Z",
                source="email",
                status_code="NEW",
                risk_score=80,
                risk_level="HIGH",
                summary="Test",
                technical_analysis="Analysis",
                recommended_action="Check",
                analyst_notes="",
                demo_mode=True,
                generated_at="2026-12-26T12:00:00Z",
            )
            cb.export_case_bundle(zpath, incident={"id": "INC-CB-REG", "risk_score": 80, "risk_level": "HIGH"}, report_data=rep, demo_mode=True)
            with zipfile.ZipFile(zpath, "a") as zf:
                zf.writestr("evil_extra.exe", b"MZ")
            ok_extra, errs_extra = verify_case_bundle_zip(zpath)
            self.assertFalse(ok_extra)
            self.assertTrue(any("evil_extra.exe" in e for e in errs_extra))

            zpath_bad = Path(tmp) / "bundle_bad_size.zip"
            with zipfile.ZipFile(zpath, "r") as zin, zipfile.ZipFile(zpath_bad, "w") as zout:
                for item in zin.infolist():
                    if item.filename == "evil_extra.exe":
                        continue
                    data = zin.read(item.filename)
                    if item.filename == "MANIFEST_SHA256.json":
                        mf = json.loads(data.decode("utf-8"))
                        mf["files"]["timeline.json"]["size_bytes"] = "abc"
                        data = json.dumps(mf).encode("utf-8")
                    zout.writestr(item.filename, data)
            ok_sz, errs_sz = verify_case_bundle_zip(zpath_bad)
            self.assertFalse(ok_sz)
            self.assertTrue(any("size_bytes" in e for e in errs_sz))


if __name__ == "__main__":
    unittest.main()
