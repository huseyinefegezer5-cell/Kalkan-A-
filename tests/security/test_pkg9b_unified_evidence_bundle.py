"""PAKET 9B Security & Functional Tests: Unified Offline Evidence Bundle (STIX 2.1 + Timeline + BOD 26-04 + MANIFEST_SHA256)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings, strategies as st

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.engines.mitre_mapper import BOD2604_PLAYBOOK_ID, MitrePlaybookMapper
from kalkan_ai.reporting.case_bundle_exporter import (
    CASE_BUNDLE_FILES,
    UNIFIED_BUNDLE_SCHEMA_VERSION,
    CaseBundleExporter,
    build_bod2604_triage_record,
    sanitize_archive_filename,
    verify_case_bundle_zip,
)
from kalkan_ai.reporting.incident_report_exporter import IncidentReportExporter
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.theme_manager import ThemeMode
from tests.qt_cleanup import cleanup_qt_widgets

_FUZZ_SETTINGS = settings(
    max_examples=35,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)


def _sample_incident_and_report():
    incident = {
        "id": "INC-9B-001",
        "source": "CVE / CISA KEV",
        "risk_level": "CRITICAL",
        "risk_score": 92,
        "status_code": "INVESTIGATING",
        "case_status": "in_progress",
        "case_priority": "critical",
        "case_tags": ["bod-26-04", "kev-urgent"],
        "summary": "Critical edge-device KEV exploitation attempt detected.",
        "created_at": "2026-12-26T10:00:00Z",
        "updated_at": "2026-12-26T11:30:00Z",
    }
    report_data = IncidentReportExporter().build_report_data(incident, demo_mode=True)
    cve_links = [
        {
            "cve_id": "CVE-2026-99991",
            "dateAdded": "2026-12-25",
            "dueDate": "2026-12-27",
            "requiredAction": "Perform immediate forensic triage and preserve evidence of compromise.",
            "cwes": ["CWE-78"],
        }
    ]
    ioc_links = [{"ioc_type": "domain", "value": "c2-dropper.example.com"}]
    timeline = {
        "anchor_incident_id": "INC-9B-001",
        "query_indicators": ["c2-dropper.example.com"],
        "entries": [
            {
                "timestamp": "2026-12-26T10:05:00Z",
                "module": "endpoint",
                "summary": "Suspicious outbound connection to c2-dropper.example.com",
                "signal_strength": "HIGH",
            }
        ],
        "truncated": False,
        "total_matched": 1,
        "excluded_local_indicators": ["127.0.0.1"],
    }
    bod_pb = MitrePlaybookMapper().get_bod2604_playbook()
    step_ids = [s.id for s in bod_pb.playbook_steps] if bod_pb is not None else []
    progress = {
        (BOD2604_PLAYBOOK_ID, sid): (idx < 3)
        for idx, sid in enumerate(step_ids)
    }
    return incident, report_data, ioc_links, cve_links, timeline, progress


class TestPkg9bUnifiedEvidenceBundle(unittest.TestCase):
    def test_unified_bundle_tr_and_en_schema_and_bod2604_triage(self) -> None:
        exporter = CaseBundleExporter()
        incident, report_data, ioc_links, cve_links, timeline, progress = _sample_incident_and_report()

        with tempfile.TemporaryDirectory() as tmp:
            for lang, expected_phrase in (("tr", "Tespit != Engelleme"), ("en", "Detection != Blocking")):
                zpath = Path(tmp) / f"bundle_{lang}.zip"
                exporter.export_case_bundle(
                    zpath,
                    incident=incident,
                    report_data=report_data,
                    ioc_links=ioc_links,
                    cve_links=cve_links,
                    notes=[{"id": 1, "author": "analyst", "body": "Initial triage started."}],
                    timeline=timeline,
                    playbook_progress=progress,
                    lang=lang,
                    demo_mode=True,
                )
                ok, errs = verify_case_bundle_zip(zpath)
                self.assertTrue(ok, f"Verification failed for lang={lang}: {errs}")

                with zipfile.ZipFile(zpath, "r") as zf:
                    self.assertEqual(set(zf.namelist()), set(CASE_BUNDLE_FILES))
                    bod = json.loads(zf.read("bod2604_triage.json").decode("utf-8"))
                    self.assertEqual(bod["playbook_id"], BOD2604_PLAYBOOK_ID)
                    self.assertEqual(bod["lang"], lang)
                    self.assertTrue(bod["applicable"])
                    self.assertEqual(bod["total_steps"], 5)
                    self.assertEqual(bod["completed_steps"], 3)
                    self.assertIn(expected_phrase, bod["non_destructive_attestation"])
                    self.assertEqual(len(bod["triggered_cves"]), 1)
                    self.assertTrue(bod["triggered_cves"][0]["is_urgent_3day"])
                    self.assertIn("CWE-78", bod["triggered_cves"][0]["critical_cwes"])

                    uni = json.loads(zf.read("unified_evidence_bundle.json").decode("utf-8"))
                    self.assertEqual(uni["schema_version"], UNIFIED_BUNDLE_SCHEMA_VERSION)
                    self.assertEqual(uni["incident_id"], "INC-9B-001")
                    self.assertEqual(uni["bod2604_triage"]["completed_steps"], 3)
                    self.assertEqual(uni["timeline"]["total_matched"], 1)
                    self.assertEqual(uni["stix21"]["type"], "bundle")

                    manifest = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
                    self.assertEqual(manifest["manifest_version"], UNIFIED_BUNDLE_SCHEMA_VERSION)
                    self.assertEqual(manifest["bod2604_summary"]["completed_steps"], 3)
                    self.assertEqual(manifest["bod2604_summary"]["total_steps"], 5)
                    for fname in CASE_BUNDLE_FILES:
                        if fname == "MANIFEST_SHA256.json":
                            continue
                        raw = zf.read(fname)
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), manifest["files"][fname]["sha256"])

    def test_redteam_tampering_bod2604_or_unified_detected(self) -> None:
        exporter = CaseBundleExporter()
        incident, report_data, ioc_links, cve_links, timeline, progress = _sample_incident_and_report()
        with tempfile.TemporaryDirectory() as tmp:
            orig = Path(tmp) / "orig.zip"
            exporter.export_case_bundle(
                orig,
                incident=incident,
                report_data=report_data,
                ioc_links=ioc_links,
                cve_links=cve_links,
                timeline=timeline,
                playbook_progress=progress,
                demo_mode=True,
            )

            # 1. Tamper bod2604_triage.json directly without updating manifest
            tampered_bod = Path(tmp) / "tampered_bod.zip"
            with zipfile.ZipFile(orig, "r") as zin, zipfile.ZipFile(tampered_bod, "w") as zout:
                for name in zin.namelist():
                    data = zin.read(name)
                    if name == "bod2604_triage.json":
                        data = data.replace(b'"completed": false', b'"completed": true', 1)
                    zout.writestr(name, data)
            ok1, errs1 = verify_case_bundle_zip(tampered_bod)
            self.assertFalse(ok1)
            self.assertTrue(any("SHA-256" in e for e in errs1))

            # 2. Tamper bod2604_triage.json AND forge MANIFEST_SHA256.json, leaving unified_evidence_bundle stale
            forged_manifest = Path(tmp) / "forged_manifest.zip"
            with zipfile.ZipFile(orig, "r") as zin, zipfile.ZipFile(forged_manifest, "w") as zout:
                manifest = json.loads(zin.read("MANIFEST_SHA256.json").decode("utf-8"))
                for name in zin.namelist():
                    if name == "MANIFEST_SHA256.json":
                        continue
                    data = zin.read(name)
                    if name == "bod2604_triage.json":
                        data = data.replace(b'"completed": false', b'"completed": true', 1)
                        manifest["files"][name] = {
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "size_bytes": len(data),
                        }
                    zout.writestr(name, data)
                zout.writestr("MANIFEST_SHA256.json", json.dumps(manifest).encode("utf-8"))
            ok2, errs2 = verify_case_bundle_zip(forged_manifest)
            self.assertFalse(ok2)
            self.assertTrue(any("Birleşik şema SHA-256 uyuşmazlığı" in e for e in errs2))

    def test_redteam_zip_slip_member_cap_and_corrupt_archive_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Zip-Slip archive
            slip_zip = Path(tmp) / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../evil.json", b"{}")
            ok_slip, errs_slip = verify_case_bundle_zip(slip_zip)
            self.assertFalse(ok_slip)
            self.assertTrue(any("Güvensiz arşiv yolu" in e for e in errs_slip))

            # Member-cap DoS (>20 members)
            bomb_zip = Path(tmp) / "many_members.zip"
            with zipfile.ZipFile(bomb_zip, "w") as zf:
                for i in range(25):
                    zf.writestr(f"f{i}.txt", b"x")
            ok_cap, errs_cap = verify_case_bundle_zip(bomb_zip)
            self.assertFalse(ok_cap)
            self.assertTrue(any("üye sayısı" in e for e in errs_cap))

            # Corrupt non-zip file
            bad = Path(tmp) / "not_a_zip.zip"
            bad.write_bytes(b"NOT_A_ZIP_HEADER")
            ok_bad, errs_bad = verify_case_bundle_zip(bad)
            self.assertFalse(ok_bad)
            self.assertTrue(any("Geçersiz ZIP" in e for e in errs_bad))

    def test_redteam_bidi_secret_redaction_and_deep_nesting_in_all_exports(self) -> None:
        exporter = CaseBundleExporter()
        incident, report_data, ioc_links, cve_links, _tl, progress = _sample_incident_and_report()
        poisoned_secret = "Bearer sk-proj-999999999999999999999999"
        poisoned_url = "https://evil.example/c2?api_key=MY_SUPER_SECRET_KEY_123&x=1"
        deep: dict = {"leaf": "ok"}
        for _ in range(25):
            deep = {"nested": deep}

        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "sanitized.zip"
            exporter.export_case_bundle(
                zpath,
                incident={**incident, "summary": f"Alert\u202e {poisoned_secret}"},
                report_data=report_data,
                ioc_links=ioc_links,
                cve_links=cve_links,
                notes=[{"id": 1, "author": "a\u202eb", "body": f"{poisoned_secret} {poisoned_url}", "extra": deep}],
                timeline={
                    "anchor_incident_id": "INC-9B-001",
                    "entries": [{"summary": f"Hit\u202e {poisoned_secret}", "url": poisoned_url}],
                },
                playbook_progress=progress,
                demo_mode=True,
            )
            ok, errs = verify_case_bundle_zip(zpath)
            self.assertTrue(ok, f"Sanitized bundle failed verification: {errs}")
            with zipfile.ZipFile(zpath, "r") as zf:
                for fname in (
                    "stix21_bundle.json",
                    "timeline.json",
                    "bod2604_triage.json",
                    "case_metadata_and_notes.json",
                    "unified_evidence_bundle.json",
                    "MANIFEST_SHA256.json",
                ):
                    text = zf.read(fname).decode("utf-8")
                    self.assertEqual(text, strip_bidi_controls(text), f"BiDi leaked into {fname}")
                    self.assertNotIn("sk-proj-999999999999999999999999", text, f"Bearer token leaked into {fname}")
                    self.assertNotIn("MY_SUPER_SECRET_KEY_123", text, f"URL api_key leaked into {fname}")

    @_FUZZ_SETTINGS
    @given(raw_name=st.text(max_size=120))
    def test_fuzz_sanitize_archive_filename_never_traverses_or_reserves(self, raw_name: str) -> None:
        safe = sanitize_archive_filename(raw_name)
        self.assertTrue(safe)
        self.assertNotIn("..", safe)
        self.assertNotIn("/", safe)
        self.assertNotIn("\\", safe)
        self.assertNotIn("\x00", safe)
        self.assertNotIn(safe.split(".", 1)[0].upper(), {"CON", "PRN", "AUX", "NUL", "COM1", "LPT1"})

    def test_ui_demo_mode_export_verify_retranslate_and_db_isolation(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=Path(tmp) / "live_data")
            win = KalkanWindow(config=cfg)
            try:
                live_before = win.incident_repo.get_status_counts()["total"]
                win.demo_controller.enter_demo()
                app.processEvents()

                ap = win.alerts_page
                self.assertGreater(ap.table.rowCount(), 0)
                ap.table.selectRow(0)
                app.processEvents()

                # Export unified evidence bundle in Demo Mode
                out_zip = Path(tmp) / "demo_unified.zip"
                exported = ap.export_selected_case_bundle(file_path=str(out_zip))
                self.assertEqual(exported, out_zip)
                self.assertTrue(out_zip.is_file())

                # Offline UI verification on valid archive
                ok_v, errs_v = ap.verify_case_bundle_file(file_path=str(out_zip))
                self.assertTrue(ok_v, f"UI verify failed: {errs_v}")

                # Retranslate TR -> EN & toggle Dark/Light themes cleanly
                win.i18n_controller.set_language("en")
                app.processEvents()
                self.assertEqual(ap.verify_bundle_btn.text(), "Verify Evidence Bundle (.zip)")
                win.theme_manager.set_mode(ThemeMode.DARK)
                app.processEvents()
                win.theme_manager.set_mode(ThemeMode.LIGHT)
                app.processEvents()

                win.demo_controller.exit_demo()
                app.processEvents()
                self.assertEqual(win.incident_repo.get_status_counts()["total"], live_before)
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
