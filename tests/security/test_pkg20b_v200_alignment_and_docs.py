"""PAKET 2.0B Security & Alignment Tests: v2.0.0 Version Lock, Docs/SBOM Sync & Mini Red-Team."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

import kalkan_ai
from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.release_integrity import build_release_manifest, verify_release_manifest
from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.reporting.case_bundle_exporter import CaseBundleExporter
from kalkan_ai.reporting.incident_report_exporter import IncidentReportExporter
from kalkan_ai.ui.desktop.main_window import APP_VERSION, KalkanWindow
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from scripts import generate_sbom
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg20bV200AlignmentAndDocs(unittest.TestCase):
    """Verify strict 2.0.0 version alignment across code, installer, SBOM, docs, guide, and UI."""

    def test_v2_0_0_canonical_version_alignment_across_all_sources(self) -> None:
        self.assertEqual(APP_VERSION, "2.0.0")
        self.assertEqual(kalkan_ai.__version__, "2.0.0")

        bat_text = (PROJECT_ROOT / "build_installer.bat").read_text(encoding="utf-8")
        self.assertIn('set "APP_VERSION=2.0.0"', bat_text)

        iss_text = (PROJECT_ROOT / "installer" / "KalkanAI.iss").read_text(encoding="utf-8-sig")
        self.assertIn('#define MyAppVersion "2.0.0"', iss_text)
        self.assertIn("VersionInfoVersion=2.0.0.0", iss_text)
        self.assertIn("VersionInfoProductVersion=2.0.0.0", iss_text)

        vi_text = (PROJECT_ROOT / "installer" / "version_info.txt").read_text(encoding="utf-8")
        self.assertIn("filevers=(2, 0, 0, 0)", vi_text)
        self.assertIn("prodvers=(2, 0, 0, 0)", vi_text)
        self.assertIn("StringStruct('FileVersion', '2.0.0.0')", vi_text)
        self.assertIn("StringStruct('ProductVersion', '2.0.0')", vi_text)

        sbom = json.loads((PROJECT_ROOT / "docs" / "SBOM.cdx.json").read_text(encoding="utf-8"))
        ok_sbom, errs_sbom = generate_sbom.validate_cyclonedx_sbom(sbom)
        self.assertTrue(ok_sbom, f"SBOM invalid: {errs_sbom}")
        self.assertEqual(sbom["metadata"]["component"]["version"], "2.0.0")

    def test_readme_release_notes_academic_report_and_guide_synced_and_bidi_clean(self) -> None:
        docs_to_check = (
            PROJECT_ROOT / "README.md",
            PROJECT_ROOT / "docs" / "RELEASE_NOTES_v2.0.0.md",
            PROJECT_ROOT / "docs" / "AKADEMIK_PROJE_RAPORU.md",
        )
        for doc_path in docs_to_check:
            self.assertTrue(doc_path.is_file(), f"Missing doc: {doc_path}")
            text = doc_path.read_text(encoding="utf-8")
            self.assertEqual(text, strip_bidi_controls(text), f"BiDi control char found in {doc_path.name}")
            self.assertIn("v2.0.0", text, f"Missing v2.0.0 in {doc_path.name}")
            self.assertIn("BOD 26-04", text, f"Missing BOD 26-04 in {doc_path.name}")
            self.assertIn("SBOM", text, f"Missing SBOM in {doc_path.name}")

        for locale_name in ("tr.json", "en.json"):
            data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / locale_name).read_text(encoding="utf-8"))
            self.assertIn("v2.0.0", data["guide.about_note"], f"guide.about_note missing v2.0.0 in {locale_name}")

    def test_redteam_v160_release_preserved_downgrade_blocked_and_bundle_version_stamped(self) -> None:
        # 1. Existing v1.6.0 release artifacts must remain untouched
        v160_sums = PROJECT_ROOT / "release" / "SHA256SUMS_v1.6.0.txt"
        if v160_sums.exists():
            self.assertTrue((PROJECT_ROOT / "release" / "KalkanAI_Setup_v1.6.0.exe").is_file())
            self.assertTrue((PROJECT_ROOT / "release" / "KalkanAI_Portable_v1.6.0.zip").is_file())

        # 2. Downgrade manifest targeting 1.6.0 against APP_VERSION="2.0.0" MUST be rejected
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp) / "KalkanAI_Portable_v1.6.0.zip"
            art.write_bytes(b"OLD_160_PAYLOAD")
            old_manifest = build_release_manifest(version="1.6.0", artifacts=[(art, "portable")])
            ok_down, errs_down = verify_release_manifest(
                old_manifest,
                artifact_dir=Path(tmp),
                current_version=APP_VERSION,
            )
            self.assertFalse(ok_down)
            self.assertTrue(any("downgrade" in e.lower() for e in errs_down))

            # 3. Unified Evidence Bundle stamps kalkan_ai_version == "2.0.0"
            inc = {"id": "INC-V200-STAMP", "risk_level": "HIGH", "risk_score": 80, "summary": "v2 stamp check"}
            rep = IncidentReportExporter().build_report_data(inc, demo_mode=True)
            zpath = Path(tmp) / "v200_bundle.zip"
            CaseBundleExporter().export_case_bundle(zpath, incident=inc, report_data=rep, demo_mode=True)
            with zipfile.ZipFile(zpath, "r") as zf:
                uni = json.loads(zf.read("unified_evidence_bundle.json").decode("utf-8"))
                man = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
                self.assertEqual(uni["kalkan_ai_version"], "2.0.0")
                self.assertEqual(man["kalkan_ai_version"], "2.0.0")

    def test_ui_displays_v2_0_0_cleanly_in_tr_and_en(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                dlg = SettingsDialog(i18n=win.i18n_controller, settings_repo=win.settings_repo, parent=win)
                for lang in ("tr", "en"):
                    win.i18n_controller.set_language(lang)
                    dlg.retranslate_ui(win.i18n_controller)
                    app.processEvents()
                    self.assertIn("v2.0.0", dlg.guide_about_label.text())
                    self.assertEqual(dlg.guide_about_label.textFormat(), Qt.TextFormat.PlainText)
                dlg.close()
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
