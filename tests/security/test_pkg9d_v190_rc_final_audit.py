"""PAKET 9D v1.9.0 RC Final Cross-Package Audit, Silent-Handler Ratchet & Red-Team Suite."""
from __future__ import annotations

import ast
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

from PySide6.QtWidgets import QApplication, QStackedWidget

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.engines.mitre_mapper import BOD2604_PLAYBOOK_ID, MitrePlaybookMapper
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.reporting.case_bundle_exporter import (
    CASE_BUNDLE_FILES,
    CaseBundleExporter,
    verify_case_bundle_zip,
)
from kalkan_ai.reporting.incident_report_exporter import IncidentReportExporter
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.theme_manager import ThemeMode
from kalkan_ai.ui.desktop.widgets.onboarding_dialog import OnboardingWizardDialog
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from scripts import generate_sbom, security_gate
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg9dV190RcFinalAudit(unittest.TestCase):
    """v1.9.0 RC final cross-package audit (9A+9B+9C+9D) and permanent silent-handler ratchet."""

    def test_silent_except_pass_final_audit_ratchet(self) -> None:
        """Zero bare excepts, zero silent operational handlers in audited dirs, <=18 teardown-only blocks total."""
        strict_zero_paths = (
            "kalkan_ai/engines",
            "kalkan_ai/services",
            "kalkan_ai/rules",
            "kalkan_ai/reporting",
            "kalkan_ai/endpoint",
            "kalkan_ai/ui/desktop/pages",
            "kalkan_ai/ui/desktop/widgets",
            "kalkan_ai/ui/desktop/theme",
            "kalkan_ai/ui/desktop/main_window.py",
            "kalkan_ai/ui/tray_manager.py",
        )
        total_broad_pass = 0
        strict_violations: list[str] = []

        for sub in ("kalkan_ai", "scripts"):
            base = PROJECT_ROOT / sub
            for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
                dirnames[:] = [d for d in sorted(dirnames) if d != "__pycache__"]
                for fn in sorted(filenames):
                    if not fn.endswith(".py"):
                        continue
                    path = Path(dirpath) / fn
                    rel = path.relative_to(PROJECT_ROOT).as_posix()
                    tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.ExceptHandler):
                            continue
                        self.assertIsNotNone(node.type, f"Bare except found in {rel}:{node.lineno}")
                        is_pass_only = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
                        if is_pass_only and isinstance(node.type, ast.Name) and node.type.id == "Exception":
                            total_broad_pass += 1
                            if any(rel == sp or rel.startswith(sp + "/") for sp in strict_zero_paths):
                                strict_violations.append(f"{rel}:{node.lineno}")

        self.assertEqual(strict_violations, [], f"Silent except Exception: pass in strict paths: {strict_violations}")
        self.assertLessEqual(
            total_broad_pass,
            18,
            f"Teardown-only except Exception: pass ratchet exceeded: {total_broad_pass} > 18",
        )

    def test_cross_package_clickfix_bod2604_unified_bundle_and_sbom_chain(self) -> None:
        """End-to-end 7A+7B+7C+9A+9B red-team chain: ClickFix + BiDi + Bearer -> Unified Bundle + SBOM."""
        lure = (
            "Cloudflare Human Verification: Press W\u200bi\u202en+X, Ctrl+V, Enter. "
            "Authorization: Bearer sk-live-v190rc-secret-999999999"
        )
        scan = PhishingEngine().prescan(lure)
        self.assertTrue(scan["clickfix_detected"])
        self.assertGreaterEqual(scan["risk_score"], 65)

        bod_pb = MitrePlaybookMapper().get_bod2604_playbook()
        self.assertIsNotNone(bod_pb)
        progress = {(BOD2604_PLAYBOOK_ID, s.id): True for s in bod_pb.playbook_steps}

        incident = {
            "id": "INC-V190-RC-01",
            "source": "ClickFix / BOD 26-04",
            "risk_level": "CRITICAL",
            "risk_score": scan["risk_score"],
            "status_code": "INVESTIGATING",
            "summary": lure,
            "created_at": "2026-12-26T12:00:00Z",
        }
        rep = IncidentReportExporter().build_report_data(incident, demo_mode=True)
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "v190_rc_bundle.zip"
            CaseBundleExporter().export_case_bundle(
                zpath,
                incident=incident,
                report_data=rep,
                ioc_links=[{"ioc_type": "domain", "value": "dropper.evil.example"}],
                cve_links=[
                    {
                        "cve_id": "CVE-2026-88888",
                        "dateAdded": "2026-12-25",
                        "dueDate": "2026-12-27",
                        "requiredAction": "Perform forensic triage and preserve evidence.",
                        "cwes": ["CWE-78"],
                    }
                ],
                playbook_progress=progress,
                lang="en",
                demo_mode=True,
            )
            ok, errs = verify_case_bundle_zip(zpath)
            self.assertTrue(ok, f"v1.9.0 RC unified bundle invalid: {errs}")
            with zipfile.ZipFile(zpath, "r") as zf:
                self.assertEqual(set(zf.namelist()), set(CASE_BUNDLE_FILES))
                for fname in CASE_BUNDLE_FILES:
                    if fname.endswith(".json"):
                        txt = zf.read(fname).decode("utf-8")
                        self.assertEqual(txt, strip_bidi_controls(txt))
                        self.assertNotIn("sk-live-v190rc-secret-999999999", txt)

        # Verify on-disk CycloneDX 1.5 SBOM is valid
        sbom_path = PROJECT_ROOT / "docs" / "SBOM.cdx.json"
        self.assertTrue(sbom_path.is_file())
        sbom_ok, sbom_errs = generate_sbom.validate_cyclonedx_sbom(
            json.loads(sbom_path.read_text(encoding="utf-8"))
        )
        self.assertTrue(sbom_ok, f"SBOM validation failed: {sbom_errs}")

    def test_v190_rc_active_security_gate_all_green(self) -> None:
        """All active gates S1-S5 & S7-S10 must return PASS with 0 FAIL and 0 tool-missing SKIPPED."""
        report = security_gate.run_security_gate(skip_tests=True, write_log=False)
        self.assertEqual(report.overall_status, "PASS")
        by_id = {c.gate_id: c for c in report.checks}
        for gid in ("S1", "S2", "S3", "S4", "S5", "S7", "S8", "S9", "S10"):
            self.assertEqual(by_id[gid].status, "PASS", f"{gid} not PASS: {by_id[gid]}")

    def test_v190_rc_full_ui_demo_mode_tr_en_light_dark_smoke(self) -> None:
        """Full v1.9.0 RC offscreen UI smoke across all 7 pages, Settings, Onboarding, Bundle & Demo DB isolation."""
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                live_before = win.incident_repo.get_status_counts()["total"]
                win.demo_controller.enter_demo()
                win.resize(1100, 720)
                win.show()
                app.processEvents()

                stack = win.findChild(QStackedWidget)
                self.assertEqual(stack.count(), 7)
                for theme in (ThemeMode.LIGHT, ThemeMode.DARK):
                    win.theme_manager.set_mode(theme)
                    for lang in ("tr", "en"):
                        win.i18n_controller.set_language(lang)
                        app.processEvents()
                        for idx in range(stack.count()):
                            stack.setCurrentIndex(idx)
                            app.processEvents()

                # Export & verify bundle in Demo Mode
                win.alerts_page.table.selectRow(0)
                app.processEvents()
                zpath = Path(tmp) / "rc_ui_bundle.zip"
                win.alerts_page.export_selected_case_bundle(file_path=str(zpath))
                ok_v, errs_v = win.alerts_page.verify_case_bundle_file(file_path=str(zpath))
                self.assertTrue(ok_v, f"UI bundle verify failed: {errs_v}")

                # Settings & Onboarding open cleanly
                dlg = SettingsDialog(i18n=win.i18n_controller, settings_repo=win.settings_repo, parent=win)
                dlg.show()
                app.processEvents()
                dlg.close()

                ob = OnboardingWizardDialog(i18n=win.i18n_controller, parent=win)
                ob.show()
                app.processEvents()
                ob.close()

                win.demo_controller.exit_demo()
                app.processEvents()
                self.assertEqual(win.incident_repo.get_status_counts()["total"], live_before)
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
