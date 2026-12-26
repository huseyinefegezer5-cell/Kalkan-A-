"""PAKET 2.0A Security Tests: Signed Release Manifest, Atomic Rollback & Data-Preserving Upgrade."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from hypothesis import HealthCheck, given, settings, strategies as st

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.release_integrity import (
    AtomicUpgradeTransaction,
    DataPreservingUpgradeManager,
    build_release_manifest,
    compare_semver,
    is_safe_manifest_filename,
    sign_release_manifest,
    verify_release_manifest,
)
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS, Migration, MigrationRunner
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.theme_manager import ThemeMode
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from scripts import release_manifest as release_manifest_cli
from tests.qt_cleanup import cleanup_qt_widgets

_TEST_SIGNING_KEY = b"kalkan-test-signing-key-32-bytes!!"
_FUZZ_SETTINGS = settings(
    max_examples=35,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestPkg20aReleaseManifestAndUpgrade(unittest.TestCase):
    """Verify signed release manifests, atomic rollback, data-preserving upgrades, and Mini Red-Team guards."""

    def test_build_sign_verify_release_manifest_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rel_dir = Path(tmp) / "release"
            rel_dir.mkdir()
            exe_file = rel_dir / "KalkanAI_Setup_v2.0.0.exe"
            zip_file = rel_dir / "KalkanAI_Portable_v2.0.0.zip"
            exe_file.write_bytes(b"MZ-FAKE-INSTALLER-PAYLOAD-200")
            zip_file.write_bytes(b"PK-FAKE-PORTABLE-PAYLOAD-200")

            manifest = build_release_manifest(
                version="2.0.0",
                artifacts=[(exe_file, "installer"), (zip_file, "portable")],
                min_upgrade_from="1.5.0",
            )
            signed = sign_release_manifest(manifest, signing_key=_TEST_SIGNING_KEY, key_id="ci-key-1")

            ok, errs = verify_release_manifest(
                signed,
                artifact_dir=rel_dir,
                signing_key=_TEST_SIGNING_KEY,
                require_signature=True,
                current_version="1.9.0",
            )
            self.assertTrue(ok, f"Signed manifest failed verification: {errs}")

            # Verify CLI roundtrip
            mpath = rel_dir / "RELEASE_MANIFEST.json"
            mpath.write_text(json.dumps(signed, indent=2), encoding="utf-8")
            rc = release_manifest_cli.main([
                "verify",
                "--manifest",
                str(mpath),
                "--artifact-dir",
                str(rel_dir),
                "--current-version",
                "1.9.0",
            ])
            self.assertEqual(rc, 0)

    def test_redteam_tampered_artifact_forged_signature_downgrade_and_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rel_dir = Path(tmp) / "release"
            rel_dir.mkdir()
            art = rel_dir / "KalkanAI_Portable_v2.0.0.zip"
            art.write_bytes(b"ORIGINAL_PAYLOAD")
            signed = sign_release_manifest(
                build_release_manifest(version="2.0.0", artifacts=[(art, "portable")]),
                signing_key=_TEST_SIGNING_KEY,
            )

            # 1. Tamper signed version field -> HMAC mismatch
            tampered_ver = dict(signed, version="2.0.1")
            ok_v, errs_v = verify_release_manifest(
                tampered_ver,
                artifact_dir=rel_dir,
                signing_key=_TEST_SIGNING_KEY,
                require_signature=True,
            )
            self.assertFalse(ok_v)
            self.assertTrue(any("HMAC-SHA256" in e for e in errs_v))

            # 2. Downgrade attack (current=2.0.0 -> target=1.9.0)
            down = build_release_manifest(version="1.9.0", artifacts=[(art, "portable")])
            ok_d, errs_d = verify_release_manifest(down, artifact_dir=rel_dir, current_version="2.0.0")
            self.assertFalse(ok_d)
            self.assertTrue(any("downgrade" in e.lower() for e in errs_d))

            # 3. Path traversal & Windows reserved filename + BiDi in manifest
            bad_manifest = dict(signed)
            bad_manifest["product"] = "Kalkan\u202eAI"
            bad_manifest["artifacts"] = [
                {"filename": "../evil.exe", "kind": "installer", "size_bytes": 4, "sha256": "a" * 64},
                {"filename": "CON.exe", "kind": "installer", "size_bytes": 4, "sha256": "b" * 64},
            ]
            ok_b, errs_b = verify_release_manifest(bad_manifest, artifact_dir=rel_dir)
            self.assertFalse(ok_b)
            self.assertTrue(any("BiDi" in e for e in errs_b))
            self.assertTrue(any("path traversal" in e.lower() for e in errs_b))

            # 4. Tamper artifact bytes on disk -> SHA-256 mismatch
            art.write_bytes(b"CORRUPTED_BYTES!")
            ok_t, errs_t = verify_release_manifest(
                signed,
                artifact_dir=rel_dir,
                signing_key=_TEST_SIGNING_KEY,
                require_signature=True,
            )
            self.assertFalse(ok_t)
            self.assertTrue(any("SHA-256" in e for e in errs_t))

    def test_redteam_atomic_update_mid_flight_crash_and_corrupt_source_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live"
            stage = Path(tmp) / "stage"
            live.mkdir()
            stage.mkdir()

            orig_a = b"LIVE_FILE_A_V1"
            orig_b = b"LIVE_FILE_B_V1"
            (live / "a.dat").write_bytes(orig_a)
            (live / "b.dat").write_bytes(orig_b)

            new_a = b"NEW_FILE_A_V2"
            new_b = b"NEW_FILE_B_V2"
            (stage / "a.dat").write_bytes(new_a)
            (stage / "b.dat").write_bytes(new_b)

            tx = AtomicUpgradeTransaction(live)

            # 1. Fail-closed on corrupted staged file BEFORE touching live files
            res_bad_hash = tx.apply_staged_files([
                ("a.dat", stage / "a.dat", _sha256_bytes(new_a)),
                ("b.dat", stage / "b.dat", "0" * 64),  # wrong hash!
            ])
            self.assertFalse(res_bad_hash.ok)
            self.assertFalse(res_bad_hash.rolled_back)
            self.assertEqual((live / "a.dat").read_bytes(), orig_a)
            self.assertEqual((live / "b.dat").read_bytes(), orig_b)

            # 2. Simulated crash right after swapping a.dat -> MUST roll back a.dat cleanly!
            def _crash_after_first(fname: str) -> None:
                if fname == "a.dat":
                    raise RuntimeError("Simulated power loss mid-update")

            res_crash = tx.apply_staged_files(
                [
                    ("a.dat", stage / "a.dat", _sha256_bytes(new_a)),
                    ("b.dat", stage / "b.dat", _sha256_bytes(new_b)),
                ],
                on_after_swap=_crash_after_first,
            )
            self.assertFalse(res_crash.ok)
            self.assertTrue(res_crash.rolled_back)
            self.assertTrue(res_crash.rollback_verified)
            self.assertEqual((live / "a.dat").read_bytes(), orig_a)
            self.assertEqual((live / "b.dat").read_bytes(), orig_b)
            # Zero leftover .kalkan_tmp files
            self.assertEqual(list(live.glob("*.kalkan_tmp")), [])

            # 3. Clean atomic apply succeeds
            res_ok = tx.apply_staged_files([
                ("a.dat", stage / "a.dat", _sha256_bytes(new_a)),
                ("b.dat", stage / "b.dat", _sha256_bytes(new_b)),
            ])
            self.assertTrue(res_ok.ok)
            self.assertEqual((live / "a.dat").read_bytes(), new_a)
            self.assertEqual((live / "b.dat").read_bytes(), new_b)

    def test_redteam_data_preserving_upgrade_rollback_on_bad_migration_and_demo_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "user_data"
            data_dir.mkdir()
            db_path = data_dir / "kalkan.sqlite3"
            rules_path = data_dir / "custom_rules.json"

            # Seed realistic v1.9 user data: SQLite (incidents, notes, watchlist, settings) + custom_rules.json
            db_mgr = DatabaseManager(db_path)
            MigrationRunner(db_mgr, migrations=list(DEFAULT_MIGRATIONS)).migrate(create_backup=False)
            with db_mgr.transaction() as conn:
                conn.execute(
                    "INSERT INTO incidents (id, created_at, updated_at, status, risk_level, risk_score, source, summary) "
                    "VALUES ('INC-KEEP-1', '2026-12-26T10:00:00Z', '2026-12-26T10:00:00Z', 'NEW', 'HIGH', 85, 'manual', 'Keep me')"
                )
                conn.execute(
                    "INSERT INTO incident_notes (incident_id, author, body, created_at, updated_at) "
                    "VALUES ('INC-KEEP-1', 'analyst', 'Critical forensic note', '2026-12-26T10:01:00Z', '2026-12-26T10:01:00Z')"
                )
                conn.execute(
                    "INSERT INTO ioc_watchlist (ioc_type, value_norm, label, created_at, updated_at) "
                    "VALUES ('domain', 'corp.example.com', 'Corp Watch', '2026-12-26T10:02:00Z', '2026-12-26T10:02:00Z')"
                )
            SettingsRepository(db_mgr).set("ui_language", "en")
            db_mgr.close()

            rules_payload = {"rules": [{"id": "USER-SIGMA-01", "title": "My Custom Rule", "enabled": True}]}
            rules_path.write_text(json.dumps(rules_payload), encoding="utf-8")

            # 1. Demo Mode MUST refuse to touch real user data
            demo_mgr = DataPreservingUpgradeManager(data_dir, demo_mode=True)
            demo_out = demo_mgr.upgrade(from_version="1.9.0", to_version="2.0.0")
            self.assertFalse(demo_out.ok)
            self.assertFalse(demo_out.rolled_back)

            # 2. Failing migration mid-upgrade -> MUST automatically restore SQLite + custom_rules.json!
            def _bad_migration(conn: sqlite3.Connection) -> None:
                conn.execute("DELETE FROM incident_notes")
                raise RuntimeError("Simulated migration failure after partial delete")

            bad_migs = [*DEFAULT_MIGRATIONS, Migration(version=999, name="bad_mig", checksum="a" * 64, apply=_bad_migration)]
            live_mgr = DataPreservingUpgradeManager(data_dir, demo_mode=False)
            fail_out = live_mgr.upgrade(from_version="1.9.0", to_version="2.0.0", migrations=bad_migs)
            self.assertFalse(fail_out.ok)
            self.assertTrue(fail_out.rolled_back)
            self.assertEqual(fail_out.preserved_counts.get("incidents"), 1)
            self.assertEqual(fail_out.preserved_counts.get("incident_notes"), 1)
            self.assertEqual(fail_out.preserved_counts.get("ioc_watchlist"), 1)
            self.assertEqual(fail_out.custom_rules_preserved, 1)

            # 3. Clean data-preserving upgrade succeeds with 100% data preserved
            ok_out = live_mgr.upgrade(from_version="1.9.0", to_version="2.0.0")
            self.assertTrue(ok_out.ok, f"Clean upgrade failed: {ok_out.errors}")
            self.assertFalse(ok_out.rolled_back)
            self.assertEqual(ok_out.preserved_counts.get("incidents"), 1)
            self.assertEqual(ok_out.preserved_counts.get("incident_notes"), 1)
            self.assertEqual(ok_out.preserved_counts.get("ioc_watchlist"), 1)
            self.assertEqual(ok_out.custom_rules_preserved, 1)
            self.assertIn("2.0.0", ok_out.summary_for("tr"))
            self.assertIn("2.0.0", ok_out.summary_for("en"))

    @_FUZZ_SETTINGS
    @given(name=st.text(max_size=120))
    def test_fuzz_is_safe_manifest_filename_blocks_traversal_and_reserved(self, name: str) -> None:
        if is_safe_manifest_filename(name):
            self.assertNotIn("..", name)
            self.assertNotIn("/", name)
            self.assertNotIn("\\", name)
            self.assertNotIn("\x00", name)
            self.assertNotIn(name.split(".", 1)[0].upper(), {"CON", "PRN", "AUX", "NUL"})

    def test_ui_settings_release_manifest_verify_tr_en_light_dark(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            win = KalkanWindow(config=AppConfig(data_dir=Path(tmp) / "live_data"))
            try:
                rel_dir = Path(tmp) / "rel"
                rel_dir.mkdir()
                art = rel_dir / "KalkanAI_Portable_v2.0.0.zip"
                art.write_bytes(b"PORTABLE_200")
                manifest = build_release_manifest(version="2.0.0", artifacts=[(art, "portable")])
                mpath = rel_dir / "RELEASE_MANIFEST.json"
                mpath.write_text(json.dumps(manifest), encoding="utf-8")

                dlg = SettingsDialog(i18n=win.i18n_controller, settings_repo=win.settings_repo, parent=win)
                dlg.show()
                app.processEvents()

                # Valid manifest verification in TR
                ok_v, errs_v = dlg.verify_release_manifest_file(file_path=str(mpath))
                self.assertTrue(ok_v, f"Settings manifest verify failed: {errs_v}")
                self.assertIn("2.0.0", dlg.release_verify_status_label.text())

                # Switch EN + Dark theme
                win.i18n_controller.set_language("en")
                dlg.retranslate_ui(win.i18n_controller)
                dlg.apply_theme(win.theme_manager.set_mode(ThemeMode.DARK))
                app.processEvents()
                self.assertEqual(dlg.verify_release_manifest_btn.text(), "Verify Release Manifest")

                # Tamper artifact -> UI verify fails cleanly
                art.write_bytes(b"TAMPERED")
                ok_bad, _errs_bad = dlg.verify_release_manifest_file(file_path=str(mpath))
                self.assertFalse(ok_bad)
                dlg.close()
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
