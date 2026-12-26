"""PAKET 2.0C Final Release Security & Artifact Integrity Verification Tests (v2.0.0)."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import kalkan_ai
from kalkan_ai.core.release_integrity import verify_release_manifest
from kalkan_ai.ui.desktop.main_window import APP_VERSION
from scripts import generate_sbom


def _sha256_file_upper(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


class TestPkg20cV200FinalRelease(unittest.TestCase):
    """Verify v2.0.0 distribution artifacts, SHA256SUMS, Release Manifest, Portable hygiene & anti-downgrade."""

    def test_v2_0_0_release_artifacts_exist_and_match_sha256sums(self) -> None:
        self.assertEqual(APP_VERSION, "2.0.0")
        self.assertEqual(kalkan_ai.__version__, "2.0.0")

        release_dir = PROJECT_ROOT / "release"
        sums_path = release_dir / "SHA256SUMS_v2.0.0.txt"
        self.assertTrue(sums_path.is_file(), f"Missing {sums_path}")

        lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)

        expected_files = {"KalkanAI_Setup_v2.0.0.exe", "KalkanAI_Portable_v2.0.0.zip"}
        seen_files: set[str] = set()
        for line in lines:
            m = re.fullmatch(r"([0-9A-F]{64})  (.+)", line)
            self.assertIsNotNone(m, f"Invalid SHA256SUMS_v2.0.0 line: {line!r}")
            assert m is not None
            expected_hash, fname = m.group(1), m.group(2)
            seen_files.add(fname)
            artifact = release_dir / fname
            self.assertTrue(artifact.is_file(), f"Missing release artifact: {artifact}")
            self.assertGreater(artifact.stat().st_size, 10 * 1024 * 1024, f"Artifact unexpectedly small: {fname}")
            actual_hash = _sha256_file_upper(artifact)
            self.assertEqual(actual_hash, expected_hash, f"SHA-256 mismatch for {fname}")

        self.assertEqual(seen_files, expected_files)

        # Verify PE MZ header on Setup EXE
        setup_exe = release_dir / "KalkanAI_Setup_v2.0.0.exe"
        with setup_exe.open("rb") as fh:
            self.assertEqual(fh.read(2), b"MZ", "Setup EXE missing Windows PE MZ header")

    def test_v2_0_0_release_manifest_verified_against_disk_artifacts(self) -> None:
        release_dir = PROJECT_ROOT / "release"
        manifest_path = release_dir / "RELEASE_MANIFEST_v2.0.0.json"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        ok, errs = verify_release_manifest(
            manifest,
            artifact_dir=release_dir,
            current_version="1.9.0",
        )
        self.assertTrue(ok, f"RELEASE_MANIFEST_v2.0.0.json failed verification: {errs}")
        self.assertEqual(manifest.get("version"), "2.0.0")
        names = {a["filename"] for a in manifest.get("artifacts", [])}
        self.assertIn("KalkanAI_Setup_v2.0.0.exe", names)
        self.assertIn("KalkanAI_Portable_v2.0.0.zip", names)
        self.assertIn("SHA256SUMS_v2.0.0.txt", names)

        # Red-Team: anti-downgrade rejects v2.0.0 manifest when current_version=2.1.0
        ok_down, errs_down = verify_release_manifest(
            manifest,
            artifact_dir=release_dir,
            current_version="2.1.0",
        )
        self.assertFalse(ok_down)
        self.assertTrue(any("downgrade" in e.lower() for e in errs_down))

    def test_redteam_portable_zip_zipslip_and_secret_hygiene(self) -> None:
        portable_zip = PROJECT_ROOT / "release" / "KalkanAI_Portable_v2.0.0.zip"
        self.assertTrue(portable_zip.is_file())

        forbidden_suffixes = (".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".db", ".bak", ".env")
        forbidden_names = {"imap_profile.json", ".env"}

        has_main_exe = False
        with zipfile.ZipFile(portable_zip, "r") as zf:
            for member in zf.namelist():
                norm = member.replace("\\", "/")
                self.assertNotIn("..", norm.split("/"), f"Zip-Slip path in Portable ZIP: {member!r}")
                self.assertFalse(norm.startswith("/"), f"Absolute path in Portable ZIP: {member!r}")
                low = norm.lower()
                fname = low.rsplit("/", 1)[-1]
                if low.endswith("kalkan ai/kalkan ai.exe"):
                    has_main_exe = True
                self.assertNotIn(fname, forbidden_names, f"Sensitive file leaked into Portable ZIP: {member!r}")
                for suf in forbidden_suffixes:
                    self.assertFalse(fname.endswith(suf), f"Forbidden runtime/secret file in Portable ZIP: {member!r}")

        self.assertTrue(has_main_exe, "Kalkan AI/Kalkan AI.exe not found inside Portable ZIP")

    def test_v2_0_0_sbom_and_release_notes_final_ready(self) -> None:
        sbom_path = PROJECT_ROOT / "docs" / "SBOM.cdx.json"
        self.assertTrue(sbom_path.is_file())
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        ok_sbom, errs_sbom = generate_sbom.validate_cyclonedx_sbom(sbom)
        self.assertTrue(ok_sbom, f"SBOM invalid: {errs_sbom}")
        self.assertEqual(sbom["metadata"]["component"]["version"], "2.0.0")

        notes_path = PROJECT_ROOT / "docs" / "RELEASE_NOTES_v2.0.0.md"
        self.assertTrue(notes_path.is_file())
        self.assertIn("KalkanAI_Setup_v2.0.0.exe", notes_path.read_text(encoding="utf-8"))

        # Installer wizard pre-install screen must display v2.0.0 (not stale v1.0.2)
        info_before = (PROJECT_ROOT / "installer" / "INFO_BEFORE_TR.txt").read_text(encoding="utf-8")
        self.assertIn("v2.0.0", info_before)
        self.assertNotIn("v1.0.2", info_before)


if __name__ == "__main__":
    unittest.main()
