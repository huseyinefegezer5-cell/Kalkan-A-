"""Release readiness and artifact integrity verification tests for Kalkan AI v1.5.0."""
from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

import kalkan_ai
from kalkan_ai.ui.desktop.main_window import APP_VERSION

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestV150Release(unittest.TestCase):
    """Verify v1.5.0 version alignment, installer metadata, release notes, and SHA-256 checksums."""

    def test_v1_5_0_version_installer_and_release_notes_aligned(self) -> None:
        self.assertEqual(APP_VERSION, "1.5.0")
        self.assertEqual(kalkan_ai.__version__, "1.5.0")

        # Installer & EXE metadata aligned to 1.5.0
        bat_text = (PROJECT_ROOT / "build_installer.bat").read_text(encoding="utf-8")
        self.assertIn('set "APP_VERSION=1.5.0"', bat_text)

        iss_text = (PROJECT_ROOT / "installer" / "KalkanAI.iss").read_text(encoding="utf-8-sig")
        self.assertIn('#define MyAppVersion "1.5.0"', iss_text)
        self.assertIn("VersionInfoVersion=1.5.0.0", iss_text)
        self.assertIn("VersionInfoProductVersion=1.5.0.0", iss_text)

        vi_text = (PROJECT_ROOT / "installer" / "version_info.txt").read_text(encoding="utf-8")
        self.assertIn("filevers=(1, 5, 0, 0)", vi_text)
        self.assertIn("StringStruct('ProductVersion', '1.5.0')", vi_text)

        # Release notes present and document all 4 packages + distribution filenames
        notes_path = PROJECT_ROOT / "docs" / "RELEASE_NOTES_v1.5.0.md"
        self.assertTrue(notes_path.exists())
        notes_text = notes_path.read_text(encoding="utf-8")
        for token in (
            "v1.5.0",
            "PAKET 4F",
            "PAKET 4E",
            "PAKET 4H",
            "PAKET 4G",
            "KalkanAI_Setup_v1.5.0.exe",
            "KalkanAI_Portable_v1.5.0.zip",
        ):
            self.assertIn(token, notes_text)

    def test_v1_5_0_release_artifacts_if_present_match_sha256sums(self) -> None:
        sums_path = PROJECT_ROOT / "release" / "SHA256SUMS_v1.5.0.txt"
        if not sums_path.exists():
            # Pre-packaging gate run: artifacts are generated in Phase 5 Step 4 after all 5 gates pass.
            return

        lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)

        expected_files = {"KalkanAI_Setup_v1.5.0.exe", "KalkanAI_Portable_v1.5.0.zip"}
        seen_files: set[str] = set()
        for line in lines:
            m = re.fullmatch(r"([0-9A-F]{64})  (.+)", line)
            self.assertIsNotNone(m, f"Invalid SHA256SUMS line format: {line!r}")
            assert m is not None
            expected_hash, fname = m.group(1), m.group(2)
            seen_files.add(fname)
            artifact = PROJECT_ROOT / "release" / fname
            self.assertTrue(artifact.exists(), f"Missing release artifact: {artifact}")
            self.assertGreater(artifact.stat().st_size, 1024 * 1024, f"Artifact unexpectedly small: {fname}")
            actual_hash = hashlib.sha256(artifact.read_bytes()).hexdigest().upper()
            self.assertEqual(actual_hash, expected_hash, f"SHA-256 mismatch for {fname}")

        self.assertEqual(seen_files, expected_files)


if __name__ == "__main__":
    unittest.main()
