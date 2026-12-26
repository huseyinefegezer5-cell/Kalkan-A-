"""Release readiness and artifact integrity verification tests for Kalkan AI v1.4.0."""
from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

import kalkan_ai
from kalkan_ai.ui.desktop.main_window import APP_VERSION

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestV140Release(unittest.TestCase):
    """Verify v1.4.0 final version alignment, release notes, and SHA-256 package checksums."""

    def test_v1_4_0_version_and_release_notes_aligned(self) -> None:
        self.assertTrue(APP_VERSION.startswith(("1.4.", "1.5.", "1.6.", "2.0.")))
        self.assertTrue(kalkan_ai.__version__.startswith(("1.4.", "1.5.", "1.6.", "2.0.")))

        notes_path = PROJECT_ROOT / "docs" / "RELEASE_NOTES_v1.4.0.md"
        self.assertTrue(notes_path.exists())
        notes_text = notes_path.read_text(encoding="utf-8")
        self.assertIn("v1.4.0", notes_text)
        self.assertIn("KalkanAI_Setup_v1.4.0.exe", notes_text)
        self.assertIn("KalkanAI_Portable_v1.4.0.zip", notes_text)

    def test_v1_4_0_release_artifacts_exist_and_match_sha256sums(self) -> None:
        sums_path = PROJECT_ROOT / "release" / "SHA256SUMS_v1.4.0.txt"
        self.assertTrue(sums_path.exists(), f"Missing checksum manifest: {sums_path}")
        lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)

        expected_files = {"KalkanAI_Setup_v1.4.0.exe", "KalkanAI_Portable_v1.4.0.zip"}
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
