"""PHASE 12.2 evaluation runner and baseline fixture SHA-256 integrity tests.

Covers:
1. CRASH metric separation from TP/FP/TN/FN & 3-class metrics + coverage_rate + invalid expected_label guard.
2. Safe --output CLI parsing & protected path rejection (Windows case-insensitivity, .. traversal, symlinks).
3. Duplicate, missing, and extra ID detection across cases_unlabeled.jsonl & expected_labels.jsonl.
4. Read-only SHA-256 verification of all 4 real 221-baseline JSON files + tamper/missing negative tests.
"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.phase12_independent import run_phase12_eval as runner

PROJECT_ROOT = Path(__file__).resolve().parents[2]

PINNED_BASELINE_JSON_HASHES: dict[str, str] = {
    "evaluation_cases.json": "DC7FD3E09FE7D6C853087DBC0C2F633CFABA68D833284129F243C8D1DB118547",
    "evaluation_holdout.json": "934DA8B8689F6145DB5D7F4D30A2CE9D0E0C7E8BCCFF3334FB06EA0AF2791142",
    "evaluation_pro_100.json": "AD858795189452B6E4BACE666D72705DBC05B88069DA84BE41B4D76AB0996336",
    "data/evaluation/evaluation_independent.json": "9769380A6A8D77CA8DD19231DF45DA574764644FAD6375896ED36D4CC4B1F3D5",
}


def verify_fixture_hashes(base_dir: Path, expected_map: dict[str, str]) -> None:
    """Strictly read-only SHA-256 verification for pinned baseline fixture files."""
    for rel_path, expected_sha in expected_map.items():
        fpath = base_dir / rel_path
        if not fpath.is_file():
            raise FileNotFoundError(f"Baseline fixture eksik: {rel_path}")
        actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest().upper()
        if actual_sha != expected_sha.upper():
            raise ValueError(
                f"Baseline fixture SHA-256 uyuşmazlığı ({rel_path}): "
                f"beklenen={expected_sha[:12]}..., gerçek={actual_sha[:12]}..."
            )


class TestPhase122EvalIntegrity(unittest.TestCase):
    """Comprehensive tests for PHASE 12.2 eval runner hardening and baseline fixture integrity."""

    # --- 1. CRASH metric separation & coverage ---
    def test_crash_rows_excluded_from_classification_metrics_and_reported_separately(self) -> None:
        rows = [
            {"id": "c1", "expected_label": "TEHLIKELI", "predicted_label": "TEHLIKELI", "crashed": False},
            {"id": "c2", "expected_label": "GUVENLI", "predicted_label": "GUVENLI", "crashed": False},
            {"id": "c3", "expected_label": "TEHLIKELI", "predicted_label": "CRASH", "crashed": True},
            {"id": "c4", "expected_label": "GUVENLI", "predicted_label": "CRASH", "crashed": True},
            {"id": "c5", "expected_label": "SUPHELI", "predicted_label": "CRASH", "crashed": False},
        ]
        m = runner._compute_metrics(rows)
        self.assertEqual(m["total"], 5)
        self.assertEqual(m["evaluated_count"], 2)
        self.assertEqual(m["crash_count"], 3)
        self.assertAlmostEqual(m["coverage_rate"], 0.4)
        self.assertEqual(m["exact_3class_correct"], 2)
        self.assertAlmostEqual(m["exact_3class_accuracy"], 1.0)
        b = m["binary_threat_vs_safe"]
        self.assertEqual((b["tp"], b["fp"], b["tn"], b["fn"]), (1, 0, 1, 0))
        self.assertAlmostEqual(b["precision"], 1.0)
        self.assertAlmostEqual(b["recall"], 1.0)
        self.assertAlmostEqual(b["fpr"], 0.0)

    def test_all_crash_rows_handle_zero_evaluated_and_invalid_expected_label_raises(self) -> None:
        all_crash = [
            {"id": "c1", "expected_label": "TEHLIKELI", "predicted_label": "CRASH", "crashed": True},
            {"id": "c2", "expected_label": "GUVENLI", "predicted_label": "CRASH", "crashed": True},
        ]
        m = runner._compute_metrics(all_crash)
        self.assertEqual(m["evaluated_count"], 0)
        self.assertEqual(m["crash_count"], 2)
        self.assertAlmostEqual(m["coverage_rate"], 0.0)
        self.assertAlmostEqual(m["exact_3class_accuracy"], 0.0)
        self.assertAlmostEqual(m["binary_threat_vs_safe"]["f1"], 0.0)

        with self.assertRaises(ValueError):
            runner._compute_metrics(
                [{"id": "bad", "expected_label": "INVALID_LBL", "predicted_label": "GUVENLI", "crashed": False}]
            )

    # --- 2. Eval runner --output protection & Windows/traversal/symlink edge cases ---
    def test_validate_output_path_blocks_protected_paths_traversal_flags_and_symlinks(self) -> None:
        blocked_targets = [
            "",
            "--output",
            str(PROJECT_ROOT / "tests" / "phase12_independent" / "manifest.json"),
            str(PROJECT_ROOT / "tests" / "phase12_independent" / "cases_unlabeled.jsonl"),
            str(PROJECT_ROOT / "TESTS" / "PHASE12_INDEPENDENT" / "MANIFEST.JSON"),
            str(PROJECT_ROOT / "tests" / "phase12_independent" / ".." / "phase12_independent" / "out.json"),
            str(PROJECT_ROOT / "evaluation_cases.json"),
            str(PROJECT_ROOT / "EVALUATION_HOLDOUT.JSON"),
            str(PROJECT_ROOT / "data" / "evaluation" / "evaluation_independent.json"),
            str(PROJECT_ROOT / "kalkan_ai" / "evil.json"),
            str(PROJECT_ROOT / "release" / "report.json"),
            str(PROJECT_ROOT / "tests" / "evil.json"),
            str(Path(tempfile.gettempdir()) / "not_json.txt"),
            str(Path(tempfile.gettempdir()) / "db.sqlite3"),
        ]
        for bad in blocked_targets:
            with self.assertRaises(ValueError, msg=f"Should have rejected unsafe path: {bad}"):
                runner.validate_output_path(bad)

        # Symlink target rejected
        with tempfile.TemporaryDirectory() as tmp:
            safe_out = Path(tmp) / "phase12_report.json"
            self.assertEqual(runner.validate_output_path(safe_out), safe_out.resolve())

            with patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    runner.validate_output_path(safe_out)

    def test_cli_argparse_accepts_output_flag_and_defaults_to_none(self) -> None:
        args_default = runner._parse_args([])
        self.assertIsNone(args_default.output_opt)
        self.assertIsNone(args_default.output_pos)

        args_flag = runner._parse_args(["--output", "C:/temp/report.json"])
        self.assertEqual(args_flag.output_opt, "C:/temp/report.json")

    # --- 3. Duplicate, missing, and extra ID detection ---
    def test_dataset_alignment_detects_duplicate_missing_extra_and_invalid_labels(self) -> None:
        c1 = {"id": "ID-1", "category": "cat", "language": "tr"}
        c2 = {"id": "ID-2", "category": "cat", "language": "tr"}
        l1 = {"id": "ID-1", "category": "cat", "language": "tr", "evaluation_scope": "classification", "expected_label": "GUVENLI"}
        l2 = {"id": "ID-2", "category": "cat", "language": "tr", "evaluation_scope": "classification", "expected_label": "TEHLIKELI"}

        # Valid exact alignment
        aligned = runner.validate_dataset_alignment([c1, c2], [l1, l2], expected_total=2)
        self.assertEqual(set(aligned.keys()), {"ID-1", "ID-2"})

        # Duplicate in cases_unlabeled
        with self.assertRaises(RuntimeError):
            runner.validate_dataset_alignment([c1, c1], [l1, l2])

        # Duplicate in expected_labels
        with self.assertRaises(RuntimeError):
            runner.validate_dataset_alignment([c1, c2], [l1, l1])

        # Missing label ID
        with self.assertRaises(RuntimeError):
            runner.validate_dataset_alignment([c1, c2], [l1])

        # Extra label ID
        with self.assertRaises(RuntimeError):
            runner.validate_dataset_alignment([c1], [l1, l2])

        # Invalid expected_label in classification scope
        bad_lbl = dict(l2, expected_label="BOGUS")
        with self.assertRaises(ValueError):
            runner.validate_dataset_alignment([c1, c2], [l1, bad_lbl])

    # --- 4. Four real baseline JSON files SHA-256 integrity (read-only) ---
    def test_four_real_baseline_json_fixtures_match_pinned_sha256(self) -> None:
        verify_fixture_hashes(PROJECT_ROOT, PINNED_BASELINE_JSON_HASHES)

    def test_fixture_hash_verifier_fails_on_tampered_or_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            sample_rel = "evaluation_cases.json"
            sample_file = tmp_root / sample_rel
            sample_file.write_text('[{"id": "t1"}]', encoding="utf-8")
            good_sha = hashlib.sha256(sample_file.read_bytes()).hexdigest().upper()

            verify_fixture_hashes(tmp_root, {sample_rel: good_sha})

            # 1-byte tamper must fail
            sample_file.write_text('[{"id": "t2"}]', encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_fixture_hashes(tmp_root, {sample_rel: good_sha})

            # Missing file must fail
            sample_file.unlink()
            with self.assertRaises(FileNotFoundError):
                verify_fixture_hashes(tmp_root, {sample_rel: good_sha})


if __name__ == "__main__":
    unittest.main()
