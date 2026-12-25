"""PHASE 2 evaluation and performance tests separating synthetic sets from independent realistic set."""
from __future__ import annotations

import time
import unittest

from evaluate_prescan import evaluate
from kalkan_ai.engines import PhishingEngine


class Phase2EvaluationAndPerformanceTests(unittest.TestCase):
    def test_synthetic_and_independent_evaluation_report_precision_recall_f1_fpr(self):
        report = evaluate()
        self.assertIn("binary_metrics", report)
        self.assertIn("holdout", report)
        self.assertIn("pro_100", report)
        self.assertIn("independent_realistic", report)

        ind = report["independent_realistic"]
        self.assertIsNotNone(ind)
        self.assertEqual(ind["total"], 40)
        bm = ind["binary_metrics"]
        for key in ("precision", "recall", "f1", "fpr", "tp", "fp", "tn", "fn"):
            self.assertIn(key, bm)
        # Ensure high realistic separation without claiming impossible universal guarantees.
        self.assertGreaterEqual(bm["precision"], 0.90)
        self.assertGreaterEqual(bm["recall"], 0.90)
        self.assertLessEqual(bm["fpr"], 0.10)

    def test_prescan_performance_and_large_input_redos_safety(self):
        engine = PhishingEngine()
        giant = ("Merhaba normal metin " + "a" * 80 + ".example.com ") * 600
        t0 = time.perf_counter()
        scan = engine.prescan(giant)
        elapsed = time.perf_counter() - t0
        self.assertIsInstance(scan["risk_score"], int)
        self.assertLess(elapsed, 1.5, f"50k-char prescan took too long: {elapsed:.2f}s")


if __name__ == "__main__":
    unittest.main()
