"""Tests for the RQ3 report (scripts/report_rq3.py): selection rules and the paired statistics.

  python -m unittest discover tests
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import report_rq3 as r3  # noqa: E402


def m(fpr, tpr):
    return {"fpr": fpr, "tpr": tpr}


class TestSelection(unittest.TestCase):
    def setUp(self):
        # tune / test pooled metrics for one engine, three grid points
        self.tune = {("e", "a", "pooled", "all"): m(0.0076, 0.80),   # nearest 1%, but dominated
                     ("e", "b", "pooled", "all"): m(0.0064, 0.85),
                     ("e", "c", "pooled", "all"): m(0.0200, 0.90)}
        self.test = dict(self.tune)

    def test_preregistered_rule_is_nearest_fpr(self):
        cfg, _mt, _me, hit = r3.select_point(self.tune, self.test, "e", ["a", "b", "c"], 0.01)
        self.assertEqual(cfg, "a")
        self.assertTrue(hit)

    def test_tie_break_does_not_use_detection(self):
        # equal distance from target: 0.8% and 1.2%. Must pick the lower FPR, even though the
        # higher-FPR point detects more (attacks must not choose the operating point).
        tune = {("e", "lo", "pooled", "all"): m(0.008, 0.10), ("e", "hi", "pooled", "all"): m(0.012, 0.99)}
        cfg, *_ = r3.select_point(tune, tune, "e", ["hi", "lo"], 0.01)
        self.assertEqual(cfg, "lo")

    def test_posthoc_best_within_band(self):
        cfg, _mt, _me = r3.select_best_within(self.tune, self.test, "e", ["a", "b", "c"], 0.01)
        self.assertEqual(cfg, "b")                                # c is outside +-0.5pp

    def test_posthoc_none_in_band(self):
        far = {("e", "x", "pooled", "all"): m(0.30, 0.9)}
        self.assertIsNone(r3.select_best_within(far, far, "e", ["x"], 0.01))


class TestStats(unittest.TestCase):
    def test_mcnemar_exact(self):
        self.assertEqual(r3.mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(r3.mcnemar_exact(5, 5), 1.0)
        self.assertAlmostEqual(r3.mcnemar_exact(0, 6), 2 / 64)     # 2 * 0.5^6
        self.assertAlmostEqual(r3.mcnemar_exact(1, 9), 2 * 11 / 1024)
        self.assertLess(r3.mcnemar_exact(10, 2000), 1e-100)       # big n does not overflow

    def test_holm(self):
        adj = r3.holm([0.01, 0.04, 0.03])
        self.assertAlmostEqual(adj[0], 0.03)       # 3 * 0.01
        self.assertAlmostEqual(adj[2], 0.06)       # 2 * 0.03
        self.assertAlmostEqual(adj[1], 0.06)       # max(1 * 0.04, previous 0.06): monotone
        self.assertEqual(r3.holm([0.9, 0.8]), [1.0, 1.0])   # 2*0.8 capped at 1, then monotone


if __name__ == "__main__":
    unittest.main()
