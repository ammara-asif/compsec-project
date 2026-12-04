"""Tests for the exploratory budget / benign-mix sensitivity report (scripts/report_sensitivity.py).

  python -m unittest discover tests
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import report_sensitivity as rs  # noqa: E402

COUNTS = {"csic2010-benign": (1, 2499), "handauthored": (32, 162), "nasa-benign": (0, 1500)}


class TestVariantFpr(unittest.TestCase):
    def test_pooled_sums_counts(self):
        self.assertAlmostEqual(rs.variant_fpr(COUNTS, "pooled"), 33 / 4194)

    def test_realistic_excludes_handauthored(self):
        self.assertAlmostEqual(rs.variant_fpr(COUNTS, "realistic"), 1 / 4000)

    def test_handauthored_only(self):
        self.assertAlmostEqual(rs.variant_fpr(COUNTS, "handauthored"), 32 / 194)

    def test_worst_source_is_max_rate_not_pooled(self):
        self.assertAlmostEqual(rs.variant_fpr(COUNTS, "worst-source"), 32 / 194)
        c = dict(COUNTS, **{"nasa-benign": (600, 900)})          # 40% on NASA
        self.assertAlmostEqual(rs.variant_fpr(c, "worst-source"), 0.4)

    def test_missing_source_gives_none(self):
        c = {k: v for k, v in COUNTS.items() if k != "nasa-benign"}
        self.assertIsNone(rs.variant_fpr(c, "pooled"))
        self.assertIsNone(rs.variant_fpr(c, "worst-source"))
        self.assertIsNotNone(rs.variant_fpr(c, "handauthored"))


def m(fpr, tpr):
    return {"fpr": fpr, "tpr": tpr}


class TestSelectUnder(unittest.TestCase):
    def setUp(self):
        self.tune = {("e", "a", "pooled", "all"): m(0.004, 0.80),
                     ("e", "b", "pooled", "all"): m(0.009, 0.85),
                     ("e", "c", "pooled", "all"): m(0.020, 0.95)}
        self.test = dict(self.tune)

    def test_best_detection_under_cap(self):
        cfg, _mt, _me = rs.select_under(self.tune, self.test, "e", ["a", "b", "c"], 0.01)
        self.assertEqual(cfg, "b")

    def test_cap_is_inclusive(self):
        cfg, _mt, _me = rs.select_under(self.tune, self.test, "e", ["a", "b", "c"], 0.02)
        self.assertEqual(cfg, "c")

    def test_infeasible_budget(self):
        self.assertIsNone(rs.select_under(self.tune, self.test, "e", ["a", "b", "c"], 0.001))

    def test_cap_is_judged_on_tune_not_test(self):
        test = dict(self.test)
        test[("e", "c", "pooled", "all")] = m(0.001, 0.95)
        cfg, _mt, _me = rs.select_under(self.tune, test, "e", ["a", "b", "c"], 0.01)
        self.assertEqual(cfg, "b")


class TestPartialAuc(unittest.TestCase):
    def test_perfect_point_at_zero(self):
        self.assertAlmostEqual(rs.partial_auc([(0.0, 1.0)]), 1.0)

    def test_step_frontier(self):
        # 0 detection until 1%, then 50%: area 0.5 * 0.01 over 0.02
        self.assertAlmostEqual(rs.partial_auc([(0.01, 0.5)]), 0.25)

    def test_frontier_never_drops(self):
        # a worse point at higher FPR does not lower the frontier
        self.assertAlmostEqual(rs.partial_auc([(0.0, 0.6), (0.01, 0.4)]), 0.6)

    def test_points_beyond_range_ignored(self):
        self.assertAlmostEqual(rs.partial_auc([(0.05, 1.0)]), 0.0)


@unittest.skipUnless((ROOT / "results" / "metrics.csv").exists(), "needs results/metrics.csv")
class TestAgainstRealMetrics(unittest.TestCase):
    def test_pooled_variant_reproduces_preregistered_picks(self):
        rows = [r for r in rs.load(ROOT / "results" / "metrics.csv")
                if r["traffic"].replace("\\", "/").endswith("data/manifest.jsonl")]
        rows = rs.dedupe_latest(rows)
        if not any(r["split"] == "tune" for r in rows):
            self.skipTest("no tune/test rows")
        for unit, here, rq3 in rs.preregistered_check(rows):
            self.assertEqual(here, rq3, unit)


if __name__ == "__main__":
    unittest.main()
