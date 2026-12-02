"""Unit tests for scripts/metrics.py and the scoring logic in scripts/score.py (stdlib unittest).

  python -m unittest discover tests
"""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from metrics import confusion, final_verdicts, rates, wilson  # noqa: E402
from score import score_run  # noqa: E402
from traffic_schema import Request  # noqa: E402


class TestWilson(unittest.TestCase):
    def test_reference_values(self):
        # Reference: Wilson 95% for 81/263 = [0.2553, 0.3662] (Newcombe 1998 style example)
        lo, hi = wilson(81, 263)
        self.assertAlmostEqual(lo, 0.2553, places=3)
        self.assertAlmostEqual(hi, 0.3662, places=3)

    def test_edges(self):
        lo, hi = wilson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.2775, places=3)
        lo, hi = wilson(10, 10)
        self.assertAlmostEqual(lo, 0.7225, places=3)
        self.assertEqual(hi, 1.0)
        self.assertTrue(all(math.isnan(x) for x in wilson(0, 0)))


class TestConfusion(unittest.TestCase):
    def test_known_matrix(self):
        pairs = ([("attack", "block")] * 8 + [("attack", "allow")] * 2 +
                 [("benign", "allow")] * 85 + [("benign", "block")] * 5)
        c = confusion(pairs)
        self.assertEqual((c.tp, c.fn, c.tn, c.fp, c.errors), (8, 2, 85, 5, 0))
        m = rates(c)
        self.assertAlmostEqual(m["tpr"], 0.8)
        self.assertAlmostEqual(m["fpr"], 5 / 90)
        self.assertAlmostEqual(m["fdr"], 5 / 13)
        self.assertAlmostEqual(m["precision"], 8 / 13)
        self.assertAlmostEqual(m["accuracy"], 93 / 100)

    def test_fpr_is_not_fdr_on_imbalanced_data(self):
        # The RQ1 point: the same run looks very different under FPR vs FDR when benign
        # traffic dominates. 1% FPR on 10,000 benign = 100 FP; with 100 attacks all caught,
        # FDR = 100/200 = 50%, and "accuracy" is 99% while catching nothing would give 99% too.
        c = confusion([("attack", "block")] * 100 + [("benign", "block")] * 100 + [("benign", "allow")] * 9900)
        m = rates(c)
        self.assertAlmostEqual(m["fpr"], 0.01)
        self.assertAlmostEqual(m["fdr"], 0.5)
        lazy = rates(confusion([("attack", "allow")] * 100 + [("benign", "allow")] * 10000))
        self.assertAlmostEqual(lazy["accuracy"], 10000 / 10100)
        self.assertEqual(lazy["tpr"], 0.0)

    def test_errors_excluded_and_errors_as_block(self):
        c = confusion([("attack", "block"), ("attack", "error"), ("benign", "allow"), ("benign", "error")])
        self.assertEqual((c.tp, c.fn, c.tn, c.fp, c.err_attack, c.err_benign), (1, 0, 1, 0, 1, 1))
        self.assertAlmostEqual(rates(c)["tpr"], 1.0)
        self.assertAlmostEqual(rates(c)["fpr"], 0.0)
        eb = rates(c, errors_as_block=True)
        self.assertAlmostEqual(eb["tpr"], 1.0)
        self.assertAlmostEqual(eb["fpr"], 0.5)

    def test_rejects_unknown_values(self):
        with self.assertRaises(ValueError):
            confusion([("attack", "maybe")])
        with self.assertRaises(ValueError):
            confusion([("other", "block")])


class TestFinalVerdicts(unittest.TestCase):
    def test_last_attempt_wins_and_canaries_skipped(self):
        rows = [
            {"id": "a1", "attempt": 1, "seq": 1, "verdict": "allow"},
            {"id": "canary_a", "attempt": 1, "seq": 2, "verdict": "allow"},
            {"id": "a1", "attempt": 2, "seq": 5, "verdict": "block"},
            {"id": "b1", "attempt": 1, "seq": 3, "verdict": "allow"},
        ]
        f = final_verdicts(rows)
        self.assertEqual(set(f), {"a1", "b1"})
        self.assertEqual(f["a1"]["verdict"], "block")


def req(i, cls, source, atype="na", body=None):
    return Request(id=i, source=source, sources=[source], cls=cls, attack_type=atype,
                   method="POST" if body else "GET", path="/x", body=body)


class TestScoreRun(unittest.TestCase):
    def setUp(self):
        self.labels = {r.id: r for r in [
            req("s1", "attack", "seclists-sqli", "sqli"), req("x1", "attack", "seclists-xss", "xss", body="q=1"),
            req("b1", "benign", "csic"), req("b2", "benign", "csic"),
            req("b3", "benign", "nasa"), req("b4", "benign", "nasa")]}
        self.meta = {"run_id": "r", "engine": "e", "config_slug": "c", "seed": 1, "status": "complete",
                     "traffic": "data/manifest.jsonl"}
        verdicts = {"s1": "block", "x1": "allow", "b1": "block", "b2": "allow", "b3": "allow", "b4": "allow"}
        self.rows = [{"id": i, "attempt": 1, "seq": n, "verdict": v} for n, (i, v) in enumerate(verdicts.items())]

    def get(self, out, split, scope, sl):
        return next(r for r in out if (r["split"], r["scope"], r["slice"]) == (split, scope, sl))

    def test_split_filters_benign_only(self):
        split_of = {"b1": "tune", "b3": "tune", "b2": "test", "b4": "test"}
        out = score_run(self.meta, self.rows, self.labels, split_of)
        tune, test = self.get(out, "tune", "pooled", "all"), self.get(out, "test", "pooled", "all")
        self.assertEqual((tune["tp"], tune["fn"]), (1, 1))     # attacks in every split
        self.assertEqual((test["tp"], test["fn"]), (1, 1))
        self.assertEqual((tune["fp"], tune["tn"]), (1, 1))     # b1 blocked, b3 allowed
        self.assertEqual((test["fp"], test["tn"]), (0, 2))

    def test_slices(self):
        out = score_run(self.meta, self.rows, self.labels, None)
        self.assertEqual({r["split"] for r in out}, {"all"})
        self.assertEqual(self.get(out, "all", "benign_source", "csic")["fp"], 1)
        self.assertEqual(self.get(out, "all", "attack_type", "xss")["fn"], 1)
        self.assertEqual(self.get(out, "all", "placement", "body")["fn"], 1)

    def test_unknown_id_rejected(self):
        with self.assertRaises(ValueError):
            score_run(self.meta, self.rows + [{"id": "zzz", "attempt": 1, "seq": 99, "verdict": "allow"}],
                      self.labels, None)


if __name__ == "__main__":
    unittest.main()
