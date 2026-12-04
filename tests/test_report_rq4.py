"""Tests for the RQ4 ModSecurity-vs-Coraza report (scripts/report_rq4.py).

  python -m unittest discover tests
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import report_rq4 as r4  # noqa: E402


def rec(path):
    return SimpleNamespace(path=path)


class TestCause(unittest.TestCase):
    def test_raw_fragment(self):
        self.assertEqual(r4.cause(rec("/shuttle/countdown/count.html#T-01M00S")), "fragment")

    def test_encoded_fragment_is_not_raw(self):
        self.assertEqual(r4.cause(rec("/a.html%23x")), "other")


class TestDisagreements(unittest.TestCase):
    def test_only_differing_ids(self):
        vm = {"a": "block", "b": "allow", "c": "block"}
        vc = {"a": "block", "b": "block", "c": "error"}
        self.assertEqual(r4.disagreements(vm, vc), {"b": ("allow", "block"), "c": ("block", "error")})

    def test_missing_on_one_side_counts(self):
        self.assertEqual(r4.disagreements({"a": "allow"}, {}), {"a": ("allow", None)})


def mrow(engine, cfg, scope, sl, tp=0, fp=0, seed="1", split="all"):
    return {"engine": engine, "config": cfg, "scope": scope, "slice": sl, "tp": str(tp),
            "fp": str(fp), "seed": seed, "split": split}


class TestGridDiff(unittest.TestCase):
    def test_seed1_split_all_only(self):
        rows = [mrow("modsec", "pl1-t5", "pooled", "all", tp=10),
                mrow("coraza", "pl1-t5", "pooled", "all", tp=9),
                mrow("coraza", "pl1-t5", "pooled", "all", tp=99, seed="2"),       # ignored
                mrow("coraza", "pl1-t5", "pooled", "all", tp=77, split="test"),   # ignored
                mrow("modsec", "pl1-t5", "benign_source", "nasa-benign", fp=41),
                mrow("coraza", "pl1-t5", "benign_source", "nasa-benign", fp=0)]
        g = next(x for x in r4.grid_diff(rows) if x["config"] == "pl1-t5")
        self.assertEqual((g["tp_modsec"], g["tp_coraza"]), (10, 9))
        self.assertEqual((g["fp_nasa-benign_modsec"], g["fp_nasa-benign_coraza"]), (41, 0))
        self.assertIsNone(g["fp_handauthored_modsec"])


if __name__ == "__main__":
    unittest.main()
