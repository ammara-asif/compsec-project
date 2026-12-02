"""Tests for the Phase 4 driver (scripts/phase4.py) and RQ1 report (scripts/report_rq1.py).

  python -m unittest discover tests
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import phase4  # noqa: E402
import report_rq1  # noqa: E402
import wafctl  # noqa: E402

DEFAULT_SETTINGS = {"modsec": {"pl=1", "threshold=5"}, "coraza": {"pl=1", "threshold=5"},
                    "naxsi": {"threshold=8"}, "safeline": {"all=default"}}


class TestMatrix(unittest.TestCase):
    def test_full_matrix_size_and_explicit_settings(self):
        jobs = phase4.build_matrix(set(phase4.ALL_ENGINES), [1, 2, 3], pl_sweep=True)
        self.assertEqual(len(jobs), 36)
        for j in jobs:
            self.assertTrue(j.assignments, f"{j.engine} job without explicit settings")
            # every knob the engine has (except open-appsec's model being optional) is pinned
            knobs = {a.split("=")[0] for a in j.assignments}
            if j.engine in ("modsec", "coraza"):
                self.assertEqual(knobs, {"pl", "threshold"})
            if j.engine == "openappsec":
                self.assertEqual(knobs, {"model", "confidence"})

    def test_settings_are_valid_wafctl_knobs(self):
        for j in phase4.build_matrix(set(phase4.ALL_ENGINES), [1], pl_sweep=True):
            for a in j.assignments:
                k, v = a.split("=")
                self.assertIn(k, wafctl.KNOBS[j.engine])
                wafctl.KNOBS[j.engine][k][1](v)          # validator raises if invalid

    def test_baseline_labels_match_settings_in_every_seed(self):
        # seed order must not matter: a "baseline" job always carries the default settings
        for j in phase4.build_matrix(set(phase4.ALL_ENGINES), [3, 1, 2], pl_sweep=True):
            if "baseline" in j.label and j.engine in DEFAULT_SETTINGS:
                self.assertEqual(set(j.assignments), DEFAULT_SETTINGS[j.engine], j.label)
            if "PL sweep" in j.label:
                self.assertIn("threshold=5", j.assignments)

    def test_config_major_order(self):
        jobs = phase4.build_matrix({"modsec"}, [1, 2, 3], pl_sweep=False)
        self.assertEqual([j.seed for j in jobs], [1, 2, 3])


def mrow(run_id, engine="modsec", config="pl1-t5", seed="1", scope="pooled", sl="all",
         tp=8, fp=1, tn=9, fn=2, errors=0, split="all"):
    tpr, fpr = tp / (tp + fn), fp / (fp + tn)
    return {"run_id": run_id, "engine": engine, "config": config, "seed": seed, "split": split,
            "scope": scope, "slice": sl, "n": str(tp + fp + tn + fn + errors), "tp": str(tp),
            "fp": str(fp), "tn": str(tn), "fn": str(fn), "errors": str(errors),
            "err_rate": "0", "flag_high_error": "0", "tpr": str(tpr), "tpr_lo": "0.5",
            "tpr_hi": "0.9", "fpr": str(fpr), "fpr_lo": "0.01", "fpr_hi": "0.4", "fdr": "0.1",
            "precision": "0.9", "accuracy": "0.85", "traffic": "data/manifest.jsonl"}


class TestReportAggregation(unittest.TestCase):
    def test_dedupe_keeps_latest_same_seed_run(self):
        rows = [mrow("20261202T100000_modsec_pl1-t5_s1", tp=1), mrow("20261203T100000_modsec_pl1-t5_s1", tp=8),
                mrow("20261203T110000_modsec_pl1-t5_s2", seed="2")]
        kept = {r["run_id"] for r in report_rq1.dedupe_latest(rows)}
        self.assertEqual(kept, {"20261203T100000_modsec_pl1-t5_s1", "20261203T110000_modsec_pl1-t5_s2"})

    def test_counts_and_ci_from_seed1_mean_of_rates(self):
        rows = [mrow("b", seed="2", tp=6, fn=4), mrow("a", seed="1", tp=8, fn=2)]
        m = report_rq1.agg_seeds(rows)
        self.assertEqual((m["tp"], m["fn"]), ("8", "2"))          # seed-1 counts
        self.assertAlmostEqual(m["tpr"], 0.7)                     # mean of 0.8 and 0.6
        self.assertEqual(m["tpr_range"], (0.6, 0.8))
        self.assertFalse(m["identical"])
        self.assertEqual(m["tpr_lo"], 0.5)                        # seed-1 CI, not averaged

    def test_identical_flag(self):
        m = report_rq1.agg_seeds([mrow("a", seed="1"), mrow("b", seed="2"), mrow("c", seed="3")])
        self.assertTrue(m["identical"])
        self.assertEqual(report_rq1.seeds_note(m), "3 (identical)")


class TestCrosscheck(unittest.TestCase):
    def test_match_and_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            ref = Path(d, "ref.csv")
            ref.write_text("run_id,engine,config,seed,scope,slice,n,tp,fp,tn,fn,errors\n"
                           "x,modsec,pl1-t5,1,pooled,all,20,8,1,9,2,0\n"
                           "x,coraza,pl1-t5,1,pooled,all,20,8,1,9,2,0\n"
                           "x,naxsi,t8,1,pooled,all,20,8,1,9,2,0\n")
            ours = [mrow("r1"), mrow("r2", engine="coraza", fp=2, tn=8)]
            out = report_rq1.crosscheck(ours, ref)
            self.assertIn("| modsec | pl1-t5 | 1 | 1/1 | yes |", out)
            self.assertIn("| coraza | pl1-t5 | 1 | 1/1 | **NO** |", out)
            self.assertIn("fp 1→2", out)
            self.assertIn("_not run here yet_", out)                 # naxsi absent on our side
            self.assertIn("1 slice(s) differ", out)


if __name__ == "__main__":
    unittest.main()
