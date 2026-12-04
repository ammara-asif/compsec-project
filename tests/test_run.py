"""Unit tests for the replay core in scripts/run.py, using a fake sender (no Docker needed).

  python -m unittest discover tests
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import integrity  # noqa: E402
import run  # noqa: E402
from traffic_schema import Request  # noqa: E402
from wafbench_common import CANARY_ATTACK, CANARY_BENIGN, Result  # noqa: E402


def rec(i, cls="benign"):
    return Request(id=i, source="t", sources=["t"], cls=cls, attack_type="sqli" if cls == "attack" else "na",
                   method="GET", path=f"/p?{i}")


class FakeSender:
    """Blocks paths containing 'atk'; canary results follow a scripted list of overrides."""

    def __init__(self, canary_script=()):
        self.canary_script = list(canary_script)   # each item: (attack_verdict, benign_verdict) or None
        self.canary_calls = 0

    def __call__(self, port, method, path, body=None, headers=None):
        if (method, path) in (CANARY_ATTACK, CANARY_BENIGN):
            is_attack = (method, path) == CANARY_ATTACK
            if is_attack:
                self.canary_calls += 1
            idx = self.canary_calls - 1
            override = self.canary_script[idx] if idx < len(self.canary_script) else None
            v = (override[0] if is_attack else override[1]) if override else ("block" if is_attack else "allow")
            return Result(v, 403 if v == "block" else 200, 1.0, "fake")
        v = "block" if "atk" in path else "allow"
        return Result(v, 403 if v == "block" else 200, 1.0, "fake")


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.order = [rec(f"r{i}") for i in range(10)] + [rec("atk1", "attack")]
        self.rows = []

    def write(self, rows):
        self.rows += rows

    def test_clean_run(self):
        s = FakeSender()
        stats = run.replay(self.order, 1, "R", ("block", "allow"), self.write, sender=s, canary_every=4)
        self.assertEqual(stats, {"n_sent": 11, "errors": 0, "canary_failures": 0, "windows_rerun": 0,
                                 "fail_close_windows": 0})
        self.assertEqual(sum(r["id"].startswith("canary_") for r in self.rows), 2 * 3)   # 3 windows
        self.assertEqual({r["attempt"] for r in self.rows}, {1})

    def test_failed_canary_reruns_window(self):
        # second window's canary fails once (benign canary blocked = fail-close blip), then recovers
        s = FakeSender(canary_script=[None, ("block", "block")])
        stats = run.replay(self.order, 1, "R", ("block", "allow"), self.write, sender=s, canary_every=4,
                           await_fn=lambda: True)
        self.assertEqual(stats["canary_failures"], 1)
        self.assertEqual(stats["windows_rerun"], 1)
        self.assertEqual(stats["n_sent"], 11)
        w1 = [r for r in self.rows if r["window"] == 1 and not r["id"].startswith("canary_")]
        self.assertEqual(sorted({r["attempt"] for r in w1}), [1, 2])
        self.assertEqual(len(w1), 8)     # 4 records x 2 attempts, both kept in the raw log

    def test_abort_after_max_attempts(self):
        s = FakeSender(canary_script=[("allow", "allow")] * 10)   # attack canary passes = fail-open
        with self.assertRaises(run.RunAborted):
            run.replay(self.order, 1, "R", ("block", "allow"), self.write, sender=s, canary_every=4,
                       await_fn=lambda: True)

    def test_fail_close_response_reruns_window_even_if_canary_passes(self):
        # first attempt of window 0: one request answered by nginx's plain 403 (open-appsec
        # fail-close) while the canary pair still matches; the window must be re-run
        nginx403 = "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>"
        calls = {"n": 0}
        base = FakeSender()

        def sender(port, method, path, body=None, headers=None):
            if path == "/p?r1":
                calls["n"] += 1
                if calls["n"] == 1:
                    return Result("block", 403, 150.0, "403 from WAF", 548, nginx403)
            return base(port, method, path, body, headers)
        stats = run.replay(self.order, 1, "R", ("block", "allow"), self.write, sender=sender,
                           canary_every=4, await_fn=lambda: True, invalid_fn=run.oa_fail_close_row)
        self.assertEqual((stats["fail_close_windows"], stats["canary_failures"], stats["windows_rerun"]), (1, 0, 1))
        final = {r["id"]: r for r in self.rows if r["attempt"] == 2 and r["window"] == 0}
        self.assertEqual(final["r1"]["verdict"], "allow")       # the re-run attempt supersedes

    def test_real_block_page_is_not_fail_close(self):
        page = '<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">'
        self.assertFalse(run.oa_fail_close_row({"verdict": "block", "snippet": page}))
        self.assertFalse(run.oa_fail_close_row({"verdict": "allow", "snippet": ""}))

    def test_abort_if_engine_never_recovers(self):
        s = FakeSender(canary_script=[("allow", "allow")])
        with self.assertRaises(run.RunAborted):
            run.replay(self.order, 1, "R", ("block", "allow"), self.write, sender=s, canary_every=4,
                       await_fn=lambda: False)


class TestBaseline(unittest.TestCase):
    def test_baseline_needs_three_identical(self):
        s = FakeSender(canary_script=[("allow", "allow"), None, None, None])
        self.assertEqual(run.establish_baseline(1, s, sleep=lambda _: None), ("block", "allow"))

    def test_strict_point_baseline_can_block_benign(self):
        s = FakeSender(canary_script=[("block", "block")] * 5)
        self.assertEqual(run.establish_baseline(1, s, sleep=lambda _: None), ("block", "block"))

    def test_fail_close_never_forms_a_baseline(self):
        # open-appsec warming up: benign canary answered by nginx's plain 403 (fail-close) three
        # times; must not become the baseline. Afterwards real verdicts block/allow.
        nginx403 = "<head><title>403 Forbidden</title></head><center>nginx</center>"
        n = {"pairs": 0}

        def sender(port, method, path, body=None, headers=None):
            if (method, path) == CANARY_ATTACK:
                n["pairs"] += 1
                return Result("block", 403, 1.0, "403 from WAF", 274179, "<html><head><meta")
            if n["pairs"] <= 3:
                return Result("block", 403, 150.0, "403 from WAF", 548, nginx403)
            return Result("allow", 200, 1.0, "backend reached")
        got = run.establish_baseline(1, sender, sleep=lambda _: None, invalid=run.oa_fail_close_row)
        self.assertEqual(got, ("block", "allow"))
        self.assertGreaterEqual(n["pairs"], 6)

    def test_errors_never_form_a_baseline(self):
        s = FakeSender(canary_script=[("error", "allow")] * 50)
        with self.assertRaises(run.RunAborted):
            run.establish_baseline(1, s, tries=10, sleep=lambda _: None)


class TestOrderAndGates(unittest.TestCase):
    def test_same_seed_same_order(self):
        recs = [rec(f"r{i}") for i in range(100)]
        o1, h1 = run.shuffled(recs, 7)
        o2, h2 = run.shuffled(recs, 7)
        o3, h3 = run.shuffled(recs, 8)
        self.assertEqual([r.id for r in o1], [r.id for r in o2])
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_gate_refuses_manifest_when_prereg_unfrozen(self):
        good = mock.Mock(ok=True, exact=True, note="hash verified")
        with mock.patch.object(run, "is_manifest", return_value=True), \
             mock.patch.object(run, "check_manifest_hash", return_value=good), \
             mock.patch.object(run, "prereg_frozen", return_value=(False, "not frozen")):
            with self.assertRaises(run.GateError):
                run.gate(Path("x"), "modsec")
            self.assertEqual(run.gate(Path("x"), "backend"), ["hash verified"])   # dry run allowed

    def test_gate_refuses_hash_mismatch(self):
        bad = mock.Mock(ok=False, exact=False, note="HASH MISMATCH")
        with mock.patch.object(run, "is_manifest", return_value=True), \
             mock.patch.object(run, "check_manifest_hash", return_value=bad):
            with self.assertRaises(run.GateError):
                run.gate(Path("x"), "backend")

    def test_crlf_copy_accepted_with_warning_and_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            lf = b'{"a": 1}\n{"b": 2}\n'
            import hashlib
            sha = Path(d, "m.sha256")
            sha.write_text(hashlib.sha256(lf).hexdigest() + "  manifest.jsonl\n")
            m = Path(d, "m.jsonl")
            m.write_bytes(lf)
            self.assertTrue(integrity.check_manifest_hash(m, sha).exact)
            m.write_bytes(lf.replace(b"\n", b"\r\n"))
            hc = integrity.check_manifest_hash(m, sha)
            self.assertTrue(hc.ok)
            self.assertFalse(hc.exact)
            m.write_bytes(b'{"a": 2}\n{"b": 2}\n')
            self.assertFalse(integrity.check_manifest_hash(m, sha).ok)

    def test_stale_split_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "split.json")
            p.write_text('{"manifest_sha256": "aaaa", "tune": [], "test": []}')
            self.assertTrue(integrity.split_matches("aaaa", p)[0])
            self.assertFalse(integrity.split_matches("bbbb", p)[0])
            self.assertFalse(integrity.split_matches("aaaa", Path(d, "missing.json"))[0])

    def test_gate_refuses_stale_split_once_frozen(self):
        good = mock.Mock(ok=True, exact=True, note="hash verified", expected="abc")
        with mock.patch.object(run, "is_manifest", return_value=True), \
             mock.patch.object(run, "check_manifest_hash", return_value=good), \
             mock.patch.object(run, "prereg_frozen", return_value=(True, "frozen")), \
             mock.patch.object(run, "split_matches", return_value=(False, "stale")):
            with self.assertRaises(run.GateError):
                run.gate(Path("x"), "modsec")

    def test_prereg_frozen_detection(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "prereg.md")
            p.write_text("- Registered on: _<date / commit hash once frozen>_\n")
            self.assertFalse(integrity.prereg_frozen(p)[0])
            p.write_text("- Registered on: 2026-12-02, commit abc1234\n")
            self.assertTrue(integrity.prereg_frozen(p)[0])

    def test_load_traffic_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "t.jsonl")
            p.write_text('{"id": "a", "source": "s", "class": "attack", "attack_type": "na", '
                         '"method": "GET", "path": "/", "headers": {}, "body": null, "notes": ""}\n')
            with self.assertRaises(run.GateError):      # attack must not have attack_type na
                run.load_traffic(p)


if __name__ == "__main__":
    unittest.main()
