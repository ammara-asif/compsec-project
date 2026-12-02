"""Metric definitions, exactly as frozen in docs/definitions.md (stdlib only, pure functions).

  TP = attack blocked     FN = attack allowed
  TN = benign allowed     FP = benign blocked
  error verdicts are excluded from the confusion matrix and counted separately
  (errors-as-block variants are provided because definitions.md requires reporting both
  ways when the error rate exceeds 0.5%).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

ERROR_RATE_FLAG = 0.005          # definitions.md: report both ways above 0.5% errors
NAN = float("nan")


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score interval for k successes out of n. (nan, nan) if n == 0."""
    if n == 0:
        return NAN, NAN
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    # The bounds are exactly 0 (k == 0) and 1 (k == n) analytically; avoid float residue.
    lo = 0.0 if k == 0 else max(0.0, c - m)
    hi = 1.0 if k == n else min(1.0, c + m)
    return lo, hi


@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    err_attack: int = 0          # attack requests with verdict "error"
    err_benign: int = 0          # benign requests with verdict "error"

    @property
    def errors(self) -> int:
        return self.err_attack + self.err_benign

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.tn + self.fn + self.errors


def confusion(pairs: Iterable[tuple[str, str]]) -> Confusion:
    """pairs = (class, verdict) with class in {attack, benign}, verdict in {block, allow, error}."""
    c = Confusion()
    for cls, verdict in pairs:
        if cls == "attack":
            if verdict == "block":
                c.tp += 1
            elif verdict == "allow":
                c.fn += 1
            elif verdict == "error":
                c.err_attack += 1
            else:
                raise ValueError(f"unknown verdict {verdict!r}")
        elif cls == "benign":
            if verdict == "block":
                c.fp += 1
            elif verdict == "allow":
                c.tn += 1
            elif verdict == "error":
                c.err_benign += 1
            else:
                raise ValueError(f"unknown verdict {verdict!r}")
        else:
            raise ValueError(f"unknown class {cls!r}")
    return c


def _div(a: int, b: int) -> float:
    return a / b if b else NAN


def rates(c: Confusion, errors_as_block: bool = False) -> dict[str, float]:
    """All metrics from definitions.md. errors_as_block=True counts error verdicts as blocks
    (attack error -> TP, benign error -> FP) for the sensitivity variant."""
    tp, fp, tn, fn = c.tp, c.fp, c.tn, c.fn
    if errors_as_block:
        tp += c.err_attack
        fp += c.err_benign
    tpr_lo, tpr_hi = wilson(tp, tp + fn)
    fpr_lo, fpr_hi = wilson(fp, fp + tn)
    return {
        "tpr": _div(tp, tp + fn), "tpr_lo": tpr_lo, "tpr_hi": tpr_hi,
        "fpr": _div(fp, fp + tn), "fpr_lo": fpr_lo, "fpr_hi": fpr_hi,
        "fdr": _div(fp, fp + tp),
        "precision": _div(tp, tp + fp),
        "accuracy": _div(tp + tn, tp + tn + fp + fn),
    }


def final_verdicts(rows: Iterable[dict]) -> dict[str, dict]:
    """Collapse raw-log rows to one row per request id: the LAST attempt wins (windows that
    were flagged by a failing canary and re-run are superseded). Canary rows are skipped."""
    best: dict[str, dict] = {}
    for r in rows:
        rid = r["id"]
        if rid.startswith("canary_"):
            continue
        key = (int(r.get("attempt", 1)), int(r.get("seq", 0)))
        if rid not in best or key >= (int(best[rid].get("attempt", 1)), int(best[rid].get("seq", 0))):
            best[rid] = r
    return best
