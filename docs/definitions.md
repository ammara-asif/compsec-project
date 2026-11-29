# Metric definitions (frozen)

**Status:** DRAFT, to be agreed by both team members and then frozen with a git commit.
After the freeze, changes go in the changelog at the bottom with a date and a reason.
Never edit silently.

## Units

One **request** is one labelled HTTP request from the frozen traffic files. Every request
has a ground-truth `class` of `attack` or `benign`. Each request is sent to one engine at
one operating point, which gives exactly one **verdict**.

## Verdicts

| Verdict | Operational definition |
|---|---|
| **block** | The WAF returns **HTTP 403**, **or** it resets or closes the connection before a response arrives, **and** the backend marker header `X-Backend-Reached: 1` is absent. |
| **allow** | The response carries `X-Backend-Reached: 1` and has status 200, so the request reached the dummy backend. |
| **error** | Anything else: a timeout, connection refused, a 5xx, or a non-403 WAF response such as 400, 406, 413, 418 or a redirect to a block page. Logged raw, **excluded from the confusion matrix** and **reported as a count per engine**. |

Notes:
- The harness tells the two verdicts apart by the backend marker, not by status code alone,
  so a WAF that rewrites status codes cannot be misclassified.
- Engines must be configured to return 403 on block. For example, open-appsec uses
  `response-code-only: 403` and NAXSI uses `DeniedUrl` → `return 403`. If an engine
  cannot do this, that is recorded in `operating_points.md`.
- A non-403 rejection such as a 400 from a protocol parser is **not** silently counted as a
  block. If error rates are non-trivial (>0.5% for any engine), we report results both
  ways: errors as blocks, and errors excluded.

## Confusion matrix

| | Engine blocked | Engine allowed |
|---|---|---|
| **Attack** | TP | FN |
| **Benign** | FP | TN |

## Metrics

| Metric | Formula | Note |
|---|---|---|
| Detection rate (recall, TPR) | TP / (TP + FN) | Headline robustness metric |
| **False Positive Rate (FPR)** | **FP / (FP + TN)** | **The honest false-alarm metric. Our operating points are matched on this one.** |
| False Discovery Rate (FDR) | FP / (FP + TP) | Depends on the class mix. Reported **only** in the RQ1 reconciliation to show how vendors' numbers diverge. |
| Precision | TP / (TP + FP) | = 1 − FDR. Depends on the class mix. Reconciliation only. |
| Accuracy | (TP + TN) / N | **Not a headline metric**, because it is meaningless on imbalanced sets. Reconciliation only. |

Rules:
1. Detection rate and FPR are always reported **separately**, never as a single combined score.
2. FPR is computed **per benign source** as well as pooled, and detection rate is computed
   **per attack type** (`sqli`, `xss`) as well as pooled.
3. Every rate is reported with its raw counts and a **95% Wilson score interval**.
4. "Matched FPR" (RQ3) means the operating point whose pooled benign FPR is closest to the
   pre-registered target (see `preregistration.md`). The achieved FPR is always reported.

## Changelog

| Date | Change | Reason |
|---|---|---|
| 2026-11-29 | Initial draft | Phase 0 |
