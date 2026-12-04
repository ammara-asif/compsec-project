# RQ3 - detection at a matched false-positive budget (plan.md 5.3)

Target pooled benign FPR = **1.0%**. For each engine the operating point is chosen
on the **tune** split (FPR nearest the target); detection and the achieved FPR below
are from the held-out **test** split (preregistration.md Procedure §4). Detection =
TPR = TP/(TP+FN); 95% Wilson intervals from the seed-1 run. An engine whose nearest
feasible FPR is more than 0.5pp from 1.0% is flagged and compared at that nearest
point (Analysis rule 2) - itself a reportable finding.

| Engine | Selected point | FPR test % (tune) | Detection test % [95% CI] | SQLi % | XSS % | Hit ~target? |
|---|---|---|---|---|---|---|
| modsec | pl3-t30 | 0.525% (0.763%) | 79.90% [78.43,81.30] | 73.20% | 86.60% | yes |
| coraza | pl1-t5 | 0.930% (1.001%) | 89.63% [88.49,90.67] | 81.53% | 97.73% | yes |
| naxsi | t32 | 30.830% (32.284%) | 90.13% [89.01,91.15] | 81.73% | 98.53% | **no** (nearest 32.28% on tune) |
| safeline | sqli-strict_xss-strict | 0.119% (0.191%) | 87.87% [86.65,88.99] | 83.20% | 92.53% | **no** (nearest 0.19% on tune) |
| openappsec (basic) | basic-critical | 0.835% (0.771%) | 93.72% [92.84,94.58] | 88.67% | 98.78% | yes |
| openappsec (advanced) | advanced-medium | 0.787% (0.644%) | 92.97% [92.00,93.83] | 87.87% | 98.07% | yes |

**Reading it:** at the same false-alarm budget, the engine with the highest
detection is the more robust design at that cost. Per-class columns show where the
advantage comes from (SQLi is the harder class in RQ1).

## Where the false positives come from (selected points, test split)

The pooled FPR weights each benign source by its size. The hand-authored
"trigger-ish" set is small (194 test requests) but holds most false positives, so it
largely decides who lands near the target.

| Engine | Selected point | csic2010-benign | handauthored | nasa-benign | FP total |
|---|---|---|---|---|---|
| modsec | pl3-t30 | 0.60% (15/2500) | 3.61% (7/194) | 0.00% (0/1500) | 22 |
| coraza | pl1-t5 | 0.00% (0/2500) | 17.01% (33/194) | 0.40% (6/1500) | 39 |
| naxsi | t32 | 47.52% (1188/2500) | 17.53% (34/194) | 4.73% (71/1500) | 1293 |
| safeline | sqli-strict_xss-strict | 0.00% (0/2500) | 2.58% (5/194) | 0.00% (0/1500) | 5 |
| openappsec (basic) | basic-critical | 0.00% (0/2500) | 16.49% (32/194) | 0.20% (3/1500) | 35 |
| openappsec (advanced) | advanced-medium | 0.00% (0/2500) | 15.98% (31/194) | 0.13% (2/1500) | 33 |

## Post-hoc: best grid point within ±0.5pp of the target (not pre-registered)

The pre-registered rule above picks the point with FPR *nearest* the target, using
benign data only. On a coarse grid that can be a *dominated* point (another point in
the same FPR band detects more). This table shows, per engine, the highest-detection
point whose tune FPR is within ±0.5pp of the target. It chooses using attack labels,
and attacks are not split, so read it as an optimistic upper bound, not the result.

| Engine | Pre-registered pick | Best in band | FPR test % (tune) | Detection test % | Gain (pp) |
|---|---|---|---|---|---|
| modsec | pl3-t30 | pl2-t20 | 0.477% (0.644%) | 84.93% | +5.0 |
| coraza | pl1-t5 | pl1-t5 (same) | 0.930% (1.001%) | 89.63% | +0.0 |
| naxsi | t32 | _no point in band_ | | | |
| safeline | sqli-strict_xss-strict | _no point in band_ | | | |
| openappsec (basic) | basic-critical | basic-critical (same) | 0.835% (0.771%) | 93.72% | +0.0 |
| openappsec (advanced) | advanced-medium | advanced-medium (same) | 0.787% (0.644%) | 92.97% | +0.0 |

