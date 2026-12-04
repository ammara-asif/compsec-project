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
| openappsec (basic) | basic-critical | 0.842% (0.771%) | 93.70% [92.77,94.51] | 88.67% | 98.73% | yes |
| openappsec (advanced) | advanced-medium | 0.842% (0.739%) | 92.97% [92.00,93.83] | 87.87% | 98.07% | yes |

**Reading it:** at the same false-alarm budget, the engine with the highest
detection is the more robust design at that cost. Per-class columns show where the
advantage comes from (SQLi is the harder class in RQ1).

