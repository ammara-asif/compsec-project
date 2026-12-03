# RQ1 - baseline at vendor defaults (plan.md 4.1)

Detection rate = TPR = TP/(TP+FN). FPR = FP/(FP+TN). Both over the full frozen
corpus; 95% Wilson intervals in brackets (from the seed-1 run: every seed replays
the same requests). Values are means over seeds; the Seeds column says how many
seeds ran and whether their verdict counts were identical. Each engine at its
default operating point; open-appsec reported for both models (preregistration.md).

## Pooled

| Engine | Config | Detection % [95% CI] | FPR % [95% CI] | Err % | n | Seeds |
|---|---|---|---|---|---|---|
| modsec | pl1-t5 | 89.63% [88.49,90.67] | 1.466% [1.230,1.747] | 0.00% | 11388 | 3 (identical) |
| coraza | pl1-t5 | 89.63% [88.49,90.67] | 0.966% [0.778,1.199] | 0.00% | 11388 | 3 (identical) |
| naxsi | t8 | 94.37% [93.48,95.14] | 35.467% [34.450,36.498] | 0.00% | 11388 | 3 (identical) |
| safeline | sqli-default_xss-default | 83.10% [81.72,84.40] | 0.131% [0.073,0.235] | 0.00% | 11388 | 3 (identical) |
| openappsec | basic-high | 98.18% [97.58,98.56] | 1.999% [1.713,2.313] | 0.00% | 11388 | 3 (det 98.13%–98.23%, FPR 1.991%–2.003%) |
| openappsec | advanced-high | 92.32% [91.33,93.23] | 0.632% [0.483,0.826] | 0.00% | 11388 | 3 (det 92.30%–92.33%, FPR 0.632%–0.632%) |

## By attack type (detection rate)

| Engine | Config | sqli | xss |
|---|---|---|---|
| modsec | pl1-t5 | 81.53% | 97.73% |
| coraza | pl1-t5 | 81.53% | 97.73% |
| naxsi | t8 | 89.40% | 99.33% |
| safeline | sqli-default_xss-default | 75.00% | 91.20% |
| openappsec | basic-high | 96.89% | 99.47% |
| openappsec | advanced-high | 86.84% | 97.80% |

## By benign source (FPR)

| Engine | Config | csic2010-benign | handauthored | nasa-benign |
|---|---|---|---|---|
| modsec | pl1-t5 | 0.020% | 18.041% | 1.733% |
| coraza | pl1-t5 | 0.020% | 17.784% | 0.367% |
| naxsi | t8 | 52.740% | 51.804% | 4.567% |
| safeline | sqli-default_xss-default | 0.000% | 2.835% | 0.000% |
| openappsec | basic-high | 0.240% | 38.316% | 0.233% |
| openappsec | advanced-high | 0.020% | 12.887% | 0.067% |
