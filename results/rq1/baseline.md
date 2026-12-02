# RQ1 - baseline at vendor defaults (plan.md 4.1)

Detection rate = TPR = TP/(TP+FN). FPR = FP/(FP+TN). Both over the full frozen
corpus; 95% Wilson intervals in brackets (from the seed-1 run: every seed replays
the same requests). Values are means over seeds; the Seeds column says how many
seeds ran and whether their verdict counts were identical. Each engine at its
default operating point; open-appsec reported for both models (preregistration.md).

## Pooled

| Engine | Config | Detection % [95% CI] | FPR % [95% CI] | Err % | n | Seeds |
|---|---|---|---|---|---|---|
| modsec | pl1-t5 | 89.63% [88.49,90.67] | 1.466% [1.230,1.747] | 0.00% | 11388 | 1 |
| coraza | pl1-t5 | 89.63% [88.49,90.67] | 0.966% [0.778,1.199] | 0.00% | 11388 | 1 |
| naxsi | t8 | _no run_ | | | | |
| safeline | sqli-default_xss-default | _no run_ | | | | |
| openappsec | basic-high | _no run_ | | | | |
| openappsec | advanced-high | _no run_ | | | | |

## By attack type (detection rate)

| Engine | Config | sqli | xss |
|---|---|---|---|
| modsec | pl1-t5 | 81.53% | 97.73% |
| coraza | pl1-t5 | 81.53% | 97.73% |

## By benign source (FPR)

| Engine | Config | csic2010-benign | handauthored | nasa-benign |
|---|---|---|---|---|
| modsec | pl1-t5 | 0.020% | 18.041% | 1.733% |
| coraza | pl1-t5 | 0.020% | 17.784% | 0.367% |
