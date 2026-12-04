# CRS Host-header sensitivity (diagnostic, not pre-registered)

Full frozen manifest replayed with `Host: wafbench.example` instead of the numeric `127.0.0.1`
(which makes CRS rule 920350 add 3 anomaly points to every request). `ref` = the
pre-registered numeric-Host result (results/metrics.csv, seed 1). Pooled, per split.

| Engine | Config | Host | Split | Detection (ref) | FPR (ref) | ΔTP | ΔFP |
|---|---|---|---|---|---|---|---|
| modsec | pl1-t5 | wafbench.example | all | 89.63% (89.63%) | 1.47% (1.47%) | +0 | +0 |
| modsec | pl1-t5 | wafbench.example | test | 89.63% (89.63%) | 1.34% (1.34%) | +0 | +0 |
| modsec | pl1-t5 | wafbench.example | tune | 89.63% (89.63%) | 1.60% (1.60%) | +0 | +0 |
| modsec | pl1-t7 | wafbench.example | all | 74.70% (89.63%) | 0.37% (1.47%) | -448 | -92 |
| modsec | pl1-t7 | wafbench.example | test | 74.70% (89.63%) | 0.33% (1.34%) | -448 | -42 |
| modsec | pl1-t7 | wafbench.example | tune | 74.70% (89.63%) | 0.41% (1.60%) | -448 | -50 |
| modsec | pl1-t10 | wafbench.example | all | 74.70% (74.70%) | 0.37% (0.37%) | +0 | +0 |
| modsec | pl1-t10 | wafbench.example | test | 74.70% (74.70%) | 0.33% (0.33%) | +0 | +0 |
| modsec | pl1-t10 | wafbench.example | tune | 74.70% (74.70%) | 0.41% (0.41%) | +0 | +0 |
| modsec | pl2-t15 | wafbench.example | all | 90.10% (90.40%) | 1.90% (1.93%) | -9 | -3 |
| modsec | pl2-t15 | wafbench.example | test | 90.10% (90.40%) | 1.81% (1.86%) | -9 | -2 |
| modsec | pl2-t15 | wafbench.example | tune | 90.10% (90.40%) | 1.98% (2.00%) | -9 | -1 |
| modsec | pl2-t20 | wafbench.example | all | 83.43% (84.93%) | 0.50% (0.56%) | -45 | -5 |
| modsec | pl2-t20 | wafbench.example | test | 83.43% (84.93%) | 0.41% (0.48%) | -45 | -3 |
| modsec | pl2-t20 | wafbench.example | tune | 83.43% (84.93%) | 0.60% (0.64%) | -45 | -2 |
| modsec | pl3-t30 | wafbench.example | all | 77.10% (79.90%) | 0.54% (0.64%) | -84 | -9 |
| modsec | pl3-t30 | wafbench.example | test | 77.10% (79.90%) | 0.45% (0.52%) | -84 | -3 |
| modsec | pl3-t30 | wafbench.example | tune | 77.10% (79.90%) | 0.62% (0.76%) | -84 | -6 |
| modsec | pl2-t20 | 127.0.0.1 (control) | all | 84.93% (84.93%) | 0.56% (0.56%) | +0 | +0 |
| modsec | pl2-t20 | 127.0.0.1 (control) | test | 84.93% (84.93%) | 0.48% (0.48%) | +0 | +0 |
| modsec | pl2-t20 | 127.0.0.1 (control) | tune | 84.93% (84.93%) | 0.64% (0.64%) | +0 | +0 |
| coraza | pl1-t5 | wafbench.example | all | 89.63% (89.63%) | 0.97% (0.97%) | +0 | +0 |
| coraza | pl1-t5 | wafbench.example | test | 89.63% (89.63%) | 0.93% (0.93%) | +0 | +0 |
| coraza | pl1-t5 | wafbench.example | tune | 89.63% (89.63%) | 1.00% (1.00%) | +0 | +0 |
| coraza | pl1-t7 | wafbench.example | all | 74.67% (89.63%) | 0.37% (0.97%) | -449 | -50 |
| coraza | pl1-t7 | wafbench.example | test | 74.67% (89.63%) | 0.33% (0.93%) | -449 | -25 |
| coraza | pl1-t7 | wafbench.example | tune | 74.67% (89.63%) | 0.41% (1.00%) | -449 | -25 |
| coraza | pl1-t10 | wafbench.example | all | 74.67% (74.67%) | 0.37% (0.37%) | +0 | +0 |
| coraza | pl1-t10 | wafbench.example | test | 74.67% (74.67%) | 0.33% (0.33%) | +0 | +0 |
| coraza | pl1-t10 | wafbench.example | tune | 74.67% (74.67%) | 0.41% (0.41%) | +0 | +0 |
| coraza | pl2-t15 | wafbench.example | all | 90.10% (90.40%) | 1.91% (1.94%) | -9 | -3 |
| coraza | pl2-t15 | wafbench.example | test | 90.10% (90.40%) | 1.84% (1.88%) | -9 | -2 |
| coraza | pl2-t15 | wafbench.example | tune | 90.10% (90.40%) | 1.98% (2.00%) | -9 | -1 |
| coraza | pl2-t20 | wafbench.example | all | 83.40% (84.93%) | 0.50% (0.56%) | -46 | -5 |
| coraza | pl2-t20 | wafbench.example | test | 83.40% (84.93%) | 0.41% (0.48%) | -46 | -3 |
| coraza | pl2-t20 | wafbench.example | tune | 83.40% (84.93%) | 0.60% (0.64%) | -46 | -2 |
| coraza | pl3-t30 | wafbench.example | all | 77.10% (79.83%) | 0.54% (0.64%) | -82 | -9 |
| coraza | pl3-t30 | wafbench.example | test | 77.10% (79.83%) | 0.45% (0.52%) | -82 | -3 |
| coraza | pl3-t30 | wafbench.example | tune | 77.10% (79.83%) | 0.62% (0.76%) | -82 | -6 |
