# RQ3 - detection-vs-FPR curves (plan.md 5.4)

Every scored grid point, test split, all engines on one axis. Each engine's points
are joined in FPR order to show its achievable detection/FPR frontier. The frontier
that sits highest and leftmost is the more robust design; this subsumes the single
matched-1% comparison in matched_fpr.md. See fig_detection_vs_fpr.svg.

| Engine | Grid points scored | FPR range % | Detection range % |
|---|---|---|---|
| modsec | 32 | 0.00%-100.00% | 0.1%-100.0% |
| coraza | 32 | 0.00%-100.00% | 0.1%-100.0% |
| naxsi | 6 | 30.83%-70.36% | 90.1%-97.5% |
| safeline | 2 | 0.10%-0.12% | 83.1%-87.9% |
| openappsec (basic) | 3 | 0.83%-4.01% | 93.7%-98.9% |
| openappsec (advanced) | 3 | 0.64%-0.79% | 90.2%-93.0% |
