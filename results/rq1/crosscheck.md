# Cross-machine reproducibility check

Reference: `crosscheck_teammate.csv` (the teammate's runs on a different laptop, frozen from
commit `c5c4ded`, full-corpus rows only). Ours: the same engine/config/seed on this
machine. Counts must match exactly for deterministic engines.

| Engine | Config | Seed | Slices compared | Identical | Differences |
|---|---|---|---|---|---|
| coraza | pl1-t5 | 1 | 8/8 | yes |  |
| coraza | pl2-t5 | 1 | 8/8 | yes |  |
| coraza | pl3-t5 | 1 | 8/8 | yes |  |
| coraza | pl4-t5 | 1 | 8/8 | yes |  |
| modsec | pl1-t5 | 1 | 8/8 | yes |  |
| modsec | pl2-t5 | 1 | 8/8 | yes |  |
| modsec | pl3-t5 | 1 | 8/8 | yes |  |
| modsec | pl4-t5 | 1 | 8/8 | yes |  |

**Result:** all compared slices identical.
