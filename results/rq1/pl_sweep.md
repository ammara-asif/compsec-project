# RQ1 - CRS paranoia-level sweep (plan.md 4.3)

ModSecurity and Coraza run the same CRS; here each is swept PL1->PL4 at the default
anomaly threshold. Higher PL = stricter = more detection and more false positives.
This trade-off is what RQ3 then matches across all engines.

| Engine | PL | Detection % | FPR % | n |
|---|---|---|---|---|
| modsec | 1 | 89.63% | 1.466% | 11388 |
| modsec | 2 | 97.63% | 12.196% | 11388 |
| modsec | 3 | 99.47% | 46.519% | 11388 |
| modsec | 4 | 99.97% | 60.491% | 11388 |
| coraza | 1 | 89.63% | 0.966% | 11388 |
| coraza | 2 | 97.63% | 11.695% | 11388 |
| coraza | 3 | 99.47% | 46.018% | 11388 |
| coraza | 4 | 99.97% | 60.002% | 11388 |
