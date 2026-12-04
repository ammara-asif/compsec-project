# RQ3 - paired tests at the selected points

## Paired comparison: McNemar + Holm (Analysis rule 3)

Per-request verdicts of the seed-1 run at each selected point, test split. For each
pair, b = requests only the first engine got right, c = only the second; exact
two-sided McNemar, Holm-corrected across all pairs within each family. Requests where
either engine returned an error are dropped from that pair.

Runs used:

- modsec (pl3-t30): `20261204T181136_modsec_pl3-t30_s1`
- coraza (pl1-t5): `20261202T215514_coraza_pl1-t5_s1` (reported run `20261203T195704_coraza_pl1-t5_s1` not local)
- naxsi (t32): `20261204T181636_naxsi_t32_s1`
- safeline (sqli-strict_xss-strict): `20261204T182000_safeline_sqli-strict_xss-strict_s1`
- openappsec (basic) (basic-critical): `20261204T184153_openappsec_basic-critical_s1`
- openappsec (advanced) (advanced-medium): `20261204T183753_openappsec_advanced-medium_s1`

### Attacks (detection)

| A | B | n | only A right (b) | only B right (c) | p | p (Holm) |
|---|---|---|---|---|---|---|
| modsec | coraza | 3000 | 42 | 334 | 1.4e-57 | 1.7e-56 * |
| modsec | naxsi | 3000 | 38 | 345 | 4.7e-63 | 6.2e-62 * |
| modsec | safeline | 3000 | 146 | 385 | 7.5e-26 | 8.2e-25 * |
| modsec | openappsec (basic) | 3000 | 4 | 420 | 6.2e-119 | 9.3e-118 * |
| modsec | openappsec (advanced) | 3000 | 22 | 414 | 7.2e-95 | 1e-93 * |
| coraza | naxsi | 3000 | 45 | 60 | 0.17 | 0.17 |
| coraza | safeline | 3000 | 189 | 136 | 0.0039 | 0.012 * |
| coraza | openappsec (basic) | 3000 | 25 | 149 | 1.1e-22 | 1.1e-21 * |
| coraza | openappsec (advanced) | 3000 | 56 | 156 | 4.2e-12 | 2.5e-11 * |
| naxsi | safeline | 3000 | 198 | 130 | 0.00021 | 0.00082 * |
| naxsi | openappsec (basic) | 3000 | 27 | 136 | 1.1e-18 | 7.5e-18 * |
| naxsi | openappsec (advanced) | 3000 | 59 | 144 | 2.2e-09 | 1.1e-08 * |
| safeline | openappsec (basic) | 3000 | 82 | 259 | 1.6e-22 | 1.5e-21 * |
| safeline | openappsec (advanced) | 3000 | 74 | 227 | 3.1e-19 | 2.5e-18 * |
| openappsec (basic) | openappsec (advanced) | 3000 | 58 | 34 | 0.016 | 0.032 * |

### Test-split benign (false positives)

| A | B | n | only A right (b) | only B right (c) | p | p (Holm) |
|---|---|---|---|---|---|---|
| modsec | coraza | 4194 | 36 | 19 | 0.03 | 0.18 |
| modsec | naxsi | 4194 | 1272 | 1 | <1e-300 | <1e-300 * |
| modsec | safeline | 4194 | 3 | 20 | 0.00049 | 0.0034 * |
| modsec | openappsec (basic) | 4194 | 30 | 17 | 0.079 | 0.39 |
| modsec | openappsec (advanced) | 4194 | 28 | 17 | 0.14 | 0.54 |
| coraza | naxsi | 4194 | 1277 | 23 | <1e-300 | <1e-300 * |
| coraza | safeline | 4194 | 1 | 35 | 1.1e-09 | 1.1e-08 * |
| coraza | openappsec (basic) | 4194 | 14 | 18 | 0.6 | 1 |
| coraza | openappsec (advanced) | 4194 | 14 | 20 | 0.39 | 1 |
| naxsi | safeline | 4194 | 3 | 1291 | <1e-300 | <1e-300 * |
| naxsi | openappsec (basic) | 4194 | 19 | 1277 | <1e-300 | <1e-300 * |
| naxsi | openappsec (advanced) | 4194 | 16 | 1276 | <1e-300 | <1e-300 * |
| safeline | openappsec (basic) | 4194 | 31 | 1 | 1.5e-08 | 1.4e-07 * |
| safeline | openappsec (advanced) | 4194 | 29 | 1 | 5.8e-08 | 4.6e-07 * |
| openappsec (basic) | openappsec (advanced) | 4194 | 7 | 9 | 0.8 | 1 |

`*` = significant at 0.05 after Holm. open-appsec is not perfectly deterministic per
request (0.2% of verdicts flip between seeds, docs/phase4_rq1.md), so its pairs use
the seed-1 run as planned and pairs with tiny b/c should be read against that floor.

