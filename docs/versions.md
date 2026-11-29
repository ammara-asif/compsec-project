# Pinned versions

Every engine runs from an exact image tag. "ModSecurity" means nothing without the CRS version
and paranoia level, so all of them are recorded here. The image **digest** column is filled in by
`docker image inspect` once Phase 0 passes. Digests are the true pin, because tags can be re-pushed.

| Engine | Paradigm | Image / build | Rule set | Default operating point | Port |
|---|---|---|---|---|---|
| Backend | — | `nginx:1.30.8-alpine` | — | static `200 BACKEND_OK` | internal |
| ModSecurity v3 + CRS | Rules (anomaly scoring) | `owasp/modsecurity-crs:4.25.2-nginx-202611280911-lts` | OWASP CRS **4.25.2 (LTS)** | PL1, blocking PL1, inbound threshold 5 | 8001 |
| Coraza + CRS | Rules (anomaly scoring, Go engine) | `ghcr.io/coreruleset/coraza-crs:4.25.2-caddy-alpine-202611131211` | OWASP CRS **4.25.2 (LTS)**, same as ModSecurity | PL1, blocking PL1, inbound threshold 5 | 8002 |
| NAXSI | Rules (allow-list / score) | local build `wafbench/naxsi:1.7-bookworm` (wargio/naxsi **1.7** upstream prebuilt module for Debian bookworm, on bookworm `nginx-light` **1.22.1**) | `naxsi_core.rules` + `blocking/*.rules` from release 1.7; libinjection SQL/XSS on | all score thresholds at upstream doc defaults (8; UPLOAD/TRAVERSAL 5) | 8003 |
| SafeLine CE | Semantic analysis | `chaitin/safeline-*-g:9.4.7`, postgres `chaitin/safeline-postgres:15.18` | built-in | default site protection mode (to be recorded from the UI) | 8004 |
| open-appsec | ML (contextual) | `ghcr.io/openappsec/agent-unified:1.1.37` | built-in model, standalone | `minimum-confidence: high`, prevent mode | 8005 |

Why CRS 4.25.2 LTS: it is the newest CRS release published for **both** ModSecurity and
Coraza images, so the two CRS engines run byte-identical rules and any disagreement between
them comes from the engine. (ModSecurity images already ship 4.31.0, but Coraza only ships 4.30.0.)

## Image digests

Fill these in at the Phase 0 sign-off:

```
docker image inspect --format '{{.RepoTags}} {{index .RepoDigests 0}}' <image>
```

Recorded 2026-11-29:

| Image | Digest |
|---|---|
| `nginx:1.30.8-alpine` | `sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3` |
| `owasp/modsecurity-crs:4.25.2-nginx-202611280911-lts` | `sha256:5e638b5b9b2beeacbaea07001d92b21c4559914599f31321cd2a4153b2c5d084` |
| `ghcr.io/coreruleset/coraza-crs:4.25.2-caddy-alpine-202611131211` | `sha256:3403c5ae09265fb0cf24ac33d5f5f5abfee8ad19c55e3f7b6c14664929509761` |
| `ghcr.io/openappsec/agent-unified:1.1.37` | `sha256:5a084ac298a7e6127d7baa88a0dda4cdbaeda01a35252026141ac49ae34258bc` |
| `chaitin/safeline-tengine-g:9.4.7` | `sha256:7f2377d790494e201b3887e9117da5ab27cc2110857510460a7e5f216b5ca04a` |
| `chaitin/safeline-detector-g:9.4.7` | `sha256:46c0f8df28661326bd10c426ca193c9c848fe763e90c7a606c14dfa81464ac50` |
| `chaitin/safeline-mgt-g:9.4.7` | `sha256:bc423fea6ee17720cab1cb4b8ea4dd757a0b55a7270c777c324ab9d5bb654829` |
| `chaitin/safeline-postgres:15.18` | `sha256:1f71da8c863b7f9bd17b081e8131a4b248144ff8c211753e088d86a1ffb11b79` |
| `debian:bookworm-slim` (NAXSI base) | `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` |
| `wafbench/naxsi:1.7-bookworm` (local build, image ID) | `sha256:6380c5804bb0f7153aa4aba25d4b59d4470602f297666cda6798325f1f9e9b60` |

open-appsec ML models. Both are reported as separate configurations:

| Config | Agent reports | File | SHA-256 |
|---|---|---|---|
| `openappsec-basic` | `Simple model V1.0` | bundled in image | (part of image digest above) |
| `openappsec-adv` | `Advanced model V2.0` | `waap.data` (dated 2024-12-01, downloaded 2026-11-29 from my.openappsec.io) | `9c6cb00f46c126f8ec37ce0d46dfff463401ae92c1a44dc872516126aae4d578` |

The Advanced model is under the *Check Point Machine Learning Model License v2*. It is **not
committed or redistributed** (git-ignored); others must download it themselves and verify the
hash above. Also note in the Limitations section that the newest available model file is about 2 years old.

SafeLine default (RQ1): every semantic module = **Balance Mode** (global policy "default").

## Host

- Docker Desktop 29.8.1 (Compose v5.5.1), WSL2 backend, Windows 11, x86_64, 12 vCPU
- Python 3.11.9
