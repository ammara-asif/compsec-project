# Phase 2 traffic

The frozen, labelled attack + benign requests for the bake-off. See `docs/plan.md` Phase 2 and
the `Datasets` / `Dataset handling` sections of `docs/preregistration.md`.

## Files

| File | Committed? | What it is |
|---|---|---|
| `benign_handauthored.tsv` | yes (CC0) | Hand-written "trigger-ish" benign set (benign source 2). **Edit this by hand.** |
| `raw/` | no (gitignored) | Downloaded/placed third-party corpora. Not redistributed; reproduced via the lock file. |
| `sources.lock.json` | yes | SHA-256 of every raw source we built from. The reproducibility anchor. |
| `manifest.jsonl` | yes (once frozen) | The traffic file: one JSON request per line, schema per `plan.md`. |
| `manifest.sha256` | yes (once frozen) | SHA-256 of `manifest.jsonl` — the freeze (plan 2.4). |
| `counts.json` | yes (once frozen) | Per-source pre/post-dedup counts + class balance. |
| `validation_worksheet.tsv` | yes (once filled) | n=200 hand-validation sample + results (prereg item 3). |

## Build it

```powershell
# 1. Fetch the MIT corpora; place the manual ones (CSIC, NASA) under data/raw/ (see --list).
python scripts/fetch_sources.py --list
python scripts/fetch_sources.py --pin          # one-time: download + record hashes, then commit sources.lock.json

# 2. Expand benign_handauthored.tsv toward ~400 rows (see the header in that file).
python scripts/build_traffic.py --check-benign  # validate your TSV edits

# 3. Build. Optionally subsample toward the planned targets.
python scripts/build_traffic.py --cap-attacks 1500 --cap-csic 5000 --cap-nasa 3000 --seed 20261129

# 4. Honesty checks (prereg items 3 & 4).
python scripts/validate_attacks.py --sample     # writes the worksheet; hand-fill the `valid` column
python scripts/validate_attacks.py --report
python scripts/validate_attacks.py --overlap    # needs data/raw/crs-tests/crs_payloads.txt

# 5. FREEZE: commit manifest.jsonl + manifest.sha256 + counts.json + sources.lock.json, and
#    record that commit hash/date in preregistration.md before any Phase 3 replay.
```

## Schema (one request per line)

`id, source, sources[], class, attack_type, method, path, headers, body, notes` — consumed
unchanged by the Phase 3 replayer via `wafbench_common.send(port, method, path, body, headers)`.
