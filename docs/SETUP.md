# Local setup (Phase 0): get all 5 WAFs running

This walks you from a fresh machine to **all five WAFs passing the smoke test**. Every step
here was done on Windows 11 + Docker Desktop and works. Budget about **45–90 minutes**, most of
it image downloads. Work through the steps in order, and check each step's ✅ before moving on.
If something fails, look up the error in [Troubleshooting](#troubleshooting) at the bottom.

**You are done when** `python scripts/smoke_test.py` prints `GO` for all five engines.

---

## 1. Prerequisites

| What | Version / setting | Check with |
|---|---|---|
| Windows 10/11 with WSL2 (macOS/Linux also work) | | `wsl -l -v` shows `docker-desktop` with VERSION 2 |
| Docker Desktop | recent (we used 29.x, Compose v5) | `docker version` and `docker compose version` |
| Docker memory | **at least 6 GB** (8 GB if your machine has 16 GB) | `docker info --format "{{.MemTotal}}"` ≥ 6000000000 |
| Python | 3.11+ (standard library only, no `pip install`) | `python --version` |
| Git | any | `git --version` |
| Free ports | 8000–8005 and 9443 | nothing else running on them |
| CPU | x86-64 with SSSE3 (any modern Intel/AMD; SafeLine needs it) | step 4 checks it |

**Give Docker enough memory (Windows / WSL2).** Create or edit `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=6GB
```

Then run `wsl --shutdown` in PowerShell and restart Docker Desktop. With the default (~4 GB),
SafeLine plus open-appsec do not fit, and open-appsec starts falsely blocking requests.

✅ `docker info --format "{{.MemTotal}} {{.NCPU}}"` shows about 6 GB or more.

## 2. Get the code

```powershell
git clone https://github.com/ammara-asif/compsec-project.git
cd compsec-project
git checkout phase-3        # newest work; use main once phase-3 is merged
```

**Already cloned before Dec 2026?** Older checkouts got Windows line endings, which break
the dataset hash and the NAXSI container. The easiest fix is a fresh clone. Otherwise see
[Troubleshooting → hash mismatch](#the-manifest-hash-does-not-match--crlf-warning).

✅ `python scripts/make_split.py --check` prints `split.json matches manifest + seed`, with
**no** "CRLF" warning.

**Use PowerShell for every command in this guide.** Git Bash rewrites paths like
`/ext/appsec/...` inside `docker exec` commands and breaks them.

## 3. Create SafeLine's secrets file

```powershell
python scripts/setup_safeline_env.py
```

This writes `testbed/safeline/.env` with random passwords and tokens. The file is git-ignored,
so never commit it. Don't hand-edit it either: if any secret is missing or still a
placeholder, SafeLine breaks later with "rules compile error".

✅ It prints `wrote ...\testbed\safeline\.env with fresh secrets`.

## 4. Quick health check of Docker

```powershell
docker run --rm alpine grep -c ssse3 /proc/cpuinfo
```

✅ It prints a number greater than 0. (A `0` means SafeLine can't run on this CPU; tell the team.)

## 5. Start everything

```powershell
python scripts/wafctl.py up
```

This starts the backend first, then ModSecurity, Coraza and NAXSI, then SafeLine, and
finally open-appsec, which is always started fresh. **The first run takes a long time**
(10–40 min), because it downloads about 5 GB of images and builds the NAXSI image. Later
runs take about 2 minutes.

✅ The end of the output looks like:
```
  openappsec: ready (model=basic, confidence=high, fail-close); canary attack=block(403) benign=allow(200)
  modsec: ready (attack=block(403) benign=allow(200))
  coraza: ready (...)
  naxsi: ready (...)
  safeline: NOT READY (...)      <- expected on the very first run, fixed in step 6
```

If the NAXSI build or an image pull fails with a network error, just run
`python scripts/wafctl.py up` again. Downloads inside Docker can be slow or flaky.

## 6. One-time SafeLine web setup (about 3 minutes)

SafeLine is configured through its web UI. You only do this once: it is saved in Docker
volumes.

1. Get the admin password:
   ```powershell
   docker exec safeline-mgt resetadmin
   ```
   Note the `Initial password` it prints (the username is `admin`).
2. Open **https://localhost:9443**. Your browser will warn about the certificate; click
   **Advanced → Proceed** (it is SafeLine's own self-signed certificate on your machine).
3. Log in, then go to **Applications → Add Application** and fill in exactly:
   - **Domain:** `*`
   - **Port:** `8004`, with **HTTP** selected (not HTTPS)
   - **Delete the second port row (`443`)** with its 🗑 icon. Leaving it asks for an SSL
     certificate.
   - **Reverse Proxy**, Upstream: `http://backend:80`
   - **Application Name:** `wafbench`
4. **Submit.** The application page should show **Defense Mode, "Attacks will be blocked"**.
   Don't change any protection settings: the defaults (Balance Mode) are what we measure.

✅ `python scripts/wafctl.py status safeline` shows `OK`.

## 7. Verify (the Phase 0 deliverable)

```powershell
python scripts/wafctl.py status
python scripts/smoke_test.py
```

✅ `status` shows `OK` on all five lines, and the smoke test ends each block with `-> <engine>: GO`:

```
modsec      :8001  OK    attack=block(403) benign=allow(200)    pl=1 threshold=5
coraza      :8002  OK    attack=block(403) benign=allow(200)    pl=1 threshold=5
naxsi       :8003  OK    attack=block(403) benign=allow(200)    threshold=8
safeline    :8004  OK    attack=block(403) benign=allow(200)    sqli=default xss=default
openappsec  :8005  OK    attack=block(403) benign=allow(200)    confidence=high model=basic fail-close model-ok
```

You can also check by hand. Use `127.0.0.1` rather than `localhost`, and add a browser
User-Agent, because NAXSI blocks curl's default one:

```powershell
curl.exe -s -o NUL -w "%{http_code}`n" -A "Mozilla/5.0" "http://127.0.0.1:8001/?q=hello"           # 200
curl.exe -s -o NUL -w "%{http_code}`n" -A "Mozilla/5.0" "http://127.0.0.1:8001/?id=%27%20OR%201%3D1--"  # 403
```

Optionally, run the harness unit tests, which need no Docker: `python -m unittest discover tests` → `OK`.

**You're done with Phase 0.** 🎉

---

## Optional: open-appsec Advanced ML model

The default open-appsec install uses a "Basic" model. We also report results with the
vendor's free "Advanced" model, which can't be shared through git because of its licence:

1. Log in at **https://my.openappsec.io** (free account), open the user menu → **Download
   Advanced ML Model**.
2. Save the file **unzipped** as
   `testbed\openappsec\models\advanced\open-appsec-advanced-model.tgz`. If Windows extracted
   it into a folder, keep the original `.tgz`.
3. `python scripts/wafctl.py set openappsec model=advanced`. This takes 1–4 minutes, and
   `status` should then show `model=advanced ... model-ok`.
4. Check that the model matches ours: the hash of `waap.data` inside the tgz must be the one
   in [docs/versions.md](versions.md).

## Daily use

```powershell
python scripts/wafctl.py up        # after every reboot / Docker Desktop restart
python scripts/wafctl.py status
python scripts/wafctl.py down      # stop everything (keeps all settings)
```

Never run `docker compose down -v` in `testbed\safeline`: it deletes the SafeLine
application, and you'd have to redo step 6.

---

## Troubleshooting

These are all problems we actually hit, with the fix that worked.

#### SafeLine UI says "rules compile error, please check your params" when adding the application
The secrets in `testbed/safeline/.env` are missing or wrong. Wipe SafeLine (it has no
settings yet at this point) and regenerate them:
```powershell
cd testbed\safeline
docker compose -f docker-compose.yaml -f compose.override.yaml down -v
cd ..\..
python scripts/setup_safeline_env.py --force
python scripts/wafctl.py up
```
Then redo step 6, which needs a new password from `resetadmin`.

#### SafeLine asks for an SSL certificate in "Add Application"
Delete the `443` port row and make sure port `8004` has **HTTP** selected.

#### `safeline-tengine` keeps restarting / its logs say `host not found in upstream "backend:80"`
The backend container isn't running (typical after a Docker restart). Run
`python scripts/wafctl.py up`, which starts the backend first, and tengine recovers on its own.

#### open-appsec shows `FAIL`, or `NOT READY`, or blocks everything
- It needs 1–4 minutes after start to load its policy. Run `python scripts/wafctl.py reset openappsec`
  and wait for `ready`.
- It must **always** be started fresh. Restarting its container (or Docker) leaves nginx
  dead inside it, so use `wafctl up` / `wafctl reset openappsec` and never `docker restart`.
- It is CPU-hungry (about 40% idle). If other stacks are busy starting, it can falsely
  block normal requests for a while. Check `status` again after a minute.

#### NAXSI blocks every request, even normal ones
You're probably testing with curl's default User-Agent; NAXSI treats it as a scanner. Use
`-A "Mozilla/5.0"` (the scripts already do this).

#### Requests take ~2 seconds each
Use `127.0.0.1` instead of `localhost`. On Windows, `localhost` tries IPv6 first and then waits.

#### NAXSI image build or image pulls fail / hang
The network inside Docker can be slow. Re-run `python scripts/wafctl.py up`. If it keeps
failing, check that `docker run --rm alpine wget -q -O- https://nginx.org` works.

#### `docker exec ... /ext/appsec/...` fails with `C:/Program Files/Git/ext/...`
You're in Git Bash, which rewrites paths. Use PowerShell, or prefix the command with
`MSYS_NO_PATHCONV=1`.

#### The manifest hash does not match / CRLF warning
Your checkout predates `.gitattributes`. Re-create the two data files from git:
```powershell
Remove-Item data\manifest.jsonl, data\benign_handauthored.tsv
git checkout -- data/manifest.jsonl data/benign_handauthored.tsv
python scripts/make_split.py --check
```
If `testbed\naxsi\entrypoint.sh` was also affected, NAXSI fails to start. Then do the same
for that file and rebuild with `docker compose -f testbed\docker-compose.yml build naxsi`.

#### Something else
Collect this and send it to the team:
```powershell
python scripts/wafctl.py status
docker ps -a --format "{{.Names}}\t{{.Status}}"
docker logs --tail 30 <the failing container>
```
