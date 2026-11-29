# Open-source WAF bake-off

A neutral comparison of architecturally different open-source WAFs at matched false-positive rates.
See [docs/plan.md](docs/plan.md).

## Layout

```
docs/        plan, definitions, pre-registration, pinned versions, phase-0 log
testbed/     docker-compose.yml (backend + modsec/coraza/naxsi/open-appsec)
testbed/safeline/  SafeLine CE (separate compose project; official file + local override)
scripts/     smoke_test.py (phase-0 go/no-go)
```

| Port | Engine |
|---|---|
| 8001 | ModSecurity + CRS 4.25.2 |
| 8002 | Coraza + CRS 4.25.2 |
| 8003 | NAXSI 1.7 |
| 8004 | SafeLine CE 9.4.7 |
| 8005 | open-appsec 1.1.37 |

## Bring up

Recommended: give Docker Desktop **at least 8 GB of RAM**. On the WSL2 backend, set
`memory=8GB` under `[wsl2]` in `%UserProfile%\.wslconfig`, then run `wsl --shutdown`.

```powershell
# 1. main testbed (creates the shared `wafnet` network)
cd testbed
docker compose up -d --build

# 2. SafeLine (needs wafnet to exist)
cd safeline
copy .env.example .env      # then set POSTGRES_PASSWORD
docker compose -f docker-compose.yaml -f compose.override.yaml up -d
docker exec safeline-mgt resetadmin   # prints admin password
# open https://localhost:9443 -> add application: port 8004, upstream http://backend:80

# 3. go/no-go
cd ..\..
python scripts/smoke_test.py
```

Tear down with `docker compose down` in each folder. Add `-v` to also wipe the open-appsec
and SafeLine state.
