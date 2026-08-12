# S4DFarm — service-targeted edition 

## 1. Overview

Flag-farming infrastructure for Attack & Defense CTFs. Fork of
[S4DFarm](https://github.com/C4T-BuT-S4D/S4DFarm), wired to the NeonSiege
checksystem and extended with explicit per-service targeting.

Your exploit attacks **one host** and prints flags to stdout. The farm collects,
dedupes, batches and submits them:

```
sploit ──► client/start_sploit.py ──► farm (Flask) ──► postgres
           one process per enemy      :5137            │
           greps stdout for flags                      ▼ celery beat
                                                  checksystem
```

**What this edition adds:** `--service` runs one exploit against exactly one
service on every enemy team — services addressed by **port** (`10.3.X.2:8080`) or
by **IP** (`10.3.X.Y`, Y = service id). Plus self-team exclusion, duplicate
collapsing, target validation, and per-target SUCCESS/FAILED results.

> This A&D CTF Farm was last used in PolriCTF 2026 Final, don't forget to change the config accordingly.
> 
> For authorized CTF/lab targets only. Only addresses in `TEAMS` are ever touched there is no scanning or discovery.

## 2. Requirements

| What | Version |
|---|---|
| Docker + Compose v2 | invoked as `docker compose` |
| Python (attacker box) | 3.10+, plus `pip install requests` |
| `make` | optional — wraps `docker compose` |

`./vol` (postgres/redis data) must be on a POSIX filesystem — see §9.

## 3. Repository structure

```
compose.yml          farm, celery, front, postgres, redis, external_redis, cacheproxy
Makefile             start / stop / restart / reset / clean / logs / test
.env.example         template for .env (gitignored)

client/
  start_sploit.py    the CLI: fetch config, build targets, run one sploit per team
  targets.py         targeting: service resolution (port + ip mode), self-team
                     exclusion, dedupe, result formatting
  test_targets.py    tests (no network)

server/app/
  config.py          TEAMS, SELF_TEAMS, SERVICE_PORTS, SERVICE_HOSTS, FLAG_FORMAT,
                     checksystem settings — hot-reloads on save
  api.py             REST API      tasks.py    celery submit task
  auth.py            SERVER_PASSWORD    factory.py  app + beat schedule
  utils.py           fair-share batching   models.py / database.py / constants.py
  protocols/neonsiege.py   checksystem protocol + verdict classification
server/front/        Vue 3 + Quasar web UI
httpproxy/           optional Go caching proxy (:8888)
```

| Container | Port | Role |
|---|---|---|
| `front` | **5137** | UI + proxies `/api/` to `farm` |
| `farm` / `celery` | — | API / flag submission |
| `postgres`, `redis` | — | flags table, celery broker |
| `external_redis` | **6378** | scratch redis for sploits |
| `cacheproxy` | **8888** | optional HTTP cache |

## 4. Initial config setup

Differs per CTF — take these from the rules/guidebook.

```bash
git clone <REPO_URL> S4DFarm && cd S4DFarm
cp .env.example .env
```

**`.env`** — read at container start; changes need `docker compose up -d farm celery`.

| Variable | Meaning | Required | Secret |
|---|---|---|---|
| `TEAM_API_KEY` | checksystem key (`Authorization: Bearer …`) | **yes** | **yes** |
| `EXTERNAL_REDIS_PASSWORD` | scratch redis on published port 6378 | if used | **yes** |
| `SERVER_PASSWORD` | farm UI/API password. Empty ⇒ **auth disabled** | optional | **yes** |
| `TEAMS_IPS` / `SELF_TEAM_IPS` / `SERVICES_PORTS` / `SERVICES_HOSTS` | override the config below | optional | no |

> Replace the repo defaults: `EXTERNAL_REDIS_PASSWORD` defaults to `changeme` on a
> published port, and `compose.yml` hardcodes postgres `farm/farm`. Leave the
> `TEAMS_*`/`SERVICES_*` env vars **empty** unless fixed for the whole event — they
> shadow `config.py` and disable its hot-reload.

**`server/app/config.py`** — the real config, hot-reloads on save (no restart).

| Key | Meaning |
|---|---|
| `TEAMS` | enemy service IPs, **one per team** — the entire target universe |
| `SELF_TEAMS` | our own IP(s)/name(s), never attacked. **Empty by default — fill it in** |
| `SERVICE_PORTS` | `{'warung': '8080'}` — services differing by **port** |
| `SERVICE_HOSTS` | `{'notes': '3'}` — services differing by **IP** (`10.3.<team>.3`). Empty by default |
| `FLAG_FORMAT` | regex matching the platform's flags exactly |
| `SYSTEM_PROTOCOL` / `SYSTEM_URL` | submit module in `protocols/` + endpoint |
| `SUBMIT_PERIOD` / `SUBMIT_FLAG_LIMIT` | submit tick + max flags per tick (a `SUBMIT_PERIOD` change needs `docker compose restart celery`) |
| `FLAG_LIFETIME` | `lifetime_in_rounds × round_seconds`; older queued flags become `SKIPPED` |
| `TIMEZONE` | also set `TZ` in `compose.yml` |

Reusing the farm for a new CTF: update the two blocks above, then `make reset`
(wipes the flags DB) and `make start`.

## 5. Running the farmer

```bash
make start     # docker compose up --build -d
make logs      # follow logs
make stop      # docker compose down -v
make reset     # stop + wipe ./vol (drops the flags DB)
make test      # targeting tests
```

Verify:

```bash
docker compose ps
curl -s http://localhost:5137/api/get_config    # what the client will use
```

UI: <http://localhost:5137>.

## 6. Creating an exploit

Standalone executables — nothing to register. Start from the template:

```bash
cp client/spl_example.py client/spl_<SERVICE>.py
```

Fill in `attack()` and point `FLAG_RE` at your `FLAG_FORMAT`. The contract:

1. Shebang first line: `#!/usr/bin/env python3` (or pass `--interpreter`).
2. `sys.argv[1]` = victim host; with `--service`, `sys.argv[2]` = port. Also in the
   env: `SPLOIT_TARGET_TEAM` / `_HOST` / `_PORT` / `_SERVICE`.
3. Attack that **one** host and exit — never loop over teams.
4. `print(flag, flush=True)`, one per line (the client checks your source flushes).
5. Exit **0 on success, non-zero on failure** — this drives SUCCESS/FAILED.
6. **Finish within the per-instance limit**, `--attack-period / ceil(targets /
   --pool-size)` — the client kills anything slower. With the defaults (55 s, 50
   targets per pool) that is ~55 s for one round of up to 50 teams. Keep your own
   socket timeouts comfortably under it, as the template does.

Test it by hand first — the farm only does what you can do yourself:

```bash
python3 client/spl_example.py <TARGET_IP> <SERVICE_PORT>
```

## 7. Running the exploit

```bash
python3 client/start_sploit.py <EXPLOIT_PATH> --service <SERVICE>
```

Runs against **every enemy team** from `TEAMS`, concurrently, repeating each
`--attack-period`. How `<SERVICE>` resolves for team `10.3.1.2`:

| Command | Target |
|---|---|
| `--service warung` (in `SERVICE_PORTS`) | `10.3.1.2:8080` |
| `--service 8080` | `10.3.1.2:8080` |
| `--service notes` (in `SERVICE_HOSTS`) | `10.3.1.3` |
| `--service 3 --service-mode ip` | `10.3.1.3` |
| `--service api` (in both maps) | `10.3.1.5:8080` |

`--service-mode` defaults to `auto` (the config decides; a bare number = port).
Force it with `port` or `ip`. Omit `--service` entirely and the sploit gets only
the host, exactly as before.

Per round the client: fetches the config → resolves the service → drops
`SELF_TEAMS` → rejects malformed entries → dedupes by `(host, port)` → sorts →
runs one process per target (pool of `--pool-size`, killed after
`attack_period / ceil(targets / pool_size)`) → greps stdout for `FLAG_FORMAT` →
POSTs flags. Celery then submits them every `SUBMIT_PERIOD`.

Safety: `SELF_TEAMS` is matched on the **team** address before any IP rewrite, so
list your base address once; `TEAMS` stays one address per team in both modes.

### Round timing (`--attack-period`)

One number drives the whole loop — seconds between rounds, default **55**:

* it sets the **per-instance kill timeout**, `attack_period / ceil(targets /
  pool_size)`. More teams than `--pool-size` means several waves per round, and
  each sploit gets proportionally less time;
* it must stay **below `FLAG_LIFETIME − SUBMIT_PERIOD − 5`**, or flags expire
  before they can be submitted. The client warns at startup if it doesn't;
* it should be **≤ the CTF round length**, so you hit every team each round.

```bash
python3 client/start_sploit.py client/spl_example.py --service warung --attack-period 30
```

Too short and slow exploits get killed mid-run (`TIMEOUT`, and the client reports
`Total X% of instances ran out of time`); too long and you skip scoring rounds.
Raise `--pool-size` before raising `--attack-period` if the problem is team count
rather than a slow exploit. `--endless` disables the kill entirely and runs one
attack only — for debugging, not for scoring.

| Option | Default | Meaning |
|---|---|---|
| `--service` / `--service-mode` | — / `auto` | the target service and how it is addressed |
| `--server-url` / `--server-pass` | `http://localhost:5137` / `''` | farm API |
| `--attack-period N` | 55 s | seconds per round; also sets the per-instance kill timeout (see above) |
| `--pool-size N` | 50 | max concurrent processes |
| `--distribute K/N` | — | run the Kth of N slices of the team list |
| `-v N` / `-e` / `--interpreter` | 1 / off / auto | verbose rounds / endless / force interpreter |

## 8. Execution result

```
INFO Exploit: spl_notes.py
INFO Service: notes (addressed by ip)
INFO Sploit will be run on 2 teams: 10.3.1.2 10.3.1.3, 10.3.6.2 10.3.6.3
INFO Launching an attack #1 on 2 targets
INFO Got 1 flags from "10.3.1.2": {'testCTF{…}'}
INFO [+] 10.3.1.2 10.3.1.3  SUCCESS in 0.1s
INFO [-] 10.3.6.2 10.3.6.3  FAILED  (exit code 1) in 0.1s

Attack #1
Summary: 2 targets
  Successful: 1
  Failed:     1
  Skipped:    0
  10.3.6.2 10.3.6.3 FAILED: exit code 1
```

`SUCCESS` exit 0 · `FAILED` non-zero · `TIMEOUT` killed at the limit · `ERROR`
could not start · `SKIPPED` shutting down. Each result carries team, host, port,
service, start/finish time and the error. Where team ≠ host, both are shown.

Flag-level results live in the farm: the UI at <http://localhost:5137> lists every
flag with sploit, team, status and checksystem response; `/api/summary` aggregates
counts; `/api/metrics` exposes Prometheus counters.

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `initdb: could not change permissions` | `./vol` is on a Windows/DrvFs mount — move the repo to a native Linux FS, or `rm -rf vol && ln -s /tmp/s4dfarm_vol vol` |
| `MISCONF Redis … RDB snapshots` | redis can't persist: `docker compose up -d --force-recreate redis` then `docker compose restart celery` |
| `There is no teams to attack` | check `TEAMS` via `curl /api/get_config`; `SELF_TEAMS` too broad, or `--distribute` excluded the rest |
| Our own team attacked | `SELF_TEAMS` empty or not matching the address as written in `TEAMS` |
| `Unknown service "web" …` | name in neither map — the error lists what the farm knows, per mode |
| `Port 99999 … out of range (1-65535)` / `Last octet 300 … (1-254)` | bad value in `--service` or in the config map |
| `Malformed address for team …: '10.3.1.2:8080'` | `TEAMS` holds **bare hosts**; ports go in `SERVICE_PORTS`/`--service` |
| Service resolved wrong | check the `Service: … (addressed by port\|ip)` line; force `--service-mode` |
| `Please use shebang` / `Please … flush()` / not executable | fix the exploit header, use `print(…, flush=True)`, `chmod +x` |
| Every team `TIMEOUT` | raise `--attack-period` / `--pool-size`; watch `Total X% of instances ran out of time` |
| `TEAM_API_KEY is not set` | fill `.env`, then `docker compose up -d farm celery` |
| `Unknown checksystem verdict … STATUS_XXX` | add the marker to `REJECTED_MARKERS`/`ACCEPTED_EXACT` in `protocols/neonsiege.py` |
| Flags stuck `QUEUED` → `SKIPPED` | lower `SUBMIT_PERIOD` or raise `SUBMIT_FLAG_LIMIT` |
| API returns 403 | `SERVER_PASSWORD` is set — pass `--server-pass` |
| Config edits not applying | only `config.py` hot-reloads (`docker compose logs farm \| grep "New config"`); `.env` never does |

```bash
docker compose logs -f celery
docker compose exec postgres psql -U farm -d farm -c "SELECT status, count(*) FROM flags GROUP BY status;"
docker compose exec postgres psql -U farm -d farm -c "SELECT flag, team, status, checksystem_response FROM flags ORDER BY time DESC LIMIT 20;"
```

## 10. Development and testing

```bash
make test                                   # or: python3 client/test_targets.py
pytest client/test_targets.py               # if pytest is installed
python3 -m py_compile client/start_sploit.py client/targets.py server/app/config.py
docker compose config --quiet               # validate compose.yml
docker compose build
cd server/front && pnpm install && pnpm run lint
```

`client/test_targets.py` runs standalone (plain asserts, no framework). It covers
single/multiple enemies, a failing target not stopping the others, self-team
exclusion in both modes, invalid service/port/octet and malformed team rejection,
dedupe, empty team lists, resolution from a farm-config dict, port and IP
addressing (including both at once and forced modes), the legacy single-argument
exploit contract, timeouts, spawn failures, and result formatting. Exploits are
temp scripts printing synthetic flags — **no test touches the network**.
