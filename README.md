# S4DFarm — service-targeted edition

Flag-farming infrastructure for Attack & Defense CTFs.
Fork of [DestructiveFarm](https://github.com/DestructiveVoice/DestructiveFarm) via
[C4T-BuT-S4D/S4DFarm](https://github.com/C4T-BuT-S4D/S4DFarm), wired to the
NeonSiege checksystem and extended with explicit per-service targeting.

**You**: attack the opponents' services, steal flags, print them.
**The farm**: collects, dedupes, batches and submits them to the checksystem.

---

## Table of contents

1. [Overview](#1-overview)
2. [Requirements](#2-requirements)
3. [Repository structure](#3-repository-structure)
4. [Initial setup](#4-initial-setup)
5. [Configuration before the first run](#5-configuration-before-the-first-run)
6. [Starting the farm](#6-starting-the-farm)
7. [Creating an exploit](#7-creating-an-exploit)
8. [Running an exploit against all enemy teams](#8-running-an-exploit-against-all-enemy-teams)
9. [Targeting a specific service](#9-targeting-a-specific-service)
10. [Execution results](#10-execution-results)
11. [Troubleshooting](#11-troubleshooting)
12. [Development and testing](#12-development-and-testing)
13. [Reconfiguring for a new CTF](#13-reconfiguring-for-a-new-ctf)
14. [Security and scope](#14-security-and-scope)

---

## 1. Overview

### What S4DFarm is

A farm is the piece of A&D infrastructure that sits between your exploits and the
scoreboard. Your exploit only has to attack **one host** and print flags to stdout;
the farm does the rest:

```
                          ┌────────────────────────────────────────────────┐
                          │                 ATTACKER BOX                    │
  enemy services          │                                                │
  10.3.x.x:PORT  ◄──────  │  your sploit          client/start_sploit.py    │
                          │  attacks ONE host ◄──  builds the target list,  │
                          │  prints flags     ──►  greps stdout for         │
                          │                        FLAG_FORMAT, batches     │
                          └──────────────────────────────┼─────────────────┘
                                                         │ POST /api/post_flags
                                                         ▼  :5137 (nginx)
                                              ┌───────────────────────┐
                                              │ farm (Flask/gunicorn) │──► postgres
                                              └───────────────────────┘
                                                         │ celery beat, every SUBMIT_PERIOD
                                                         ▼
                                              ┌───────────────────────┐
                                              │ celery worker + beat  │
                                              │ fair-share batching   │
                                              └───────────────────────┘
                                                         │ protocols/neonsiege.py
                                                         ▼
                                                  checksystem API
```

### What this version adds

Upstream, the client ran your sploit against every address in `TEAMS` and passed
only the IP. There was no way to say *which service* you meant, no way to keep the
farm from running an exploit against your own team, and no per-target result: a
sploit that died on one team looked exactly like one that worked everywhere.

This edition adds a targeting layer (`client/targets.py`):

* **`--service`** selects exactly one service — by name from the farm config, or by
  raw port. The resolved port is handed to the sploit; nothing else is touched.
* **Self-team exclusion** via `SELF_TEAMS` in the farm config.
* **Deduplication**: the same host/port is attacked once per round, even if it
  appears twice in `TEAMS` or under two team names.
* **Validation**: an unknown service, an out-of-range port, or a malformed team
  entry aborts the round instead of attacking something unintended.
* **Per-target results**: every team gets a `SUCCESS` / `FAILED` / `TIMEOUT` /
  `ERROR` line plus a per-round summary. One dead target never stops the others.

### The workflow

> one exploit → one specific service → every enemy team

```bash
python3 client/start_sploit.py <EXPLOIT_PATH> --service <SERVICE_PORT>
```

The client fetches `TEAMS`, `SELF_TEAMS` and `SERVICE_PORTS` from the farm, drops
your own team, dedupes, resolves the service to a port, and runs one independent
instance of your exploit per remaining enemy team — repeating every
`--attack-period` seconds.

---

## 2. Requirements

| What | Version | Why |
|---|---|---|
| Docker Engine | any release with Compose v2 (`compose.yml` uses no `version:` key) | runs the whole server side |
| Docker Compose | v2 — invoked as `docker compose`, not `docker-compose` | the `Makefile` and every documented command |
| Python | **3.10+** on the attacker box | `client/` uses `dict[…]`-style builtin generics and dataclasses; the server containers ship their own Python 3.9 image |
| `requests` | any recent version | the only third-party import in the client: `pip install requests` |
| `make` | optional | the `Makefile` is a thin wrapper over `docker compose` |

Nothing else is needed on the host: server, database, broker and web UI all run in
containers. The client deliberately has no other dependency, so it runs on a
laptop that only has access to the game VPN.

**Filesystem note:** the postgres and redis data directories are bind-mounted from
`./vol`, which must live on a POSIX filesystem. On WSL, a repo under `/mnt/c` or
`/mnt/d` (DrvFs) breaks `initdb` — see [troubleshooting](#postgres-refuses-to-start).

---

## 3. Repository structure

```
compose.yml               all services: farm, celery, front, postgres, redis,
                          external_redis, cacheproxy
Makefile                  start / stop / restart / reset / clean / logs / test
.env.example              template for .env (gitignored)

client/
  start_sploit.py         THE CLI. Fetches config, builds targets, runs one
                          sploit process per enemy team, collects flags,
                          POSTs them to the farm
  targets.py              targeting layer: Target, service->port resolution,
                          self-team exclusion, dedupe, result formatting
  test_targets.py         tests for the above (no network)

server/
  requirements.txt        server-side Python dependencies
  app/
    config.py             THE config: TEAMS, SELF_TEAMS, SERVICE_PORTS,
                          FLAG_FORMAT, checksystem settings, SERVER_PASSWORD.
                          Volume-mounted -> hot-reloads on save
    reloader.py           re-imports config.py when its mtime changes
    api.py                REST API (see below)
    auth.py               Authorization-header check against SERVER_PASSWORD
    tasks.py              celery task: pick queued flags, submit, store verdicts
    factory.py            Flask app + celery app construction, beat schedule
    utils.py              fair-share batching across sploit/team pairs
    models.py             Flag, SubmitResult, FlagStatus
    database.py           psycopg2 connection pool
    constants.py          paths and DSNs from the environment
    log.py                logging config
    protocols/
      neonsiege.py        checksystem submit protocol + verdict classification
    resources/schema.sql  the `flags` table
  front/                  Vue 3 + Quasar web UI (flags table, teams, login)
  docker/
    server/               gunicorn (gevent) image + entrypoint
    celery/               celery worker + beat image + entrypoint
    front/                pnpm build -> nginx image, app.conf, proxy_params

httpproxy/                optional Go HTTP caching proxy (redis-backed),
                          published on host port 8888 for use by sploits
```

### API endpoints (all behind `auth.auth_required`)

| Endpoint | Purpose |
|---|---|
| `GET /api/get_config` | config minus any key containing `PASSWORD`, `TOKEN` or `API_KEY`. This is what the client reads |
| `POST /api/post_flags` | `[{"flag","sploit","team"}, …]` — flag intake |
| `GET /api/filter_flags` | paginated flag table for the UI |
| `GET /api/filter_config` | distinct filter values, flag format, server timezone |
| `GET /api/summary` | per-sploit / per-team status counts |
| `GET /api/teams` | configured teams as `{"name","address"}` |
| `GET /api/metrics`, `GET /celery/metrics` | Prometheus metrics |

### Containers

| Service | Host port | Notes |
|---|---|---|
| `front` | **5137** → 80 | nginx: serves the UI, proxies `/api/`, `/stats/`, `/celery/metrics` |
| `farm` | — | Flask/gunicorn on internal :5000, reachable only through `front` |
| `celery` | — | worker + beat, submits flags every `SUBMIT_PERIOD` |
| `postgres` | — | the `flags` table, data in `./vol/db` |
| `redis` | — | db1 = celery broker, db2 = cacheproxy cache, data in `./vol/redis` |
| `external_redis` | **6378** | scratch redis for your own sploits, password-protected |
| `cacheproxy` | **8888** | optional Go caching proxy for sploit HTTP traffic |

---

## 4. Initial setup

From a fresh clone:

```bash
git clone <REPO_URL> S4DFarm
cd S4DFarm

# 1. create your environment file
cp .env.example .env
$EDITOR .env                      # fill TEAM_API_KEY, EXTERNAL_REDIS_PASSWORD

# 2. set the game parameters
$EDITOR server/app/config.py      # TEAMS, SELF_TEAMS, SERVICE_PORTS, FLAG_FORMAT

# 3. install the single client dependency
pip install requests

# 4. start everything
make start                        # == docker compose up --build -d
```

Verify:

```bash
docker compose ps                                  # every service running/healthy
curl -s http://localhost:5137/api/get_config       # the config the client will use
python3 client/test_targets.py                     # targeting tests, no network
```

`GET /api/get_config` should echo your `TEAMS`, `SELF_TEAMS`, `SERVICE_PORTS` and
`FLAG_FORMAT`, and must **not** contain `SYSTEM_API_KEY` or `SERVER_PASSWORD` —
those are filtered out by `api.py`.

Open the UI at <http://localhost:5137>.

---

## 5. Configuration before the first run

Two places hold configuration, and they interact:

* **`server/app/config.py`** — the real config. It is volume-mounted into the
  `farm` and `celery` containers and re-read whenever its mtime changes
  (`reloader.py`), so edits apply within seconds **without a restart**. Clients
  re-fetch it at the start of every attack period.
* **`.env`** — read by `docker compose` at container start. Values set here
  **shadow** the fallbacks in `config.py` and only change on
  `docker compose up -d farm celery`. Leave the target-related ones empty unless
  they are fixed for the whole competition.

### `.env`

| Variable | Meaning | Example | Required | Secret |
|---|---|---|---|---|
| `TEAM_API_KEY` | checksystem key, sent as `Authorization: Bearer …` by `protocols/neonsiege.py`. Reaches `config.py` as `SYSTEM_API_KEY` | `<YOUR_TEAM_API_KEY>` | **yes** — nothing is submitted without it | **yes** |
| `EXTERNAL_REDIS_PASSWORD` | password for the scratch redis on host port 6378 | `<YOUR_REDIS_PASSWORD>` | yes, if you use `external_redis` | **yes** |
| `SERVER_PASSWORD` | farm UI/API password. Empty ⇒ auth disabled | `<YOUR_SERVER_PASSWORD>` | optional | **yes** |
| `TEAMS_IPS` | enemy service IPs, comma-separated. Overrides `TEAMS` | `10.3.1.2,10.3.3.2` | optional | no |
| `SELF_TEAM_IPS` | our own IPs/names, comma-separated. Overrides `SELF_TEAMS` | `<YOUR_TEAM_IP>` | optional | no |
| `SERVICES_PORTS` | `name=port` pairs. Overrides `SERVICE_PORTS` | `warung=8080,notes=9090` | optional | no |

> `compose.yml` ships hardcoded postgres credentials (`user=farm password=farm`)
> and defaults `EXTERNAL_REDIS_PASSWORD` to `changeme`. Postgres publishes no host
> port, so it is only reachable from the compose network — but **`external_redis`
> is published on 6378**, so set a real `EXTERNAL_REDIS_PASSWORD` before starting.
> If you ever expose postgres, change its credentials in `compose.yml` as well.
> Do not deploy any of these defaults on a network you do not control.

### `server/app/config.py`

| Key | Meaning | Required |
|---|---|---|
| `TEAMS` | list of enemy service IPs (one per team) — the target universe. Edit mid-competition; it hot-reloads | **yes** |
| `SELF_TEAMS` | IPs/names of **our** team. Dropped from every target list; matched case-insensitively against both the team name and its address. Empty list = nothing excluded | **yes, in practice** |
| `SERVICE_PORTS` | `{'name': 'port'}` map used to resolve `--service <name>`. You can always pass a raw port instead | optional |
| `FLAG_FORMAT` | regex the client uses to pull flags out of sploit stdout. Must match the platform's flags exactly | **yes** |
| `SYSTEM_PROTOCOL` | submit module name in `server/app/protocols/` (`neonsiege`) | yes |
| `SYSTEM_URL` | checksystem submit endpoint | yes |
| `SYSTEM_API_KEY` | comes from `TEAM_API_KEY`. **Never hardcode it here** | yes |
| `SUBMIT_FLAG_LIMIT` | max flags per submit tick | yes |
| `SUBMIT_PERIOD` | seconds between submit ticks. Also the celery beat interval, which is built at startup in `factory.py` — changing it needs `docker compose restart celery` | yes |
| `FLAG_LIFETIME` | queued flags older than this become `SKIPPED`. Set to `lifetime_in_rounds × round_seconds` | yes |
| `SERVER_PASSWORD` | comes from the env. Empty ⇒ auth disabled | optional |
| `TIMEZONE` | for time display | optional |
| `DEBUG` | `DEBUG=1` also disables auth | optional |

A minimal edit before a game:

```python
def _get_teams():
    raw = os.getenv('TEAMS_IPS', '').strip()
    if raw:
        ...
    return [
        '10.3.1.2',              # <- today's enemy service IPs
        '10.3.6.2',
    ]

def _get_self_teams():
    raw = os.getenv('SELF_TEAM_IPS', '').strip()
    if raw:
        ...
    return ['<YOUR_TEAM_IP>']    # <- our own address, never attacked

def _get_service_ports():
    ...
    return {
        'warung': '8080',        # <- this CTF's services
        'notes':  '9090',
    }
```

and in `CONFIG`:

```python
'FLAG_FORMAT': r'<PLATFORM_FLAG_REGEX>',
```

If the venue is in another timezone, change both `TIMEZONE` in `config.py` and
`TZ` in `compose.yml` (both default to `Asia/Jakarta`).

---

## 6. Starting the farm

```bash
make start          # docker compose up --build -d
make logs           # follow all logs
make stop           # docker compose down -v
make reset          # stop + delete ./vol (wipes the flags database)
make clean          # delete ./vol only
make test           # run the targeting tests
```

Without `make`:

```bash
docker compose up --build -d
docker compose logs -f celery
docker compose down -v
```

Health check:

```bash
docker compose ps
curl -s http://localhost:5137/api/get_config
curl -s http://localhost:5137/api/teams
```

---

## 7. Creating an exploit

Exploits are **standalone executables**, not plugins. Nothing is registered
anywhere: you point the client at a file. Keep them wherever you like — `client/`
is the conventional spot.

### The contract

1. **Shebang on the first line** (`#!/usr/bin/env python3`). On Windows the client
   infers an interpreter from the extension instead (`.py`, `.pl`, `.rb`); you can
   force one with `--interpreter`.
2. **`sys.argv[1]` is the victim host.** With `--service`, **`sys.argv[2]` is the
   resolved port**. Without it, `argv[2]` is absent — so exploits written for the
   old client keep working unchanged.
3. The same target also arrives in the environment, which is the easiest way to
   support both invocations:

   | Variable | Value |
   |---|---|
   | `SPLOIT_TARGET_TEAM` | team name from the farm config |
   | `SPLOIT_TARGET_HOST` | target IP/hostname |
   | `SPLOIT_TARGET_PORT` | resolved port (only set when `--service` is used) |
   | `SPLOIT_TARGET_SERVICE` | service name (only when `--service` named one) |

4. **Attack that one host and exit.** Do not loop over teams — that is the
   client's job.
5. **Print each flag on its own line and flush**: `print(flag, flush=True)`.
   The client refuses to run a script whose source contains no `flush(`/`flush=`.
6. **Exit 0 on success, non-zero on failure.** The exit code is what produces the
   `SUCCESS` / `FAILED` line.
7. **Finish inside the time limit** — `attack_period / ceil(targets / pool_size)`.

### Template

```python
#!/usr/bin/env python3
import os
import re
import sys

import requests

HOST = sys.argv[1]
PORT = sys.argv[2] if len(sys.argv) > 2 else os.getenv('SPLOIT_TARGET_PORT', '8080')

try:
    r = requests.get('http://{}:{}/vulnerable'.format(HOST, PORT), timeout=5)
except requests.RequestException as e:
    print('unreachable: {}'.format(e), flush=True)
    sys.exit(1)          # -> FAILED for this team, the others keep running

for flag in re.findall(r'<PLATFORM_FLAG_REGEX>', r.text):
    print(flag, flush=True)
```

### Testing an exploit

Run it by hand first — the client only ever does what you can do yourself:

```bash
python3 <EXPLOIT_PATH> <TARGET_IP> <SERVICE_PORT>
```

Then dry-run it through the farm with verbose output:

```bash
python3 client/start_sploit.py <EXPLOIT_PATH> --service <SERVICE_PORT> -v 3
```

---

## 8. Running an exploit against all enemy teams

```bash
python3 client/start_sploit.py <EXPLOIT_PATH> --service <SERVICE_PORT>
```

Concrete example — exploit `client/spl_notes.py`, service on port `8080`
(**`8080` is only an example: use the port this CTF actually assigns**):

```bash
python3 client/start_sploit.py client/spl_notes.py --service 8080
```

or, if `SERVICE_PORTS` in `config.py` maps the name:

```bash
python3 client/start_sploit.py client/spl_notes.py --service warung
```

### What happens internally

1. `check_sploit()` validates the file: it exists, has a shebang (or gets an
   interpreter), flushes its output, and is executable.
2. A background thread starts, POSTing collected flags to `/api/post_flags`
   every 5 seconds.
3. Each attack period:
   1. `GET /api/get_config` → `TEAMS`, `SELF_TEAMS`, `SERVICE_PORTS`,
      `FLAG_FORMAT`. A failure here on the very first round is fatal; later it
      logs the error and reuses the previous config.
   2. `get_targets()` → `targets.build_targets()`: resolve `--service` to a port
      → drop `SELF_TEAMS` → reject malformed entries → dedupe by `(host, port)`
      → sort. Anything invalid raises `InvalidTargetError` and aborts the round.
   3. `--distribute K/N`, if given, keeps only targets whose
      `crc32(host) % N == K-1`.
   4. Every target is submitted to a `ThreadPoolExecutor` (`--pool-size`,
      default 50) — execution is **concurrent across teams, one process per
      target**.
   5. Each process gets `argv = [host, port]` plus the `SPLOIT_TARGET_*` env
      vars, and a time limit of `attack_period / ceil(targets / pool_size)`.
      Overrunning processes are killed (unless `--endless`).
   6. stdout is read line by line, matched against `FLAG_FORMAT`, deduped in
      memory and queued.
   7. Each target logs its own result line; when the round finishes, a summary
      is printed.
4. The farm stores flags as `QUEUED`; celery beat picks them up every
   `SUBMIT_PERIOD`, fair-shares up to `SUBMIT_FLAG_LIMIT` across sploit/team
   pairs, submits them, and writes back `ACCEPTED` / `REJECTED` / `QUEUED`.
   Flags older than `FLAG_LIFETIME` become `SKIPPED`.

### Client options

| Option | Default | Meaning |
|---|---|---|
| `--service SERVICE` | none | **new** — service name from `SERVICE_PORTS`, or a raw port. Without it the sploit gets only the host (upstream behaviour) |
| `--server-url URL` | `http://localhost:5137` | farm API base |
| `--server-pass PASS` | `''` | required only when `SERVER_PASSWORD` is set |
| `--attack-period N` | 55 s | seconds between rounds. Keep it below `FLAG_LIFETIME − SUBMIT_PERIOD − 5` |
| `--pool-size N` | 50 | max concurrent sploit processes |
| `--distribute K/N` | none | run only the Kth of N slices of the team list — for splitting work across machines |
| `--not-per-team` | off | run one instance instead of one per team (the host is passed as `*`) |
| `-v, --verbose-attacks N` | 1 | show sploit output and found flags for the first N rounds |
| `-e, --endless` | off | never kill an overrunning sploit; runs the attack once |
| `--interpreter CMD` | auto | force an interpreter, e.g. `python3` |

---

## 9. Targeting a specific service

### How a service is specified

`--service` takes **either** form:

| You pass | Resolution | Result |
|---|---|---|
| `--service warung` | looked up in `SERVICE_PORTS` from the farm config | port `8080`, service name `warung` |
| `--service 8080` | used directly as a port | port `8080`, no service name |

A name that is neither in `SERVICE_PORTS` nor a number is rejected, and the error
lists the names the farm does know:

```
ERROR Invalid targeting: Unknown service "nosuchsvc", and it is not a port number
      either. Known services from the farm config: notes, warung
```

Ports must be between 1 and 65535; anything else is rejected — including a bad
value coming from `SERVICE_PORTS` itself.

### How the target IP is chosen

Straight from `TEAMS` in the farm config — the same list the UI shows under
`/api/teams`. There is **no scanning and no discovery**: an address that is not in
the configured team list is never attacked. When `TEAMS` is a plain list of IPs
(the default here) each address doubles as its team name; a `{name: address}`
mapping also works, and those names are then used in the logs.

A target is exactly one `(team, host, port, service)` tuple, and your sploit only
ever receives that one host and that one port — no other service on that host is
touched.

### Self-team exclusion

Every entry in `SELF_TEAMS` is compared, lower-cased, against both the team name
and the address. Matches are dropped before anything runs, and logged:

```
INFO Skipping our own team "10.3.3.2" (10.3.3.2)
```

An empty `SELF_TEAMS` excludes nothing — fill it in.

### Duplicate handling

Targets are keyed by `(host, port)`. A host appearing twice in `TEAMS`, or under
two different team names, produces a single target:

```
INFO Skipping duplicate target 10.3.1.2:8080 (already covered by team "a")
```

The final list is sorted by `(team, host, port)`, so the same config always yields
the same order — which is what makes runs comparable when debugging.

---

## 10. Execution results

Every target produces a line as soon as it finishes, and each round ends with a
summary:

```
INFO Exploit: spl_notes.py
INFO Service: warung (from the farm config)
INFO Sploit will be run on 2 teams: 10.3.1.2:8080, 10.3.6.2:8080

INFO Launching an attack #1 on 2 targets
INFO Time limit for a sploit instance: 20.0 sec
INFO Got 1 flags from "10.3.1.2": {'testCTF{10.3.1.2_8080}'}
INFO [+] 10.3.1.2:8080  SUCCESS in 0.0s
INFO [-] 10.3.6.2:8080  FAILED  (exit code 1) in 0.0s

Attack #1
Summary: 2 targets
  Successful: 1
  Failed:     1
  Skipped:    0
  10.3.6.2:8080 FAILED: exit code 1
```

When a team name differs from its address, both appear (`team-7 10.3.7.2:8080`).

| Status | Meaning |
|---|---|
| `SUCCESS` | the process exited 0 |
| `FAILED` | it exited non-zero — the error carries the exit code |
| `TIMEOUT` | it outlived the per-instance time limit and was killed |
| `ERROR` | it could not be started at all (missing file, bad interpreter) |
| `SKIPPED` | the client was shutting down when the target came up |

Each result records the target (team, host, port, service), start and finish
timestamps, the status and an error message; `AttackResult.duration` is the
elapsed time printed on each line.

Flag-level results live in the farm, not the client — the UI at
<http://localhost:5137> shows every flag with its sploit, team, status and the
checksystem's response, and `/api/summary` aggregates status counts per sploit and
team. Prometheus counters (`flags_received`, `flags_queued`, `flags_submitted`,
`flags_timed_out`) are exposed at `/api/metrics`.

---

## 11. Troubleshooting

### Docker won't start / services unhealthy

```bash
docker compose ps            # who is down
docker compose logs farm     # API + config reloads
docker compose logs celery   # submission activity
docker compose logs front    # nginx
```

`farm` and `celery` wait on the postgres healthcheck; neither declares a
dependency on `redis`, so after recreating redis you may need
`docker compose restart celery`.

### postgres refuses to start

`initdb: could not change permissions of directory /var/lib/postgresql/data:
Operation not permitted` means `./vol` sits on a filesystem that cannot do POSIX
permissions (a Windows drive mounted into WSL). Move the repo to a native Linux
filesystem, or redirect `vol`:

```bash
docker compose down
rm -rf vol
mkdir -p /tmp/s4dfarm_vol && ln -s /tmp/s4dfarm_vol vol
docker compose up -d --force-recreate postgres redis external_redis
```

### Redis problems

`MISCONF Redis is configured to save RDB snapshots …` means redis cannot persist:
dead bind mount, full disk, or bad permissions.

```bash
docker compose logs redis | tail
docker compose up -d --force-recreate redis external_redis
docker compose restart celery     # the worker does not always reconnect
```

### Wrong team configuration

Symptoms: `There is no teams to attack for this farm client`, or attacks going to
addresses from a previous round.

```bash
curl -s http://localhost:5137/api/get_config     # what the client actually sees
```

* Empty/short list → check `TEAMS` in `config.py`, and whether `TEAMS_IPS` in
  `.env` is shadowing it (env wins, and only changes on
  `docker compose up -d farm celery`).
* Everything filtered out → `SELF_TEAMS` is too broad, or `--distribute K/N`
  excludes the rest.
* Our own team being attacked → `SELF_TEAMS` is empty or does not match the
  address as written in `TEAMS`.

### Invalid service or port

```
ERROR Invalid targeting: Unknown service "web", and it is not a port number either.
ERROR Invalid targeting: Port 99999 for service "99999" is out of range (1-65535)
ERROR Invalid targeting: Malformed address for team "t": '10.3.1.2:8080'
      (use a bare host/IP, the port comes from --service)
```

The last one matters: `TEAMS` holds **bare hosts**. Ports belong to `--service` or
`SERVICE_PORTS`, never in the team list. IPv6 literals in `TEAMS` are not
supported.

### Exploit will not load

* `Please use shebang (e.g. #!/usr/bin/env python3) as the first line` — add it,
  or pass `--interpreter python3`.
* `Please print the newline and call flush()` — the client greps your source for
  `flush(`/`flush=`; use `print(flag, flush=True)`.
* `The provided file doesn't appear to be executable` — `chmod +x <EXPLOIT_PATH>`.
* `ERROR` status with `FileNotFoundError` — wrong interpreter or wrong path.

### Connection failures against targets

A `FAILED`/`TIMEOUT` line per team is your exploit's own verdict, not a farm bug.
Check the VPN and the target by hand:

```bash
curl -s -m 5 -o /dev/null -w "%{http_code}\n" http://<TARGET_IP>:<SERVICE_PORT>/
python3 <EXPLOIT_PATH> <TARGET_IP> <SERVICE_PORT>
```

If *every* team times out, the time limit is probably too tight: raise
`--attack-period`, raise `--pool-size`, and watch the
`Total X% of instances ran out of time` line the client prints.

### Celery / submission failures

```bash
docker compose logs -f celery
docker compose exec redis redis-cli -n 1 llen celery
docker compose exec -T postgres psql -U farm -d farm \
  -c "SELECT status, count(*) FROM flags GROUP BY status;"
```

* Beat logs `Sending due task submit_flags` but no task is received → the worker
  lost its broker: `docker compose restart celery`.
* `TEAM_API_KEY is not set in the environment` → fill `.env`, then
  `docker compose up -d farm celery` (env is read at container start).
* `Unauthorized, check TEAM_API_KEY` → wrong key; verify with
  `docker compose exec -T celery sh -c 'echo $TEAM_API_KEY'`.
* `Unknown checksystem verdict (will be resent): STATUS_XXX` → the platform added
  a verdict; add the marker to `REJECTED_MARKERS`/`ACCEPTED_EXACT` in
  `server/app/protocols/neonsiege.py` (hot-reloads on save).
* Flags stuck `QUEUED` and ageing into `SKIPPED` → lower `SUBMIT_PERIOD` or raise
  `SUBMIT_FLAG_LIMIT`.

### Permission and auth issues

* Farm API returns 403 → `SERVER_PASSWORD` is set: pass
  `--server-pass <YOUR_SERVER_PASSWORD>` to the client; the UI takes it on its
  login page or as `?password=…`.
* Config edits not applying → `config.py` hot-reloads only in the containers that
  mount `./server/app`; check `docker compose logs farm | grep "New config"`.
  Values coming from `.env` never hot-reload.

### Useful queries

```bash
docker compose exec postgres psql -U farm -d farm -c \
  "SELECT status, count(*) FROM flags WHERE time > extract(epoch from now())::int - 600 GROUP BY status;"

docker compose exec postgres psql -U farm -d farm -c \
  "SELECT flag, team, status, checksystem_response FROM flags ORDER BY time DESC LIMIT 20;"

docker compose exec postgres psql -U farm -d farm -c \
  "SELECT sploit, status, count(*) FROM flags GROUP BY 1,2 ORDER BY 1,2;"
```

---

## 12. Development and testing

```bash
make test                          # or: python3 client/test_targets.py
```

`client/test_targets.py` runs standalone (no pytest needed) and is also a valid
pytest module:

```bash
pytest client/test_targets.py      # if pytest is installed
```

It covers single and multiple enemies, a failing target not stopping the others,
self-team exclusion, invalid service/port and malformed team rejection, dedupe,
empty team lists, resolution from a farm-config dict, the legacy single-argument
exploit contract, timeouts, spawn failures, and result/summary formatting. The
exploits are throwaway scripts written to a temp directory that print synthetic
flags — **no test touches the network**.

Other checks:

```bash
python3 -m py_compile client/start_sploit.py client/targets.py server/app/config.py
docker compose config --quiet                       # validate compose.yml
docker compose build                                # build all images

cd server/front && pnpm install && pnpm run lint     # web UI lint
```

There is no Python linter configured for the server; the frontend uses eslint and
prettier (`server/front/package.json`).

---

## 13. Reconfiguring for a new CTF

Checklist, in order:

1. **`.env`**
   - [ ] `TEAM_API_KEY` — new checksystem key
   - [ ] `EXTERNAL_REDIS_PASSWORD` — new password if you use `external_redis`
   - [ ] `SERVER_PASSWORD` — set it if anyone else can reach the farm
   - [ ] clear `TEAMS_IPS` / `SELF_TEAM_IPS` / `SERVICES_PORTS` unless they are
         fixed for the whole event (they disable hot-reload)
2. **`server/app/config.py`**
   - [ ] `TEAMS` — this event's enemy service IPs
   - [ ] `SELF_TEAMS` — our own address(es)
   - [ ] `SERVICE_PORTS` — this event's services
   - [ ] `FLAG_FORMAT` — copy a real flag and match it exactly
   - [ ] `FLAG_LIFETIME` — `lifetime_in_rounds × round_seconds`
   - [ ] `SUBMIT_PERIOD` / `SUBMIT_FLAG_LIMIT` — per the rules (a `SUBMIT_PERIOD`
         change needs `docker compose restart celery`)
   - [ ] `TIMEZONE`, and `TZ` in `compose.yml`
3. **Checksystem protocol** — if the platform is not NeonSiege, add a module to
   `server/app/protocols/` exposing `submit_flags(flags, config)`, point
   `SYSTEM_PROTOCOL` at it, and set `SYSTEM_URL`.
4. **Wipe old data** — `make reset` (drops the flags database).
5. **Restart and verify** — `make start`, then
   `curl -s http://localhost:5137/api/get_config`.
6. **Exploits** — update ports and paths, re-test one by hand, then run it through
   the client with `-v 3`.
7. **Sanity run** — `python3 client/start_sploit.py <EXPLOIT_PATH> --service
   <SERVICE_PORT>`, and confirm the summary shows the expected number of targets
   with our own team absent.

Mid-competition changes (IP rotation, new service ports, new flag format) only
need an edit to `config.py`: it hot-reloads, and clients pick it up on their next
attack period.

---

## 14. Security and scope

This is offensive tooling. It is intended **only** for Attack & Defense CTFs, lab
environments, and other targets you are explicitly authorized to attack.

* Only addresses listed in `TEAMS` are ever touched. There is no scanning, no
  discovery, and no target inference — if it is not in the config, it is not
  attacked.
* `--service` narrows each run to a single port, so an exploit cannot wander onto
  an unrelated service.
* `SELF_TEAMS` keeps your own infrastructure out of the target list. Fill it in
  before the game starts.
* Keep the farm on the game network. `SERVER_PASSWORD` is empty by default, which
  disables authentication entirely; anyone who can reach port 5137 could then read
  every flag you have captured.
* `TEAM_API_KEY` is your team's identity to the checksystem. It lives in `.env`,
  which is gitignored. Do not commit it, and do not paste it into issues or logs.
* The credentials that ship in `compose.yml` are development defaults. Replace
  them before running anywhere that is not an isolated lab.

Using these tools against systems outside the authorized competition scope is
illegal, and is not what this repository is for.
