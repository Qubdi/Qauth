<!-- SPDX-License-Identifier: Apache-2.0 -->
# Running several copies of one instance

One server process has a limit. A larger installation runs several copies of the `qauth-server` image against the same database, behind a load balancer, so capacity grows by adding copies. **Redis is mandatory** for this: the copies share their fast state and take turns at background jobs through it. One copy needs no Redis.

## What you need

- one Postgres (the same for every copy), and one Redis;
- the same `QAUTH_SECRET_KEY` on every copy;
- `QAUTH_REPLICATED=true` and `QAUTH_REDIS_URL=redis://...` on every copy. The server refuses to start with `QAUTH_REPLICATED=true` and no Redis, or on SQLite;
- a load balancer that sends requests only to copies that answer `GET /auth/ready` with 200;
- the real client address: list the balancer's address range in `QAUTH_TRUSTED_PROXIES`, and the copies read `X-Forwarded-For` from it and from nobody else. Without it every sign-in looks like it comes from the balancer, and the per-address limits and the "new address" notices become useless.

**The prefix and the port are written into these files.** `QAUTH_PREFIX` (default `/auth`) and `QAUTH_PORT` (default `8080`) are the server's settings, but `deploy/haproxy.cfg` (the `/auth/ready` check at line 32 and `qauth:8080` at line 35, and `bind :8080`) and the probes in `deploy/kubernetes/qauth.yaml` (`/auth/health`, `/auth/ready`, `/auth/live` and `containerPort`/`targetPort` 8080) do not read them. If you change either setting, edit those lines to match (and `deploy/Caddyfile` and the Service `targetPort` if you use them), or the load balancer and Kubernetes will mark every copy as down. The image's own `HEALTHCHECK` does follow both settings.

Compression: `deploy/Caddyfile` turns on `encode zstd gzip` (the UI scripts and styles are about 264 KB uncompressed). `deploy/haproxy.cfg` does not compress; if you use HAProxy in front of the pages, add `compression algo gzip` and `compression type text/html text/css application/javascript application/json` to its frontend, or let a CDN do it.

Ready-made examples: [`deploy/docker-compose.replicas.yml`](../deploy/docker-compose.replicas.yml) with [`deploy/haproxy.cfg`](../deploy/haproxy.cfg) (three copies on one machine), and the manifests in [`deploy/kubernetes/`](../deploy/kubernetes/) (apply `qauth-config.yaml`, then `qauth-migrate-job.yaml`, then `qauth.yaml`). The Compose example is run by the checks at the end of this page; the Kubernetes manifests follow the same settings but have not been run on a cluster yet, so read them as a starting point.

```bash
docker compose -f deploy/docker-compose.replicas.yml --env-file .env up --build -d --scale qauth=3
```

## What is shared, and what each copy holds

| Where | What |
|---|---|
| Postgres (the source of truth) | accounts, sessions, tokens, keys, settings, the security log, the email outbox |
| Redis, on top of Postgres | failed-sign-in counters and rate limits, one-time marks (a second step works once, an invitation is used once), the cache of "is this session still valid", and which copy runs each background job. Lockout and rate-limit state is written to Redis only while it is up, so a Redis restart clears the counters and lockouts it held (they are not mirrored to Postgres); everything else here can be rebuilt from Postgres. If Redis is unreachable the copies use Postgres for the same jobs after a few seconds (`redis_cooldown`), and `/auth/health` for administrators says "degraded" |
| In each copy's memory | the few things below. A copy that changes one of the first three **tells the others through Redis, and they forget it at once**; the times in the table are what applies if that message is lost |

| Held in memory | Told at once by the copy that changes it | Stale for at most, if the message is lost |
|---|---|---|
| Websites an app allows to call the API (CORS); turning an app on or off | yes | 10 s |
| Roles an administrator defined | yes | 10 s |
| The table of signing keys (a rotation or a retirement) | yes | 60 s; an unknown key id forces a re-read within 5 s, so a token signed with a new key is never refused for long |
| A single sign-on provider's own documents (discovery, keys) | no: the provider's, not ours | 1 h and 10 min |
| Counts on the health page and in metrics | no | 30 s |

Every copy listens for those announcements whatever `QAUTH_BACKGROUND` says. The announcement is sent after the change is committed, so a copy that reads again sees the new state; it is best effort, and a copy that loses its connection to Redis forgets all three once when it comes back. The admin Health page shows "Changes from other copies: listening" (or "not listening", or "this copy only" without Redis). Checked live with two copies by `scripts/invalidation-live.sh`: allowing a website through one copy was seen by the other 0.4 s later.

A test (`tests/core/test_process_memory.py`) pins the times, so a longer cache cannot be added by accident, and `tests/core/test_invalidation.py` covers the announcements, a lost one and a lost connection.

## Background jobs run once, not once per copy

Each copy runs the same jobs: send queued email (every 20 s), deliver security-log events (30 s) and people events to apps (15 s), look at verified email domains again (hourly) and tidy up (every 6 h). With `QAUTH_REPLICATED=true` each tick of each job is first claimed through the shared store, so one copy runs it and the others skip it. The jobs are also safe if two copies do run one (the outbox claims rows with `SKIP LOCKED`, each log sink has a locked cursor, tidying is idempotent), so a Redis outage that makes two copies claim the same tick costs a little duplicate work and nothing else. To run them on a dedicated copy only, set `QAUTH_BACKGROUND=false` on the others.

## Migrations and upgrades

- Run `qauth migrate` once per release, before the new copies start: a Job (Kubernetes), the `migrate` service (the Compose example), or `docker compose run --rm qauth qauth migrate`. Keep `QAUTH_AUTO_MIGRATE=false` on the copies.
- If copies do migrate at start anyway, a Postgres advisory lock lets one run at a time; the others wait and then find nothing to do (`REPLICAS=2 scripts/e2e-ui.sh` starts two copies at the same moment against an empty database).
- **Rolling upgrade rule.** Migrate first, then replace the copies one by one, so for a while the new schema runs under old and new copies. From the first release, a migration must therefore work with the previous release still running: add tables and columns (nullable or with a default), and remove or rename only one release after nothing reads them. A release that cannot keep that rule says so in its release notes ("stop all copies first"). Before the first release some migrations (for example 0010, which drops application roles) do not follow it.

## Keys and secrets

`QAUTH_SECRET_KEY` is the same on every copy. Rotating a **signing key** (the Signing keys page, or its schedule) can be done on any copy; see the table above for how fast the others follow. Rotating the **server secret** (`qauth rotate-secret`, [CONFIGURATION.md](CONFIGURATION.md)) needs every copy to know both keys while it runs:

A copy writes under its current key and reads with both, so a roll in which some copies hold only the old key and others already write under the new one would leave the old ones unable to read what the new ones wrote. Teach every copy the new key before any copy uses it:

1. Set `QAUTH_SECRET_KEY=<old>` and `QAUTH_SECRET_KEY_PREVIOUS=<new>` everywhere, and roll the copies one by one. Every copy can now read both keys and still writes under the old one.
2. Swap them (`QAUTH_SECRET_KEY=<new>`, `QAUTH_SECRET_KEY_PREVIOUS=<old>`) and roll again. Copies on either side of this roll read everything.
3. Run `qauth rotate-secret --yes` once.
4. Remove `QAUTH_SECRET_KEY_PREVIOUS` and roll once more.

If you can stop every copy for a moment, the shorter steps in [CONFIGURATION.md](CONFIGURATION.md) apply as they are.

## Database connections

Each copy keeps up to `QAUTH_DB_POOL_SIZE + QAUTH_DB_MAX_OVERFLOW` (5 + 10) connections. **copies x that, plus the migration job and your own tools, must stay under Postgres `max_connections`.** Three copies need 45; the Compose example sets `max_connections=100`. Lower the two settings, not the number of copies, when the database is the smaller side.

**Connection poolers.** Behind PgBouncer (or any pooler) in *transaction* mode, set `QAUTH_DB_STATEMENT_CACHE_SIZE=0`: asyncpg's prepared statements live on one server connection, which a transaction-mode pooler hands to someone else. Session mode needs nothing. Keep the pooler's pool at or above the copies' `QAUTH_DB_POOL_SIZE + QAUTH_DB_MAX_OVERFLOW` and run migrations (`qauth migrate`) straight against Postgres, not through the pooler, because they take a session-level advisory lock.

**Seeing slow queries.** The Compose files start Postgres with `pg_stat_statements` preloaded and `log_min_duration_statement=1000` (statements over one second reach the log). Run `CREATE EXTENSION pg_stat_statements;` once in the database, then read `pg_stat_statements` ordered by `total_exec_time`. On a managed Postgres, enable the same two settings in its parameter group.

Postgres and Redis are single points of failure for the instance: use managed, highly available services for both, and your provider's failover for the database.

## A read replica for the heavy reads

Set `QAUTH_REPLICA_DATABASE_URL` (a replica of the same kind of database, for example `postgresql+asyncpg://...@replica/qauth`) and the copies send the **heavy read-only admin queries** there: the reports (`GET /auth/admin/reports`, `/auth/admin/projects/{id}/reports`), the activity log (`GET /auth/admin/audit`, `/auth/admin/projects/{id}/audit`) and `GET /metrics`. These scan and aggregate the security log, which is the biggest table, and a few seconds of delay does no harm.

**Only those.** Everything else stays on the primary, on purpose:

- Signing in, refreshing, revoking, changing anything: they write.
- Checking a session or a token (`/auth/me`, `/auth/introspect`, every request that carries a token): they also write (the time a session was last used, the counters that limit wrong guesses), and a replica's lag would make a just-revoked session look valid.
- The public signing keys (`/auth/jwks`): the key table is cached in each copy's memory, so a replica would save nothing.
- Exporting the log: an export is itself written to the log.

**A replica that is behind is never used.** One copy writes the current time to the primary every 2 seconds (a single row; with several copies they take turns). Every copy reads that row from the replica. If the replica is unreachable, if the row it holds is older than `QAUTH_REPLICA_MAX_LAG` seconds (5), or if none has arrived yet, those reads go to the primary, and they return to the replica when it has caught up. This measures the real lag whatever the replication is (streaming replicas, a managed read replica) and whether or not the primary is busy. It assumes the machines' clocks agree to within a second or so (NTP). The admin Health page shows the replica's state ("ok", "lagging", "down", "starting") and its lag.

**What you notice.** The activity log and the reports can be a few seconds behind: after an action, the log may show it only after the replica has caught up (at most `QAUTH_REPLICA_MAX_LAG` seconds, usually well under one). The replica's connections are read-only at the database (`default_transaction_read_only`), so a write sent there by mistake fails instead of changing anything. If a replica fails during a request that was already sent to it, that request fails; the next one goes to the primary once the monitor has noticed (within 2 seconds).

Give each copy a few connections more for the replica (it keeps its own pool of the same size). Set it up with [`deploy/docker-compose.read-replica.yml`](../deploy/docker-compose.read-replica.yml), an overlay on the several-copies example with a real Postgres streaming replica. `scripts/replica-live.sh` checks it end to end: the reports run on the replica while it is fresh (270 scans of the log on the replica for 30 reports), go to the primary when its replay is paused and the lag passes the limit, still answer when it is stopped, and return when it is back.

## Health, readiness and stopping a copy

| Endpoint | Answers 200 when | Use it for |
|---|---|---|
| `GET /auth/live` | the process answers; the database is not asked | liveness; Docker `HEALTHCHECK` |
| `GET /auth/health` | the copy is alive (503 if it cannot reach Postgres) | a check that includes the database |
| `GET /auth/ready` | the copy should get requests: not draining, and Postgres reachable | the load balancer, Kubernetes `readinessProbe` |

When a copy gets SIGTERM it first answers `/auth/ready` with 503 for `QAUTH_SHUTDOWN_DELAY` seconds (5 when replicated, 0 otherwise) while still serving, so the balancer takes it out of rotation; then it stops accepting, lets requests in flight finish for up to `QAUTH_SHUTDOWN_TIMEOUT` seconds (25), stops its jobs and closes its connections. A second SIGTERM during the wait stops it at once. Give the container a grace period longer than both (45 s in the examples), and probe often enough that the balancer notices in under the delay (every 2 s in the examples).

## Several `api` copies, with Caddy in front

The default `docker-compose.yaml` runs the image twice: `api` (`QAUTH_ROLE=api`) and `web` (`QAUTH_ROLE=web`, the pages; see [SERVER.md](SERVER.md), "One image, two services"). Out of the box `web` is the published address and forwards the API paths to the one `api` copy: fine for one machine and one copy. For more copies, or for HTTPS, put a reverse proxy in front instead: [Caddy](https://caddyserver.com/), set up in [`deploy/Caddyfile`](../deploy/Caddyfile).

```
browser -> caddy (TLS, QAUTH_HOST_PORT) -+-> api x N : /auth/*, /metrics, POST /_ui/qr   -> db, redis
                                   +-> web x N : everything else
```

```bash
docker compose -f docker-compose.yaml -f deploy/docker-compose.caddy.yml -f deploy/docker-compose.split-replicas.yml \
  --profile redis up -d --scale api=3
```

Add `-f docker-compose-build.yaml` and `--build` to build the image from this checkout. Without `split-replicas.yml` the same layout runs one `api` copy.

| Piece | What it does |
|---|---|
| `deploy/docker-compose.caddy.yml` | adds `caddy` on `QAUTH_HOST_PORT` and stops publishing `web`; neither `api` nor `web` is reachable from outside |
| `deploy/Caddyfile` | sends the API paths (`QAUTH_PREFIX`, default `/auth`, plus `/metrics` and `POST /_ui/qr`) to `api` and the rest to `web`; Docker's DNS lists the copies and Caddy looks the names up again every 2 s, so `--scale` up or down needs no restart; a request that cannot reach a copy is tried on the next one for up to 3 s, and a copy that answers 502, 503 or 504 is left out for 10 s |
| `deploy/docker-compose.split-replicas.yml` | `migrate` runs once and exits before any `api` copy starts (copies keep `QAUTH_AUTO_MIGRATE=false`); sets `QAUTH_REPLICATED=true` and `QAUTH_REDIS_URL` on the copies; Redis comes from `--profile redis` |

- **Client address.** Caddy does not believe an `X-Forwarded-For` a client sends; it sets one from the connection. `api` trusts the compose network only: it has a fixed subnet, `QAUTH_SUBNET` (default `172.30.77.0/24`, change it if it clashes), and `QAUTH_TRUSTED_PROXIES` on `api` is that subnet. Your own proxy or load balancer in front of Caddy is a different matter: Caddy would then see its address, not the person's (set `trusted_proxies` in the Caddyfile's global block).
- **HTTPS.** Set `QAUTH_SITE=auth.example.com` (default `:8080`, plain HTTP), `QAUTH_PUBLIC_URL=https://auth.example.com` and `QAUTH_COOKIE_SECURE=true`, publish ports 80 and 443 on `caddy`, and keep Caddy's `/data` in a volume instead of the `tmpfs`, so certificates survive a restart. The name must point at the machine and port 80 must be reachable for the certificate challenge. This part has not been run here.
- **`web` copies.** It holds no state and no secret key (compose gives it only the few settings it needs, not your `.env`), so it scales with `--scale web=2` (together with `split-replicas.yml`, which drops the fixed container names `qauth-api` and `qauth-web` that the base file sets; without it Compose refuses to scale a service that has a `container_name`); Caddy spreads requests over its copies the same way.
- **Pool size.** Each `api` copy keeps up to `QAUTH_DB_POOL_SIZE` + `QAUTH_DB_MAX_OVERFLOW` connections (15 by default): copies x 15 must stay under Postgres `max_connections` (100 in the Compose `db`, check yours).
- **Stopping a copy.** As above: it answers `/auth/ready` with 503 for `QAUTH_SHUTDOWN_DELAY` seconds, finishes its requests, then exits. Caddy has no health probe of its own here: it drops a stopped copy when Docker's DNS stops listing it (within about 2 s) and retries the request elsewhere meanwhile.
- **Kubernetes.** Use an Ingress with the same path rules instead of Caddy (API paths to an `api` Service, the rest to a `web` Service). The manifests in [`deploy/kubernetes/`](../deploy/kubernetes/) still run one Deployment with `QAUTH_ROLE=all` and were not changed.

## Check it yourself

- `scripts/split-live.sh` starts the Caddy layout above with three `api` copies, signs people in from six threads, stops one copy with SIGTERM and kills another with SIGKILL, and sends a sign-in with a forged `X-Forwarded-For` to check the audit log did not take it. It exits 1 if a graceful stop lost a sign-in or the forged address was believed. In the last run (three copies, 10 s per phase): all copies up, 329 sign-ins succeeded and none failed; one copy stopped, 306 succeeded and none failed; one copy killed, 309 succeeded and 3 failed (HTTP 502); the forged address was not believed. `NO_BUILD=1` uses the image `qubdi/qauth:local` that is already built.
- `scripts/replicas-live.sh` starts the Compose example with three copies, signs people in continuously from six threads, stops one copy with SIGTERM and kills another with SIGKILL. In the last run (three copies, 12 s per phase): with all copies up, 322 sign-ins succeeded and none failed; while one copy was stopped with SIGTERM, 223 succeeded and **none failed**; after another was killed with SIGKILL, 229 succeeded and 3 failed (`502`: the requests that copy was holding).
- `REPLICAS=2 scripts/e2e-ui.sh` runs the whole browser suite (28 tests) against two copies behind the balancer, with Redis, the copies migrating at the same moment.
- `server/tests/test_replicas.py`: Redis is required, jobs take turns, a stopping copy drains, `/auth/ready` and `/auth/health` differ while draining. `server/tests/test_replica.py`: the replica is used only while its heartbeat is fresh.
- `scripts/invalidation-live.sh`: two real copies with Redis; a change through one is seen by the other at once. `scripts/replica-live.sh`: a real Postgres streaming replica (see above).
- `bash scripts/load.sh compare` measures throughput with 1, 2 and 4 copies behind the balancer, and `bash scripts/load.sh perf` how many requests of each kind one copy takes ([PERFORMANCE.md](PERFORMANCE.md)); both write an HTML report, `scripts/load/results/report.html` (what held, charts of the 95th percentile, every run). `bash scripts/load.sh quick` is a short run to see that it works, `bash scripts/load.sh report` redraws the page from the last results, and environment variables change the plan (copies, load levels, CPU and memory per copy, seconds per level; the header of the script lists them).

## What adding copies buys

Measured with `bash scripts/load.sh compare` on one 6-core machine that also ran the load generator, the balancer, Postgres 19 and Redis 8: every copy limited to 0.5 CPU and 512 MB, 30 s per level, 98 % token checks and 2 % sign-ins (password hashing). "Offered" is requests per second. **pass** means no errors, no dropped requests, token-check p95 under 500 ms and sign-in p95 under 1.5 s. Each cell shows the token-check p95 and the sign-in p95. A level that fails ends the climb for that setup.

| Copies | 20 req/s | 40 req/s | 80 req/s | 160 req/s |
|---|---|---|---|---|
| 1, Postgres only | pass, 87 ms / 0.97 s | pass, 275 ms / 0.92 s | fail, 2.6 s / 3.3 s, 73 dropped | |
| 1, with Redis | pass, 45 ms / 0.31 s | pass, 182 ms / 0.95 s | fail, 3.2 s / 5.4 s, 17 % errors | |
| 2, with Redis | pass, 29 ms / 0.37 s | pass, 34 ms / 0.37 s | pass, 68 ms / 0.73 s | fail, 1.4 s / 3.2 s, 52 dropped |
| 4, with Redis | pass, 21 ms / 0.22 s | pass, 21 ms / 0.40 s | pass, 26 ms / 0.37 s | pass, 39 ms / 0.45 s |

What it says, and what it does not:

- **Capacity grows with the copies.** One copy held 40 req/s and not 80; two held 80 and not 160; four held 160, the highest level tried, with a token-check p95 of 39 ms where one copy was already in seconds. Doubling the copies about doubled the load held.
- **Redis is for coordination, not speed.** One copy held the same 40 req/s with and without it (a little faster at light load, with errors earlier when overloaded). It is mandatory for several copies because they share their fast state and take turns at jobs through it. How many requests one copy takes per kind of request, with and without Redis, is in [PERFORMANCE.md](PERFORMANCE.md).
- **This is one shared machine.** The load generator, balancer, Postgres and Redis shared six cores with the copies, so these figures describe this machine, not a limit of the product, and they vary by 30 % or more from run to run. Size the database together with the copies (connections above), and measure on your own hardware.

Reproduce the table with `bash scripts/load.sh compare` (about 30 to 40 minutes); one cell is `REPLICAS=2 USERS=2400 CPUS=0.5 MEM=512m DURATION=30s bash scripts/load.sh one` (USERS / 30 = offered req/s). The raw rows are in `scripts/load/results/summary.csv`.
