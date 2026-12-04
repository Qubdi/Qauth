<!-- SPDX-License-Identifier: Apache-2.0 -->
# How many requests it takes

`bash scripts/load.sh perf` answers "how many requests can the server take?" one kind of request at a time: sign-in, sign-out, session checks, token validation and the rest. For each kind, 48 clients send that request one after the other, as fast as the server answers, for 20 seconds (the first 3 are not counted). The figure is the requests per second the server completed **without an error**; p95 is how long the slowest 5 % of them took. The result is a page, `scripts/load/results/report.html`, with a bar chart and a table.

## What was measured

One copy of the server limited to **1 CPU and 2 GB**, Postgres 19 and (in the second column) Redis 8 on the same machine, with the load generator and the balancer on it too (a 6-core laptop). The sessions the requests use are made directly by the same code a sign-in uses, so only the sign-in row pays for password hashing.

| Request | Postgres only: req/s | p95 | With Redis: req/s | p95 |
|---|---|---|---|---|
| Health check (`GET /auth/health`) | 1,041 | 104 ms | 1,203 | 88 ms |
| Sign-in page settings (`GET /auth/config`) | 314 | 392 ms | 492 | 282 ms |
| Public signing keys (`GET /auth/jwks`) | 1,899 | 68 ms | 2,165 | 56 ms |
| Who am I (session check) (`GET /auth/me`) | 258 | 434 ms | 242 | 334 ms |
| Is this token valid (`POST /auth/introspect`) | 246 | 435 ms | 232 | 417 ms |
| List my devices (`GET /auth/sessions`) | 378 | 278 ms | 198 | 619 ms |
| Renew access (`POST /auth/refresh`) | 311 | 268 ms | 194 | 496 ms |
| List people (administrator) (`GET /auth/admin/users, 50 at a time`) | 223 | 340 ms | 130 (2.57 % errors) | 569 ms |
| Sign out (`POST /auth/logout`) | 204 | 509 ms | 145 | 721 ms |
| Sign in with a password (`POST /auth/login`) | 6.6 | 3.1 s | 6.6 | 3.7 s |

## Reading the numbers

- **Sign-in is slow on purpose.** A password hash is the work that makes a stolen database hard to crack, so one CPU does about 6 to 7 sign-ins a second. Everything else is 20 to 300 times faster. Sign-in capacity grows only by adding CPU: copies, or a bigger limit per copy.
- **Sign-in needs memory.** Each hash being computed holds about 64 MiB (argon2's default). With many sign-ins at once a copy needs room for several of them. At 512 MB a copy was killed for lack of memory within seconds of taking sign-ins flat out (the report flags it as "out of memory"). At 1 GB it held when sign-ins ran alone, but once a copy at 1 GB failed almost every sign-in after the other kinds of request had run before it (we did not confirm the cause). Give a copy 2 GB or more if it takes many sign-ins, and keep the number of sign-ins in flight bounded with the per-address rate limit.
- **2 CPUs and 2 GB, measured on its own** (the published image 1.0.1 with its default settings, sign-in only, a 6-core laptop): the most it completes is about **12 to 13 sign-ins a second**. Up to about 10 a second the slowest 5 % take 150 ms or less; at 12 they queue (p95 about 0.8 s); from about 15 a second requests wait out the 5-second limit and get a 503. So 4 to 6 a second leaves about twice the room for a burst. CPU is the limit, not memory: the container peaked at 203 % CPU and 395 MiB. With 4 CPUs and `QAUTH_PASSWORD_HASH_CONCURRENCY=8` it reached about 23 a second (CPU 410 %), and offered 40 or 50 a second it completed fewer (16 to 18), so keep the offered rate under the limit. The cost is mostly the hash: argon2's defaults (3 passes, 64 MiB, 4 lanes) take about 115 ms of CPU each, against about 14 ms for 2 passes, 19 MiB and 1 lane, which QAuth does not offer as a setting.
- **Session checks and token validation: about 250 a second per CPU** (`/auth/me`, `/auth/introspect`). These look the session and the person up on every call, so they are limited by the CPU and by Postgres together. An app that validates a token itself with the public keys (`/auth/jwks`, 2,000 a second here, fetched rarely and cached by the app) does not ask the server at all: see [TOKEN-CONTRACT.md](TOKEN-CONTRACT.md).
- **Redis does not make one copy faster.** The two columns are the same within the run-to-run noise of a shared laptop, and several operations were slower with Redis in this run. Redis is there so that copies can share their fast state and take turns at jobs ([SCALING.md](SCALING.md)), not for speed on one copy. The steady-load runs in SCALING.md show what several copies buy.
- **The noise is large.** The same setup measured twice on this machine differed by 30 % or more. Compare orders of magnitude, not the last digit, and run it on your own hardware.

## Run it yourself

```bash
bash scripts/load.sh perf                   # all ten kinds of request, on one copy, without and with Redis (about 15 minutes)
bash scripts/load.sh perf quick             # three of them, short
OPS="me login" bash scripts/load.sh perf    # only these
REPLICAS_LIST="1 2 4" CPUS_LIST=1 bash scripts/load.sh perf     # the same with 1, 2 and 4 copies (Redis is on for several)
```

Choose with `OPS` from `health config jwks me introspect sessions refresh admin_users logout login`; `CPUS_LIST`, `MEM_LIST`, `DURATION` and `OPS_VUS` (clients, 48; sign-in uses `LOGIN_VUS`, 16) change the plan. The header of `load.sh` lists everything.

What each one sends: `health` `GET /auth/health`; `config` the public sign-in page settings; `jwks` the public signing keys; `me` the signed-in person (`GET /auth/me`); `introspect` `POST /auth/introspect` with the shared secret, the call other services make; `sessions` the person's signed-in devices; `refresh` a refresh token for new tokens (each client keeps its own session going); `admin_users` an administrator's list of 50 people; `logout` signs a session out (one session is used up per request, so it runs until 4,000 prepared sessions are used); `login` `POST /auth/login` with a password.
