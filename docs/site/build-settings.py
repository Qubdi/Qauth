#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build settings.html (the .env page) from ../CONFIGURATION.md.

    python3 build-settings.py [../CONFIGURATION.md]

The hand-written part (how .env works, the required values, the server and Compose variables) is in this file;
the long list of every other setting is read from CONFIGURATION.md so the two cannot drift.
"""

import html, re, sys
from pathlib import Path

here = Path(__file__).parent
src = Path(sys.argv[1] if len(sys.argv) > 1 else here.parent / "CONFIGURATION.md").resolve()
e = html.escape


def inline(s):
    s = e(s.strip())
    s = re.sub(
        r"\[([^\]]+)\]\([^)]*\)", r"\1", s
    )  # links to repo files do not work here: keep the words
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s


def table(head, rows, cls=""):
    th = "".join(f"<th>{h}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="table-wrap"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def c(x):
    return f"<code>{e(x)}</code>"


# ---- the list of every library setting, from CONFIGURATION.md ----
md = src.read_text()
start = md.index("## Identity and secrets")
end = md.index("## `AuthKit` options")
sections = re.split(r"^## ", md[start:end], flags=re.M)[1:]
generated, count = [], 0
for sec in sections:
    title, _, rest = sec.partition("\n")
    rows = []
    for line in rest.splitlines():
        m = re.match(r"^\| `([a-z0-9_]+)` \| (.*?) \| (.*) \|$", line)
        if not m:
            continue
        name, default, meaning = m.groups()
        meaning = re.sub(r"^Env `QAUTH_[A-Z0-9_]+`\.\s*", "", meaning)
        rows.append([c("QAUTH_" + name.upper()), inline(default), inline(meaning)])
    if not rows:
        continue
    count += len(rows)
    sid = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    generated.append(
        f'<h3 id="all-{sid}">{e(title.strip())}</h3>'
        + table(["Variable", "Default", "Meaning"], rows)
    )

must = table(
    ["Variable", "What it is"],
    [
        [
            c("QAUTH_POSTGRES_PASSWORD"),
            "The password of QAuth's own database. Letters and digits only: it is placed in a database URL, where characters such as <code>@ : / # ?</code> break it.",
        ],
        [
            c("QAUTH_SECRET_KEY"),
            "Encrypts the signing keys and the secrets you store, and keys the hashes of failed sign-ins. At least 32 characters. If it is lost or changed the stored keys and secrets cannot be read; to change it on purpose, follow the rotation steps in the repository's <code>docs/CONFIGURATION.md</code>.",
        ],
        [
            c("QAUTH_SETUP_TOKEN"),
            "The first administrator asks for this once, on the set-up form. At least 32 characters.",
        ],
    ],
)

deploy = table(
    ["Variable", "Default", "What it is"],
    [
        [
            c("QAUTH_PUBLIC_URL"),
            c("http://localhost:8080"),
            "The address people use to reach QAuth. Used in emails and for single sign-on callbacks. Set it to your real address before anyone else uses QAuth.",
        ],
        [
            c("QAUTH_COOKIE_SECURE"),
            c("false") + " here, " + c("true") + " in the image",
            "Set <code>true</code> when QAuth is served over HTTPS (production). With an <code>https</code> public address, <code>false</code> is refused.",
        ],
        [c("QAUTH_HOST_PORT"), c("8080"), "The port on the host that QAuth's pages are published on."],
        [
            c("QAUTH_HOST_BIND_ADDRESS"),
            c("127.0.0.1"),
            "The interface it listens on. Use <code>0.0.0.0</code> to reach it from other machines, only behind a firewall or proxy.",
        ],
        [
            c("QAUTH_TRUSTED_PROXIES"),
            "none",
            "Addresses or ranges of the proxies in front of QAuth, whose <code>X-Forwarded-For</code> header is believed. Set it to exactly your proxies, or clients can choose their own address.",
        ],
        [
            c("QAUTH_REDIS_URL"),
            "unset",
            "Turns on the optional Redis layer, for example <code>redis://redis:6379/0</code>. Start with <code>--profile redis</code> to get the bundled one.",
        ],
        [
            c("QAUTH_OIDC_PROVIDER_ENABLED"),
            c("false"),
            "Lets apps sign people in through QAuth with OpenID Connect. Needed for apps, groups and per-app rules.",
        ],
        [
            c("QAUTH_METRICS_TOKEN"),
            "unset",
            "At least 32 characters. Turns on <code>GET /metrics</code> for Prometheus, read with this bearer token.",
        ],
    ],
)

db = table(
    ["Variable", "Default", "What it is"],
    [
        [c("QAUTH_POSTGRES_USER"), c("qauth"), "Database user."],
        [c("QAUTH_POSTGRES_DB"), c("qauth"), "Database name."],
        [
            c("QAUTH_POSTGRES_HOST"),
            c("db"),
            "Where the database is. Change it, with the port, to use your own Postgres instead of the bundled one.",
        ],
        [c("QAUTH_POSTGRES_PORT"), c("5432"), "Its port."],
        [
            c("QAUTH_DATABASE_URL"),
            "built from the four above",
            "The full connection URL, if you prefer to set it yourself. Also read from a file with <code>QAUTH_DATABASE_URL_FILE</code>.",
        ],
        [
            c("QAUTH_REPLICA_DATABASE_URL"),
            "unset",
            "A read replica for the heavy reports and the activity log. See Scaling.",
        ],
        [
            c("QAUTH_DB_POOL_SIZE"),
            c("5"),
            "Connections kept open per process (plus <code>QAUTH_DB_MAX_OVERFLOW</code>, default 10).",
        ],
        [
            c("QAUTH_DB_STATEMENT_TIMEOUT"),
            c("60"),
            "Seconds before the database cancels a statement; <code>0</code> turns it off. Related: <code>QAUTH_DB_IDLE_IN_TRANSACTION_TIMEOUT</code>, <code>QAUTH_DB_CONNECT_TIMEOUT</code>, <code>QAUTH_DB_POOL_TIMEOUT</code>, <code>QAUTH_DB_POOL_RECYCLE</code>.",
        ],
        [
            c("QAUTH_DB_STATEMENT_CACHE_SIZE"),
            c("100"),
            "Set <code>0</code> behind PgBouncer in transaction mode.",
        ],
    ],
)

server = table(
    ["Variable", "Default", "What it is"],
    [
        [
            c("QAUTH_ROLE"),
            c("all"),
            "<code>api</code> (the API only), <code>web</code> (the pages only, forwards the rest) or <code>all</code>. The bundled compose file runs one of each; you rarely set this yourself.",
        ],
        [
            c("QAUTH_API_URL"),
            "unset",
            "For the <code>web</code> role only: where the API listens, for example <code>http://api:8080</code>.",
        ],
        [
            c("QAUTH_PREFIX"),
            c("/auth"),
            "Where the API is mounted. Must start with <code>/</code>.",
        ],
        [c("QAUTH_UI"), c("true"), "Serve the pages."],
        [c("QAUTH_UI_NAME"), c("QAuth"), "The name in the page title and header."],
        [
            c("QAUTH_UI_THEME"),
            "unset",
            "Extra CSS (theme variables), served at <code>/_ui/custom.css</code>.",
        ],
        [
            c("QAUTH_AUTO_MIGRATE"),
            c("true") + " in compose",
            "Create and update the tables at start. Right for one instance; with several copies run <code>qauth migrate</code> at deploy instead.",
        ],
        [c("QAUTH_BACKGROUND"), c("true"), "Run the background jobs in this process."],
        [
            c("QAUTH_REFRESH_IN_BODY"),
            c("false"),
            "Return the refresh token in the JSON for apps that name their <code>client_id</code>. Browsers should keep the cookie.",
        ],
        [
            c("QAUTH_INIT_ADMIN_EMAIL") + ", " + c("QAUTH_INIT_ADMIN_PASSWORD"),
            "unset",
            "Make QAuth's own administrator at start if that address has no account yet. Both or neither. Never changed afterwards.",
        ],
        [
            c("QAUTH_INIT_APP_NAME") + ", " + c("QAUTH_INIT_APP_REDIRECT_URIS"),
            "unset",
            "Register one app at start if it is not there yet (needs <code>QAUTH_OIDC_PROVIDER_ENABLED=true</code>). Addresses are comma separated.",
        ],
        [
            c("QAUTH_INIT_APP_CLIENT_ID"),
            "generated",
            "The app's id, when the deployment has to know it before QAuth runs.",
        ],
        [
            c("QAUTH_INIT_APP_LOGOUT_URIS") + ", " + c("QAUTH_INIT_APP_SCOPES"),
            "none; <code>openid profile email offline_access</code>",
            "Where the app may send people after sign-out, and the scopes it may ask for.",
        ],
        [
            c("QAUTH_INIT_APP_ADMIN_EMAIL") + ", " + c("QAUTH_INIT_APP_ADMIN_PASSWORD"),
            "unset",
            "The app's first administrator, made in the app's own pool. Both or neither.",
        ],
        [
            c("QAUTH_LOG_LEVEL"),
            c("info"),
            "<code>critical</code>, <code>error</code>, <code>warning</code>, <code>info</code> or <code>debug</code>.",
        ],
        [
            c("QAUTH_LOG_FORMAT"),
            c("text"),
            "<code>json</code> writes one JSON object per line, for log collectors.",
        ],
        [
            c("QAUTH_REPLICATED"),
            c("false"),
            "Declares several copies against one database. Needs Redis and Postgres.",
        ],
        [
            c("QAUTH_SHUTDOWN_DELAY"),
            "5 when replicated, else 0",
            "Seconds a copy answers 503 on <code>/auth/ready</code> before it stops accepting, so the load balancer drops it first.",
        ],
        [c("QAUTH_SHUTDOWN_TIMEOUT"), c("25"), "Seconds requests in flight get to finish."],
        [
            c("QAUTH_MAX_CONCURRENCY"),
            "4 × the pool",
            "Most requests in flight per process; more get an immediate 503.",
        ],
    ],
)

compose = table(
    ["Variable", "Default", "What it is"],
    [
        [c("QAUTH_IMAGE"), c("qubdi/qauth"), "The image to run."],
        [
            c("QAUTH_VERSION"),
            c("1.0.1"),
            "The image tag; the default is the release this checkout ships (<code>scripts/check_versions.py</code> keeps it in step). Pin another release here.",
        ],
        [
            c("QAUTH_MEM_LIMIT / QAUTH_CPUS"),
            c("512m") + " / " + c("2"),
            "Limits for the <code>api</code> container. <code>QAUTH_WEB_MEM_LIMIT</code> (128m) and <code>QAUTH_WEB_CPUS</code> (1) do the same for <code>web</code>, <code>QAUTH_DB_MEM_LIMIT</code> (1g) and <code>QAUTH_DB_CPUS</code> (2) for the database, <code>QAUTH_REDIS_MEM_LIMIT</code> and <code>QAUTH_REDIS_CPUS</code> for Redis.",
        ],
        [
            c("QAUTH_SUBNET"),
            c("172.30.77.0/24"),
            "The fixed network the containers share. <code>api</code> trusts the proxies on exactly this network. Change it only if it clashes with one of yours.",
        ],
        [
            c("QAUTH_SITE"),
            c(":8080"),
            "Only with the Caddy file in <code>deploy/</code>: the address Caddy serves. A host name such as <code>auth.example.com</code> turns on HTTPS.",
        ],
    ],
)

pwd = (
    "<p>QAuth's own password rules. New apps and groups start from a copy of these; an administrator can change what is saved on the "
    '<span class="ui">Password rules</span> page, and that replaces these until it is reset.</p>'
    + table(
        ["Variable", "Default", "What it is"],
        [
            [c("QAUTH_PASSWORD_MIN_LENGTH"), c("12"), "Shortest allowed password."],
            [c("QAUTH_PASSWORD_REQUIRE_CAPITAL"), c("true"), "At least one capital letter."],
            [c("QAUTH_PASSWORD_REQUIRE_NUMBER"), c("true"), "At least one digit."],
            [c("QAUTH_PASSWORD_REQUIRE_SYMBOL"), c("true"), "At least one symbol."],
            [
                c("QAUTH_PASSWORD_BLOCK_COMMON"),
                c("true"),
                "Refuse passwords on the list of common ones.",
            ],
            [c("QAUTH_PASSWORD_HISTORY"), c("0"), "How many earlier passwords cannot be reused."],
            [
                c("QAUTH_PASSWORD_MAX_AGE_DAYS"),
                "unset",
                "Force a new password after this many days (unset: never).",
            ],
        ],
    )
)

body = f"""
    <p>Every setting of QAuth lives in one file, <code>.env</code>, next to <code>docker-compose.yaml</code>. You get it by downloading <code>.env.example</code> (see <a href="getting-started.html">Getting started</a>), which has a comment on every line.</p>

    <h2 id="how">How it works</h2>
    <ul>
      <li><strong>Docker Compose reads <code>.env</code></strong> and gives the values to the containers. After you change it, run <code>docker compose up -d</code> again; the containers whose settings changed are recreated.</li>
      <li><strong>The server's own settings start with <code>QAUTH_</code></strong>. The database and port settings (<code>POSTGRES_*</code>, <code>HOST_*</code>) are read by Compose.</li>
      <li><strong>Any <code>QAUTH_</code> setting can come from a file.</strong> Use <code>QAUTH_&lt;NAME&gt;_FILE=/run/secrets/name</code> and the value is read from that file (Docker and Kubernetes secrets). Set one or the other, not both.</li>
      <li><strong>A misspelled <code>QAUTH_</code> variable stops the server</strong> with a message naming it, so a typo is never silently ignored. Check <code>docker compose logs api</code>.</li>
      <li><strong>The <code>web</code> container sees only what it needs.</strong> It holds no secret and no database address: it is not given your whole <code>.env</code>.</li>
      <li>Yes/no values accept <code>true</code>, <code>false</code>, <code>1</code>, <code>0</code>, <code>yes</code>, <code>no</code>, <code>on</code>, <code>off</code>. Lists are separated by commas, for example <code>10.0.0.0/8,192.168.0.0/16</code>.</li>
    </ul>
    <div class="callout warn"><span class="label">Keep it private</span>
      <p>Never commit <code>.env</code> or paste it into a ticket. It holds the secrets that protect your signing keys. Back up <code>QAUTH_SECRET_KEY</code> together with your database backups.</p></div>

    <h2 id="required">The three you must set</h2>
    <p>The server refuses to start while any of them is missing or still holds the <code>CHANGE_ME</code> placeholder from <code>.env.example</code>. Make each with <code>openssl rand -hex 24</code>.</p>
    {must}

    <h2 id="deploy">Where and how it is reached</h2>
    {deploy}

    <h2 id="db">Database</h2>
    <p>The bundled Postgres needs no change. These are for using your own database or tuning the connections.</p>
    {db}

    <h2 id="passwords">Password rules</h2>
    {pwd}

    <h2 id="server">Server behaviour</h2>
    {server}

    <h2 id="compose">Image, limits and network (Compose)</h2>
    <p>Read by Compose and <code>run.sh</code>, not by the server.</p>
    {compose}

    <h2 id="all">Every other setting</h2>
    <p>These {count} settings are all optional and have defaults that suit one machine. Each is an environment variable named <code>QAUTH_</code> plus the name in capitals. Times are in seconds unless a unit is shown.</p>
    {"".join(generated)}
"""

tpl = (here / "getting-started.html").read_text()
head = tpl[: tpl.index('<div class="frame')]
head = re.sub(r"<title>.*?</title>", "<title>Settings (.env) · QAuth docs</title>", head)
head = re.sub(
    r'<meta name="description" content=".*?">',
    '<meta name="description" content="Every setting of the QAuth .env file: what is required, what each variable does and its default.">',
    head,
)
nav = (
    re.search(r'<nav class="sidenav".*?</nav>', tpl, re.S)
    .group(0)
    .replace(' aria-current="page"', "")
)
nav = re.sub(r'(<a href="settings\.html")', r'\1 aria-current="page"', nav)
foot = tpl[tpl.index("</main>") + len("</main>") :]
head = head.replace(
    "</head>",
    "<style>.table-wrap td:first-child{white-space:nowrap}.table-wrap td:first-child code{white-space:nowrap}</style>\n</head>",
)
page = (
    head + '<div class="frame has-toc">\n  ' + nav + '\n  <main class="doc" id="main">\n'
    '    <p class="crumbs"><a href="index.html">QAuth docs</a> / Settings (.env)</p>\n'
    "    <h1>Settings (.env)</h1>\n"
    '    <p class="lead">What goes in the <code>.env</code> file: the three values you must set, and every optional setting with its default.</p>'
    + body
    + "\n  </main>"
    + foot
)
(here / "settings.html").write_text(page)
print(f"settings.html: {count} generated settings")
