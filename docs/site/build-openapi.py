#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build openapi.html (the API reference page) from ../openapi.json (the route reference that the API test keeps up to date).

    python3 build-openapi.py [../openapi.json]

Writes openapi.html and a copy of openapi.json next to this file. Static output, no script needed to read it.
"""

import html, json, re, shutil, sys
from pathlib import Path

here = Path(__file__).parent
src = Path(sys.argv[1] if len(sys.argv) > 1 else here.parent / "openapi.json").resolve()
spec = json.loads(src.read_text())
schemas = spec.get("components", {}).get("schemas", {})
e = html.escape

# ---- how the first path segment after /auth is grouped (order is the page order) ----
GROUPS = [
    (
        "signin",
        "Sign in and your account",
        "Register, sign in, renew and end sessions, change a password or email, reset a password.",
        "login logout logout-all refresh register step-up sessions me change-password email-change confirm-email-change "
        "forgot-password reset-password verify-email resend-verification bootstrap impersonation",
    ),
    (
        "twostep",
        "Two-step verification and passkeys",
        "Authenticator app, security keys and passkeys.",
        "mfa webauthn passkey",
    ),
    (
        "sso",
        "Company sign-in (single sign-on)",
        "Sign in through an external identity provider.",
        "sso",
    ),
    (
        "oidc",
        "OpenID Connect provider",
        "What an app uses when people sign in on QAuth's pages.",
        "oidc",
    ),
    ("tokens", "Invitations and API tokens", "", "invitations api-tokens"),
    ("apps", "Apps and groups", "Per-app settings, people and keys.", "projects"),
    (
        "scim",
        "Directory sync (SCIM 2.0)",
        "For Microsoft Entra ID, Okta and similar. Uses a SCIM token.",
        "scim",
    ),
    (
        "service",
        "Service",
        "Health, keys, token checks and public settings.",
        "health config jwks introspect",
    ),
    (
        "admin",
        "Administration",
        "Needs an administrator and, for sensitive changes, a fresh confirmation (step-up).",
        "admin",
    ),
]
seg_group = {s: g[0] for g in GROUPS for s in g[3].split()}

ACR = {"oidc": "OIDC", "scim": "SCIM", "sso": "SSO"}


def ref_name(r):
    return r.rsplit("/", 1)[-1]


def resolve(s):
    return schemas.get(ref_name(s["$ref"]), {}) if "$ref" in s else s


def typ(s, depth=0):
    if not s:
        return "any"
    if "$ref" in s:
        return ref_name(s["$ref"])
    if "anyOf" in s or "oneOf" in s:
        parts = [typ(x, depth + 1) for x in s.get("anyOf", s.get("oneOf"))]
        parts = [p for p in parts if p != "null"] + (["null"] if "null" in parts else [])
        return " or ".join(parts)
    t = s.get("type", "any")
    if t == "array":
        return "list of " + typ(s.get("items", {}), depth + 1)
    if "enum" in s:
        return " | ".join(json.dumps(v) for v in s["enum"])
    extra = []
    if "format" in s:
        extra.append(s["format"])
    for k, label in (("minLength", "min"), ("maxLength", "max")):
        if k in s:
            extra.append(f"{label} {s[k]}")
    return t + (f" ({', '.join(extra)})" if extra else "")


def field_table(s, rows_label="Field"):
    s = resolve(s)
    props = s.get("properties")
    if s.get("type") == "array":
        return f"<p>List of <code>{e(typ(s.get('items', {})))}</code>.</p>"
    if not props:
        return f"<p><code>{e(typ(s))}</code></p>"
    req = set(s.get("required", []))
    body = ""
    for name, p in props.items():
        d = p.get("description", "")
        if "default" in p:
            d = (d + " " if d else "") + f"Default <code>{e(json.dumps(p['default']))}</code>."
        body += (
            f"<tr><td><code>{e(name)}</code></td><td><code>{e(typ(p))}</code></td>"
            f"<td>{'yes' if name in req else ''}</td><td>{e(d)}</td></tr>"
        )
    return (
        f'<div class="table-wrap"><table><thead><tr><th>{rows_label}</th><th>Type</th><th>Required</th><th>Notes</th></tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def schema_ref_title(s):
    return f"<code>{e(typ(s))}</code>"


def endpoint(path, method, op):
    auth = op.get("security")
    badge = (
        '<span class="badge warn">signed in</span>'
        if auth
        else '<span class="badge ok">public</span>'
    )
    if auth and any("HTTPBearer" not in x for x in auth):
        pass
    out = [
        f'<details class="ep" id="{e(op["operationId"])}"><summary>'
        f'<span class="m m-{method}">{method.upper()}</span> <code class="p">{e(path)}</code> '
        f'<span class="sum">{e(op.get("summary", ""))}</span> {badge}</summary><div class="epbody">'
    ]
    if op.get("description"):
        out.append(f"<p>{e(op['description'])}</p>")
    params = op.get("parameters", [])
    if params:
        rows = "".join(
            f"<tr><td><code>{e(p['name'])}</code></td><td>{e(p['in'])}</td><td><code>{e(typ(p.get('schema', {})))}</code></td>"
            f"<td>{'yes' if p.get('required') else ''}</td><td>{e(p.get('description', ''))}</td></tr>"
            for p in params
        )
        out.append(
            '<h4>Parameters</h4><div class="table-wrap"><table><thead><tr><th>Name</th><th>In</th><th>Type</th><th>Required</th>'
            f"<th>Notes</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    rb = op.get("requestBody")
    if rb:
        for ctype, c in rb.get("content", {}).items():
            out.append(f"<h4>Request body <small>{e(ctype)}</small></h4>")
            out.append(
                f"<p>{schema_ref_title(c.get('schema', {}))}</p>"
                if "$ref" in c.get("schema", {})
                else ""
            )
            out.append(field_table(c.get("schema", {})))
    resp = ""
    for code, r in op.get("responses", {}).items():
        if code == "422":
            continue
        sch = next((c.get("schema") for c in r.get("content", {}).values()), None)
        resp += (
            f"<tr><td><code>{e(code)}</code></td><td>{e(r.get('description', ''))}</td>"
            f"<td>{schema_ref_title(sch) if sch else ''}</td></tr>"
        )
    if resp:
        out.append(
            '<h4>Responses</h4><div class="table-wrap"><table><thead><tr><th>Status</th><th>Meaning</th><th>Body</th></tr></thead>'
            f"<tbody>{resp}</tbody></table></div>"
        )
    out.append("</div></details>")
    return "".join(x for x in out if x)


# ---- collect ----
by_group = {g[0]: [] for g in GROUPS}
for path, ops in spec["paths"].items():
    parts = path.split("/")
    seg = parts[2] if len(parts) > 2 else ""
    gid = seg_group.get(seg, "service")
    for method, op in ops.items():
        by_group[gid].append((path, method, op))

ORDER = {"get": 0, "post": 1, "put": 2, "patch": 3, "delete": 4}
main = []
count = sum(len(v) for v in by_group.values())
for gid, title, intro, _ in GROUPS:
    items = by_group[gid]
    if not items:
        continue
    main.append(f'<h2 id="{gid}">{e(title)}</h2>')
    if intro:
        main.append(f"<p>{e(intro)}</p>")
    if gid == "admin":
        subs = {}
        for it in items:
            subs.setdefault(it[0].split("/")[3], []).append(it)
        for sub, its in sorted(subs.items()):
            main.append(
                f'<h3 id="admin-{e(sub)}">{e(" ".join(ACR.get(w.lower(), w) for w in sub.replace("-", " ").capitalize().split()))}</h3>'
            )
            main += [endpoint(*i) for i in sorted(its, key=lambda i: (i[0], ORDER[i[1]]))]
    else:
        main += [endpoint(*i) for i in sorted(items, key=lambda i: (i[0], ORDER[i[1]]))]

# ---- page shell, taken from an existing page so the header, menu and footer stay identical ----
tpl = (here / "getting-started.html").read_text()
head = tpl[: tpl.index('<div class="frame')]
head = re.sub(r"<title>.*?</title>", "<title>API reference · QAuth docs</title>", head)
head = re.sub(
    r'<meta name="description" content=".*?">',
    '<meta name="description" content="Every route of the QAuth HTTP API: what it takes, what it returns and who may call it.">',
    head,
)
nav = re.search(r'<nav class="sidenav".*?</nav>', tpl, re.S).group(0)
nav = nav.replace(' aria-current="page"', "")
nav = re.sub(r'(<a href="openapi\.html")', r'\1 aria-current="page"', nav)
foot = tpl[tpl.index("</main>") + len("</main>") :]
foot = re.sub(
    r'<aside class="toc".*?</aside>',
    '<aside class="toc" id="toc" aria-label="On this page"><h2>On this page</h2></aside>',
    foot,
    flags=re.S,
)
style = """<style>
.ep{border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);margin:0 0 .6rem}
.ep>summary{cursor:pointer;padding:.55rem .8rem;display:flex;flex-wrap:wrap;gap:.45rem .6rem;align-items:center;list-style:none}
.ep>summary::-webkit-details-marker{display:none}
.ep[open]>summary{border-bottom:1px solid var(--border)}
.ep .p{font-weight:600;overflow-wrap:anywhere}.ep .sum{color:var(--muted);font-size:.9rem;flex:1 1 12rem}
.epbody{padding:.2rem .9rem .6rem}.epbody h4{margin:.9rem 0 .4rem;font-size:.95rem}.epbody h4 small{color:var(--muted);font-weight:400}
.m{display:inline-block;min-width:3.9rem;text-align:center;font:700 .72rem var(--mono);padding:.18rem .4rem;border-radius:5px;color:#fff;background:#5b6b86}
.m-get{background:#2f7d4f}.m-post{background:#2b62c4}.m-put{background:#a56a12}.m-patch{background:#7a4cb0}.m-delete{background:#b3382f}
</style>
"""
head = head.replace("</head>", style + "</head>")
intro = f"""<main class="doc" id="main">
    <p class="crumbs"><a href="index.html">QAuth docs</a> / API reference</p>
    <h1>API reference</h1>
    <p class="lead">Every route of the QAuth HTTP API ({count} in all): what it takes, what it returns and who may call it.</p>
    <p>All routes live under <code>/auth</code>. Routes marked <span class="badge warn">signed in</span> need an access token in an <code>Authorization: Bearer</code> header; errors use one shape, listed with their codes in the repository's <code>docs/ERRORS.md</code>. The machine-readable description is <a href="openapi.json">openapi.json</a> (OpenAPI {e(spec["openapi"])}); the server itself does not publish it.</p>
    <p>For the flows that use these routes, read <a href="connect-an-app.html">Connect an app</a>.</p>
    """
page = (
    head
    + '<div class="frame has-toc">\n  '
    + nav
    + "\n  "
    + intro
    + "\n".join(main)
    + "\n  </main>"
    + foot
)
(here / "openapi.html").write_text(page)
shutil.copyfile(src, here / "openapi.json")
print(f"openapi.html: {count} operations in {sum(1 for v in by_group.values() if v)} groups")
