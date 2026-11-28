#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Turn the results of scripts/load/run.sh into one self-contained HTML page (no scripts, no network).

    python3 scripts/load/report.py [results-dir] [output.html]

Reads `ops.csv` (how many requests of each kind it takes), `summary.csv` (steady-load runs, one row each) and,
when present, `meta.json` (what the run was set up with).
"""

from __future__ import annotations

import csv
import datetime as dt
import html
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ME_LIMIT, LOGIN_LIMIT = 500.0, 1500.0  # the thresholds in scenario.js (ms)
COLORS = ["#2a6fdb", "#d9822b", "#2f9e6f", "#a04fc4", "#c4374f", "#6b7280"]


def _num(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def read_runs(results: Path, think: float) -> list[dict]:
    """One dict per row of summary.csv, in file order. Rows older than the `copies` column are read as 1 copy."""
    path = results / "summary.csv"
    if not path.exists():
        return []
    runs = []
    for row in csv.DictReader(path.open(newline="")):
        if not row.get("users") or not row["users"].strip().isdigit():
            continue
        users = int(row["users"])
        result = (row.get("result") or "").strip()
        runs.append(
            {
                "users": users,
                "offered": users / think,
                "cpus": row.get("cpus", ""),
                "mem": row.get("mem", ""),
                "redis": row.get("redis", "") == "1",
                "copies": int(row.get("copies") or 1),
                "result": result,
                "me": _num(row.get("me_p95_ms", "")),
                "login": _num(row.get("login_p95_ms", "")),
                "errors": _num(row.get("error_pct", "")),
                "dropped": _num(row.get("dropped", "")),
                "oom": "true" in (row.get("oom") or ""),
            }
        )
    return runs


OPS = {  # in the order they are shown: what it is, and the request behind it
    "health": (
        "Health check",
        "GET /auth/health: the floor, what the HTTP stack and one database ping cost",
    ),
    "config": ("Sign-in page settings", "GET /auth/config, public"),
    "jwks": ("Public signing keys", "GET /auth/jwks: what apps fetch to verify tokens"),
    "me": ("Who am I (session check)", "GET /auth/me: checks the session and returns the person"),
    "introspect": (
        "Is this token valid",
        "POST /auth/introspect: what other services call to validate a token",
    ),
    "sessions": ("List my devices", "GET /auth/sessions"),
    "refresh": ("Renew access", "POST /auth/refresh: a refresh token for new tokens"),
    "admin_users": ("List people (administrator)", "GET /auth/admin/users, 50 at a time"),
    "logout": ("Sign out", "POST /auth/logout"),
    "login": (
        "Sign in with a password",
        "POST /auth/login: includes password hashing, which is slow on purpose",
    ),
}


def read_ops(results: Path) -> list[dict]:
    """One dict per row of ops.csv (an operation measured on one setup); rows without a result are skipped."""
    path = results / "ops.csv"
    if not path.exists():
        return []
    rows = []
    for row in csv.DictReader(path.open(newline="")):
        rps = _num(row.get("rps", ""))
        if rps is None or not row.get("op"):
            continue
        rows.append(
            {
                "op": row["op"],
                "copies": int(row.get("copies") or 1),
                "cpus": row.get("cpus", ""),
                "mem": row.get("mem", ""),
                "redis": row.get("redis", "") == "1",
                "vus": row.get("vus", ""),
                "rps": rps,
                "p50": _num(row.get("p50_ms", "")),
                "p95": _num(row.get("p95_ms", "")),
                "p99": _num(row.get("p99_ms", "")),
                "errors": _num(row.get("error_pct", "")) or 0.0,
                "seconds": row.get("seconds", ""),
                "oom": (_num(row.get("oom", "")) or 0) > 0,
            }
        )
    return rows


def ops_label(row: dict) -> str:
    plural = "copy" if row["copies"] == 1 else "copies"
    redis = "with Redis" if row["redis"] else "Postgres only"
    return f"{row['copies']} {plural}, {row['cpus']} CPU each, {redis}"


def number(value: float) -> str:
    return f"{value:,.0f}" if value >= 100 else f"{value:.1f}"


def ops_chart(ops: list[dict]) -> str:
    """Horizontal bars on a log scale: one group per operation, one bar per setup."""
    import math

    configs = list(dict.fromkeys(ops_label(r) for r in ops))
    order = [o for o in OPS if any(r["op"] == o for r in ops)]
    width, left, right, bar, gap = 640, 190, 70, 14, 16
    top = 8
    height = top + len(order) * (len(configs) * bar + gap) + 52
    peak = max(r["rps"] for r in ops)
    hi = 10 ** math.ceil(math.log10(max(peak * 1.05, 10)))
    lo = 0.5

    def px(v: float) -> float:
        return left + (math.log10(max(v, lo)) - math.log10(lo)) / (
            math.log10(hi) - math.log10(lo)
        ) * (width - left - right)

    parts = [
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-labelledby="t-ops d-ops" class="chart">',
        '<title id="t-ops">Requests per second by operation</title>',
        '<desc id="d-ops">Horizontal bars, one group per kind of request, one bar per setup, on a logarithmic scale.</desc>',
    ]
    y_axis = height - 42
    tick = 1.0
    while tick <= hi:
        parts.append(
            f'<line x1="{px(tick):.1f}" x2="{px(tick):.1f}" y1="{top}" y2="{y_axis}" class="grid"/>'
            f'<text x="{px(tick):.1f}" y="{y_axis + 14}" class="axis" text-anchor="middle">{tick:,.0f}</text>'
        )
        tick *= 10
    parts.append(
        f'<text x="{(left + width - right) / 2:.1f}" y="{height - 4}" class="axis" text-anchor="middle">requests per second (logarithmic)</text>'
    )
    y = top
    for op in order:
        parts.append(
            f'<text x="{left - 8}" y="{y + bar * len(configs) / 2 + 4:.1f}" class="axis opname" text-anchor="end">{esc(OPS[op][0])}</text>'
        )
        for i, cfg in enumerate(configs):
            row = next((r for r in ops if r["op"] == op and ops_label(r) == cfg), None)
            if row is not None:
                color = COLORS[i % len(COLORS)]
                w = max(px(row["rps"]) - left, 1.5)
                bad = row["errors"] > 0
                parts.append(
                    f'<rect x="{left}" y="{y + i * bar:.1f}" width="{w:.1f}" height="{bar - 3}" fill="{color}" rx="2"'
                    f"{' stroke=var(--bad) stroke-width=2' if bad else ''}><title>{esc(OPS[op][0])}, {esc(cfg)}: {number(row['rps'])} req/s</title></rect>"
                    f'<text x="{left + w + 5:.1f}" y="{y + i * bar + bar - 5:.1f}" class="axis">{number(row["rps"])}</text>'
                )
        y += len(configs) * bar + gap
    parts.append("</svg>")
    legend = "".join(
        f'<li><span class="dot" style="background:{COLORS[i % len(COLORS)]}"></span>{esc(c)}</li>'
        for i, c in enumerate(configs)
    )
    return "".join(parts) + f'<ul class="legend">{legend}</ul>'


def ops_section(ops: list[dict]) -> str:
    configs = list(dict.fromkeys(ops_label(r) for r in ops))
    order = [o for o in OPS if any(r["op"] == o for r in ops)]
    head = "".join(f"<th scope=col colspan=2>{esc(c)}</th>" for c in configs)
    sub = "".join("<th scope=col>req/s</th><th scope=col>p95</th>" for _ in configs)
    body = []
    for op in order:
        cells = []
        for cfg in configs:
            row = next((r for r in ops if r["op"] == op and ops_label(r) == cfg), None)
            if row is None:
                cells.append("<td>–</td><td>–</td>")
            else:
                warn = (
                    f" <span class='badge fail'>{row['errors']:g} % errors</span>"
                    if row["errors"]
                    else ""
                )
                warn += " <span class='badge fail'>out of memory</span>" if row["oom"] else ""
                cells.append(
                    f"<td><strong>{number(row['rps'])}</strong>{warn}</td><td>{ms(row['p95'])}</td>"
                )
        name, what = OPS[op]
        body.append(
            f"<tr><th scope=row>{esc(name)}<br><span class='muted small'>{esc(what)}</span></th>{''.join(cells)}</tr>"
        )
    first = ops[0]
    by = {(r["op"], ops_label(r)): r for r in ops}
    top = configs[0]
    facts = [
        f"{number(by[(o, top)]['rps'])} {t}"
        for o, t in (
            ("me", "session checks"),
            ("introspect", "token validations"),
            ("logout", "sign-outs"),
            ("login", "sign-ins"),
        )
        if (o, top) in by
    ]
    headline = (
        f"<p class='lead'>{esc(top)}: about "
        + ", ".join(esc(f) for f in facts)
        + " per second.</p>"
        if facts
        else ""
    )
    return f"""<h2>How many requests it takes</h2>
{headline}<p class="muted">Each kind of request was sent one after the other by {esc(first["vus"])} clients, as fast as the server answered, for {esc(first["seconds"])} s after a short warm-up. The figure is the requests per second the server completed without an error; p95 is how long the slowest 5 % of them took. Sign-in is slow on purpose (password hashing); everything else is limited by the database and the CPU.</p>
{ops_chart(ops)}
<div class="wrap"><table class="wide"><thead><tr><th scope=col rowspan=2>Request</th>{head}</tr><tr>{sub}</tr></thead><tbody>{"".join(body)}</tbody></table></div>
"""


def label(run: dict) -> str:
    redis = "with Redis" if run["redis"] else "Postgres only"
    plural = "copy" if run["copies"] == 1 else "copies"
    return f"{run['copies']} {plural}, {redis}"


def series(runs: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for run in runs:
        groups[label(run)].append(run)
    for rows in groups.values():
        rows.sort(key=lambda r: r["offered"])
    return dict(sorted(groups.items(), key=lambda kv: (kv[1][0]["copies"], kv[1][0]["redis"])))


def best(rows: list[dict]) -> float | None:
    """The highest offered load that passed."""
    passed = [r["offered"] for r in rows if r["result"] == "pass"]
    return max(passed) if passed else None


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def ms(value: float | None) -> str:
    if value is None:
        return "–"
    return f"{value / 1000:.1f} s" if value >= 1000 else f"{value:.0f} ms"


def chart(groups: dict[str, list[dict]], key: str, limit: float, title: str, describe: str) -> str:
    """A line chart as inline SVG: offered load across, p95 up (log scale), one line per setup, the limit dashed."""
    import math

    width, height, left, right, top, bottom = 640, 300, 56, 16, 16, 44
    points = [(r["offered"], r[key]) for rows in groups.values() for r in rows if r[key]]
    if not points:
        return f"<p>No {esc(title.lower())} measured.</p>"
    xs = sorted({x for x, _ in points})
    lo, hi = (
        min(5.0, min(y for _, y in points) * 0.8),
        max(max(y for _, y in points) * 1.2, limit * 1.3),
    )
    lo = max(lo, 1.0)

    def px(x: float) -> float:
        span = (max(xs) - min(xs)) or 1.0
        return left + (x - min(xs)) / span * (width - left - right)

    def py(y: float) -> float:
        return top + (
            1 - (math.log10(max(y, lo)) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
        ) * (height - top - bottom)

    parts = [
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-labelledby="t-{key} d-{key}" class="chart">',
        f'<title id="t-{key}">{esc(title)}</title><desc id="d-{key}">{esc(describe)}</desc>',
    ]
    for tick in (10, 30, 100, 300, 1000, 3000, 10000, 30000):
        if lo <= tick <= hi:
            y = py(tick)
            label_text = f"{tick / 1000:g} s" if tick >= 1000 else f"{tick} ms"
            parts.append(
                f'<line x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}" class="grid"/>'
                f'<text x="{left - 6}" y="{y + 4:.1f}" class="axis" text-anchor="end">{label_text}</text>'
            )
    for x in xs:
        parts.append(
            f'<text x="{px(x):.1f}" y="{height - 24}" class="axis" text-anchor="middle">{x:g}</text>'
        )
    parts.append(
        f'<text x="{(left + width - right) / 2:.1f}" y="{height - 6}" class="axis" text-anchor="middle">offered load, requests per second</text>'
    )
    parts.append(
        f'<line x1="{left}" x2="{width - right}" y1="{py(limit):.1f}" y2="{py(limit):.1f}" class="limit"/>'
        f'<text x="{width - right}" y="{py(limit) - 4:.1f}" class="axis" text-anchor="end">limit {ms(limit)}</text>'
    )
    for i, (name, rows) in enumerate(groups.items()):
        color = COLORS[i % len(COLORS)]
        pts = [(px(r["offered"]), py(r[key]), r) for r in rows if r[key]]
        if len(pts) > 1:
            parts.append(
                f'<polyline fill="none" stroke="{color}" stroke-width="2" points="{" ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)}"/>'
            )
        for x, y, r in pts:
            ok = r["result"] == "pass"
            fill = color if ok else "var(--bg)"
            parts.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{fill}" stroke="{color}" stroke-width="2">'
                f"<title>{esc(name)}, {r['offered']:g} req/s: {ms(r[key])}, {'pass' if ok else 'fail'}</title></circle>"
            )
    parts.append("</svg>")
    legend = "".join(
        f'<li><span class="dot" style="background:{COLORS[i % len(COLORS)]}"></span>{esc(n)}</li>'
        for i, n in enumerate(groups)
    )
    return (
        "".join(parts)
        + f'<ul class="legend">{legend}<li><span class="dot hollow"></span>a failed run (hollow)</li></ul>'
    )


def machine() -> str:
    cpus = os.cpu_count() or "?"
    mem = "?"
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem = f"{int(line.split()[1]) / 1048576:.0f} GB"
    except OSError:
        pass
    return f"{cpus} CPUs, {mem} memory"


def commit(root: Path) -> str:
    try:
        return (
            subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                check=False,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip()
            or "unknown"
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def build(runs: list[dict], meta: dict, root: Path, ops: list[dict] | None = None) -> str:
    groups = series(runs)
    think = float(meta.get("think", 30))
    rows_html = []
    for name, rows in groups.items():
        for r in rows:
            ok = r["result"] == "pass"
            state = "pass" if ok else ("start-failed" if r["result"] == "start-failed" else "fail")
            why = []
            if r["me"] and r["me"] > ME_LIMIT:
                why.append("token check slow")
            if r["login"] and r["login"] > LOGIN_LIMIT:
                why.append("sign-in slow")
            if r["errors"]:
                why.append(f"{r['errors']:g} % errors")
            if r["dropped"]:
                why.append(f"{r['dropped']:g} dropped")
            if r["oom"]:
                why.append("out of memory")
            rows_html.append(
                f"<tr><th scope=row>{esc(name)}</th><td>{r['offered']:g}</td><td><span class='badge {state}'>{esc(state)}</span></td>"
                f"<td>{ms(r['me'])}</td><td>{ms(r['login'])}</td><td>{esc(', '.join(why) or '–')}</td></tr>"
            )
    verdicts = []
    for name, rows in groups.items():
        top = best(rows)
        verdicts.append(
            f"<tr><th scope=row>{esc(name)}</th><td>{f'{top:g} req/s' if top else 'none passed'}</td></tr>"
        )
    first = next(iter(runs), None) or (ops[0] if ops else None)
    per_copy = f"{first['cpus']} CPU and {first['mem']} each" if first else "?"
    when = meta.get("date") or dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    setup = [
        ("Date", when),
        ("Commit", meta.get("commit") or commit(root)),
        ("Machine", meta.get("machine") or machine()),
        ("Each copy", per_copy),
        ("Time per level" if runs else "Time per kind of request", meta.get("duration", "?")),
        *(
            [
                (
                    "Mix",
                    f"{100 - float(meta.get('login_pct', 2)):g} % token checks, {float(meta.get('login_pct', 2)):g} % sign-ins (password hashing)",
                ),
                ("One user", f"one request every {think:g} s, so offered load = users / {think:g}"),
            ]
            if runs
            else []
        ),
        ("Accounts", meta.get("accounts", "?")),
    ]
    setup_html = "".join(
        f"<tr><th scope=row>{esc(k)}</th><td>{esc(v)}</td></tr>"
        for k, v in setup
        if v not in ("?", "", None)
    )
    mixed = ""
    if runs:
        mixed = f"""<h2>Under a steady load: what held</h2>
<p class="muted">Several copies of the server behind a load balancer, one run per row below, with a mix of 98 % token checks and 2 % sign-ins. A run <strong>passes</strong> when nothing errored, nothing was dropped, token checks stayed under {ME_LIMIT:g} ms and sign-ins under {LOGIN_LIMIT:g} ms at the 95th percentile.</p>
<div class="wrap"><table><thead><tr><th scope=col>Setup</th><th scope=col>Highest offered load that passed</th></tr></thead><tbody>{"".join(verdicts)}</tbody></table></div>
<h2>Token check, 95th percentile</h2>{chart(groups, "me", ME_LIMIT, "Token check latency", "Latency of a token check at the 95th percentile against offered load, one line per setup, with the limit marked")}
<h2>Sign-in, 95th percentile</h2>{chart(groups, "login", LOGIN_LIMIT, "Sign-in latency", "Latency of a sign-in at the 95th percentile against offered load, one line per setup, with the limit marked")}
<h2>Every run</h2>
<div class="wrap"><table class="wide"><thead><tr><th scope=col>Setup</th><th scope=col>Offered, req/s</th><th scope=col>Result</th><th scope=col>Token check p95</th><th scope=col>Sign-in p95</th><th scope=col>Why it failed</th></tr></thead><tbody>{"".join(rows_html)}</tbody></table></div>"""
    capacity = ops_section(ops) if ops else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QAuth load test</title>
<style>
:root{{--bg:#fff;--fg:#1c2330;--muted:#5b6678;--line:#d9dee7;--card:#f6f8fb;--ok:#1f7a4d;--okbg:#e2f4ea;--bad:#b3261e;--badbg:#fbe4e1;}}
@media (prefers-color-scheme:dark){{:root{{--bg:#12161d;--fg:#e6eaf2;--muted:#9aa5b8;--line:#2b3340;--card:#1a2029;--ok:#6fd3a0;--okbg:#17352a;--bad:#ff8f86;--badbg:#3d1f1c;}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}}
main{{max-width:960px;margin:0 auto;padding:24px 16px 48px}}h1{{margin:0 0 4px;font-size:1.7rem}}h2{{margin:32px 0 8px;font-size:1.2rem}}
p,li{{max-width:70ch}}.muted{{color:var(--muted)}}
table{{border-collapse:collapse;width:100%;font-size:.95rem}}th,td{{padding:6px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
.wrap{{overflow-x:auto}}.wide{{min-width:680px}}thead th{{color:var(--muted);font-weight:600}}
.badge{{display:inline-block;padding:1px 8px;border-radius:99px;font-size:.85rem;font-weight:600}}.badge.pass{{background:var(--okbg);color:var(--ok)}}.badge.fail,.badge.start-failed{{background:var(--badbg);color:var(--bad)}}
.chart{{width:100%;height:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}}.grid{{stroke:var(--line)}}.limit{{stroke:var(--bad);stroke-dasharray:5 4}}
.axis{{fill:var(--muted);font-size:11px}}.small{{font-size:.8rem;font-weight:400}}.lead{{font-size:1.05rem;color:var(--fg)}}.legend{{list-style:none;display:flex;flex-wrap:wrap;gap:4px 18px;padding:0;margin:8px 0 0}}
.dot{{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;vertical-align:middle}}.dot.hollow{{border:2px solid var(--muted);background:transparent}}
</style></head><body><main>
<h1>QAuth load test</h1>
{capacity}
{mixed}
<h2>How it was run</h2>
<div class="wrap"><table><tbody>{setup_html}</tbody></table></div>
<p class="muted">The load generator, the balancer, Postgres and Redis ran on the same machine as the copies, so the figures describe this machine and not a limit of the product. Run it again on your own hardware with <code>bash load.sh</code>.</p>
</main></body></html>
"""


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parent.parent.parent
    results = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent / "results"
    out = Path(argv[2]) if len(argv) > 2 else results / "report.html"
    meta_path = results / "meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    runs = read_runs(results, float(meta.get("think", 30)))
    ops = read_ops(results)
    if not runs and not ops:
        print(f"no results in {results / 'summary.csv'} or {results / 'ops.csv'}", file=sys.stderr)
        return 1
    out.write_text(build(runs, meta, root, ops))
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
