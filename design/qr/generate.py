# SPDX-License-Identifier: Apache-2.0
"""Draws the QR design options for the authenticator-app setup (option 2, soft, is the one in use: server/src/qauth_server/qrstyle.py), with the QAuth keyhole in the middle.
Run: python generate.py   (needs `segno`). Writes qr-<n>-<name>.svg next to this file."""

import segno

URI = "otpauth://totp/QBase:ann@example.com?secret=JBSWY3DPEHPK3PXP&issuer=QBase"
SH = "M32 3C38 7 46 9 54 9.5V30C54 44 44.5 54 32 61C19.5 54 10 44 10 30V9.5C18 9 26 7 32 3Z"
INDIGO, DEEP = "#4338ca", "#1e1b4b"
M, Q = 10, 3  # module size, quiet zone in modules

qr = segno.make(URI, error="h")
rows = [list(r) for r in qr.matrix]
N = len(rows)
W = (N + 2 * Q) * M
LOGO = 0.215  # logo tile as a fraction of the code's width (error level H tolerates this)
tile = round(N * LOGO) | 1  # odd count of modules, so it sits exactly in the middle
lo, hi = (N - tile) // 2, (N - tile) // 2 + tile


def in_finder(r, c):
    return (r < 8 and c < 8) or (r < 8 and c >= N - 8) or (r >= N - 8 and c < 8)


def under_logo(r, c):
    return lo - 1 <= r < hi + 1 and lo - 1 <= c < hi + 1


def keyhole(x, y, size, shield="url(#g)", hole="#fff"):
    s = size / 64
    return (
        f'<g transform="translate({x:.2f} {y:.2f}) scale({s:.4f})"><path d="{SH}" fill="{shield}"/>'
        f'<circle cx="32" cy="27" r="6.5" fill="{hole}"/><path d="M29 31.5h6l2 12h-10z" fill="{hole}"/></g>'
    )


def gradient(a="#6366f1", b=DEEP):
    return f'<linearGradient id="g" x1="0" y1="0" x2="{W}" y2="{W}" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="{a}"/><stop offset="1" stop-color="{b}"/></linearGradient>'


def modules(shape, fill):
    out = []
    for r in range(N):
        for c in range(N):
            if not rows[r][c] or in_finder(r, c) or under_logo(r, c):
                continue
            x, y = (c + Q) * M, (r + Q) * M
            if shape == "square":
                out.append(f'<rect x="{x}" y="{y}" width="{M}" height="{M}"/>')
            elif shape == "dot":
                out.append(f'<circle cx="{x + M / 2}" cy="{y + M / 2}" r="{M * 0.43}"/>')
            else:  # soft: rounded squares
                out.append(f'<rect x="{x + .6}" y="{y + .6}" width="{M - 1.2}" height="{M - 1.2}" rx="{M * 0.32}"/>')
    return f'<g fill="{fill}">{"".join(out)}</g>'


def finders(style, fill, inner=None):
    inner = inner or fill
    out = []
    for r, c in ((0, 0), (0, N - 7), (N - 7, 0)):
        x, y = (c + Q) * M, (r + Q) * M
        if style == "square":
            out.append(f'<path fill="{fill}" fill-rule="evenodd" d="M{x} {y}h{7*M}v{7*M}h-{7*M}zM{x+M} {y+M}v{5*M}h{5*M}v-{5*M}z"/>')
            out.append(f'<rect x="{x+2*M}" y="{y+2*M}" width="{3*M}" height="{3*M}" fill="{inner}"/>')
        else:
            rx = 2.2 * M if style == "round" else 1.6 * M
            out.append(f'<rect x="{x+M/2}" y="{y+M/2}" width="{6*M}" height="{6*M}" rx="{rx}" fill="none" stroke="{fill}" stroke-width="{M}"/>')
            out.append(f'<rect x="{x+2*M}" y="{y+2*M}" width="{3*M}" height="{3*M}" rx="{M if style=="round" else .8*M}" fill="{inner}"/>')
    return "".join(out)


def logo_tile(bg="#fff", shape="round", stroke=None, shield="url(#g)", hole="#fff"):
    x = (Q + lo) * M
    size = tile * M
    pad = size * 0.14
    if shape == "circle":
        base = f'<circle cx="{W/2}" cy="{W/2}" r="{size/2}" fill="{bg}"{f" stroke=\"{stroke}\" stroke-width=\"2\"" if stroke else ""}/>'
    else:
        base = f'<rect x="{x}" y="{x}" width="{size}" height="{size}" rx="{size*0.26}" fill="{bg}"{f" stroke=\"{stroke}\" stroke-width=\"2\"" if stroke else ""}/>'
    return base + keyhole(x + pad, x + pad, size - 2 * pad, shield, hole)


def svg(body, defs="", title="QR code", w=W, h=W):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-label="{title}">'
            f'<title>{title}</title><defs>{gradient()}{defs}</defs>{body}</svg>\n')


designs = {}

# 1. Classic: crisp black squares, the safest to scan, logo in a white tile
designs["1-classic"] = svg(
    f'<rect width="{W}" height="{W}" fill="#fff"/>' + modules("square", "#111") + finders("square", "#111") + logo_tile("#fff", "round", stroke="#e1e3ef"),
    title="QR code (classic)")

# 2. Soft: rounded modules and rounded finder eyes in brand indigo
designs["2-soft"] = svg(
    f'<rect width="{W}" height="{W}" rx="{M*2}" fill="#fff"/>' + modules("soft", INDIGO) + finders("round", INDIGO, DEEP) + logo_tile("#fff", "round", stroke="#e1e3ef"),
    title="QR code (soft)")

# 3. Dots with a brand gradient, logo in a circle
designs["3-gradient-dots"] = svg(
    f'<rect width="{W}" height="{W}" rx="{M*2}" fill="#fff"/>' + modules("dot", "url(#g)") + finders("soft", "url(#g)") + logo_tile("#fff", "circle", stroke="#e1e3ef"),
    title="QR code (gradient dots)")

# 4. Card: a framed card with a heading and the project name under the code
cw, ch = W + 6 * M, W + 15 * M
body = (f'<rect x="1" y="1" width="{cw-2}" height="{ch-2}" rx="{M*2.4}" fill="#fff" stroke="#e1e3ef" stroke-width="2"/>'
        f'<rect x="1" y="1" width="{cw-2}" height="{M*5.5}" rx="{M*2.4}" fill="url(#g)"/><rect x="1" y="{M*3}" width="{cw-2}" height="{M*2.6}" fill="url(#g)"/>'
        f'<text x="{cw/2}" y="{M*3.9}" font-family="system-ui,sans-serif" font-size="{M*1.9}" font-weight="600" text-anchor="middle" fill="#fff">Scan with your authenticator app</text>'
        f'<g transform="translate({3*M} {6*M})">' + modules("soft", DEEP) + finders("soft", DEEP, INDIGO) + logo_tile("#fff", "round", stroke="#e1e3ef") + '</g>'
        f'<text x="{cw/2}" y="{W+10.4*M}" font-family="system-ui,sans-serif" font-size="{M*2.6}" font-weight="700" text-anchor="middle" fill="{DEEP}">QBase</text>'
        f'<text x="{cw/2}" y="{W+13.2*M}" font-family="system-ui,sans-serif" font-size="{M*1.7}" text-anchor="middle" fill="#555a78">ann@example.com</text>')
designs["4-card"] = svg(body, title="QR code (card with project name)", w=cw, h=ch)

# 5. Dark: white modules on deep indigo, for dark pages
designs["5-dark"] = svg(
    f'<rect width="{W}" height="{W}" rx="{M*2}" fill="{DEEP}"/>' + modules("soft", "#fff") + finders("round", "#fff", "#a5a8ff") + logo_tile("#fff", "round", shield="url(#g)"),
    title="QR code (dark)")

for name, text in designs.items():
    open(f"qr-{name}.svg", "w").write(text)
print(N, "modules,", tile, "under the logo,", len(designs), "designs")
