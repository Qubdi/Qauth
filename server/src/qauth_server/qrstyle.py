# SPDX-License-Identifier: Apache-2.0
"""The QR code for an authenticator app: rounded modules in brand indigo, rounded corner eyes and the
keyhole logo in the middle. Error correction is level H, which tolerates the logo (about 5% of the
code) with a wide margin. Drawn here, so the secret never leaves the server."""

from __future__ import annotations

import segno

_SHIELD = "M32 3C38 7 46 9 54 9.5V30C54 44 44.5 54 32 61C19.5 54 10 44 10 30V9.5C18 9 26 7 32 3Z"
_INDIGO, _DEEP = "#4338ca", "#1e1b4b"
_M, _QUIET = 10, 3  # module size in drawing units, quiet zone in modules
_LOGO = 0.215  # the logo tile as a fraction of the code's width


def soft_qr_svg(uri: str) -> str:
    """An SVG (with its namespace, so it also draws when shown as an image) for `uri`."""
    code = segno.make(uri, error="h")
    rows = [list(row) for row in code.matrix]
    n = len(rows)
    size = (n + 2 * _QUIET) * _M
    tile = round(n * _LOGO) | 1  # an odd number of modules, so it sits exactly in the middle
    lo = (n - tile) // 2
    hi = lo + tile

    def in_finder(r: int, c: int) -> bool:
        return (r < 8 and c < 8) or (r < 8 and c >= n - 8) or (r >= n - 8 and c < 8)

    dots = []
    for r in range(n):
        for c in range(n):
            if not rows[r][c] or in_finder(r, c) or (lo - 1 <= r < hi + 1 and lo - 1 <= c < hi + 1):
                continue
            x, y = (c + _QUIET) * _M + 0.6, (r + _QUIET) * _M + 0.6
            dots.append(
                f'<rect x="{x}" y="{y}" width="{_M - 1.2}" height="{_M - 1.2}" rx="{_M * 0.32}"/>'
            )
    eyes = []
    for r, c in ((0, 0), (0, n - 7), (n - 7, 0)):
        x, y = (c + _QUIET) * _M, (r + _QUIET) * _M
        eyes.append(
            f'<rect x="{x + _M / 2}" y="{y + _M / 2}" width="{6 * _M}" height="{6 * _M}" '
            f'rx="{2.2 * _M}" fill="none" stroke="{_INDIGO}" stroke-width="{_M}"/>'
            f'<rect x="{x + 2 * _M}" y="{y + 2 * _M}" width="{3 * _M}" height="{3 * _M}" '
            f'rx="{_M}" fill="{_DEEP}"/>'
        )
    box = (_QUIET + lo) * _M
    side = tile * _M
    pad = side * 0.14
    scale = (side - 2 * pad) / 64
    logo = (
        f'<rect x="{box}" y="{box}" width="{side}" height="{side}" rx="{side * 0.26}" '
        f'fill="#fff" stroke="#e1e3ef" stroke-width="2"/>'
        f'<g transform="translate({box + pad:.2f} {box + pad:.2f}) scale({scale:.4f})">'
        f'<path d="{_SHIELD}" fill="url(#g)"/><circle cx="32" cy="27" r="6.5" fill="#fff"/>'
        f'<path d="M29 31.5h6l2 12h-10z" fill="#fff"/></g>'
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" role="img" '
        f'aria-label="QR code"><defs><linearGradient id="g" x1="10" y1="3" x2="54" y2="61" '
        f'gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#6366f1"/>'
        f'<stop offset="1" stop-color="#3730a3"/></linearGradient></defs>'
        f'<rect width="{size}" height="{size}" rx="{_M * 2}" fill="#fff"/>'
        f'<g fill="{_INDIGO}">{"".join(dots)}</g>{"".join(eyes)}{logo}</svg>'
    )
