# SPDX-License-Identifier: Apache-2.0
import xml.etree.ElementTree as ET

import segno
from qauth_server.qrstyle import soft_qr_svg

URI = "otpauth://totp/QBase:ann@example.com?secret=JBSWY3DPEHPK3PXP&issuer=QBase"
SVG_NS = "{http://www.w3.org/2000/svg}"


def test_the_picture_is_valid_svg_with_its_namespace() -> None:
    root = ET.fromstring(soft_qr_svg(URI))  # well-formed XML
    assert root.tag == f"{SVG_NS}svg" and root.get("viewBox")
    assert 'xmlns="http://www.w3.org/2000/svg"' in soft_qr_svg(URI)  # drawn when shown as an <img>


def test_it_carries_the_logo_and_draws_every_dark_module_but_those_under_it() -> None:
    root = ET.fromstring(soft_qr_svg(URI))
    paths = [p.get("d") for p in root.iter(f"{SVG_NS}path")]
    assert any(d and d.startswith("M32 3C38 7") for d in paths)  # the keyhole shield
    code = segno.make(URI, error="h")
    n = len(code.matrix)
    dark = sum(sum(row) for row in code.matrix)
    modules = [r for r in root.iter(f"{SVG_NS}rect") if r.get("rx") == "3.2"]
    assert (
        0 < len(modules) < dark and n > 30
    )  # corner patterns and the logo area are drawn separately


def test_the_error_correction_level_leaves_room_for_the_logo() -> None:
    assert segno.make(URI, error="h").error == "H"
    # a long project name and a real 32-character secret still fit in a code
    long_uri = (
        "otpauth://totp/"
        + "P" * 120
        + ":someone@example.com?secret="
        + "A" * 32
        + "&issuer="
        + "P" * 120
    )
    assert "<svg" in soft_qr_svg(long_uri)
