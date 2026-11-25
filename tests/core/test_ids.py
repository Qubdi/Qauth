# SPDX-License-Identifier: Apache-2.0
import time

from qauth.ids import new_id


def test_version_and_variant() -> None:
    u = new_id()
    assert u.version == 7
    assert u.variant == "specified in RFC 4122"


def test_ids_are_unique_and_roughly_time_ordered() -> None:
    first = new_id()
    time.sleep(0.01)
    second = new_id()
    assert first != second
    assert first.int >> 80 < second.int >> 80
    assert len({new_id() for _ in range(1000)}) == 1000
