# SPDX-License-Identifier: Apache-2.0
import pytest

from qauth.errors import WeakPassword
from qauth.identity.passwords import (
    MAX_PASSWORD_LENGTH,
    PasswordHasher,
    PasswordPolicy,
)

FAST = {"time_cost": 1, "memory_cost": 8, "parallelism": 1}
GOOD = "Correct-horse-battery-9"


def test_good_password_passes() -> None:
    assert PasswordPolicy().check(GOOD, "ann@example.com") == []


@pytest.mark.parametrize(
    ("password", "email", "rule"),
    [
        ("short1", "", "min_length"),
        ("x" * (MAX_PASSWORD_LENGTH + 1), "", "too_long"),
        ("my-annabel-pass-1", "annabel@example.com", "contains_email_name"),
        ("Password123", "", "too_common"),
        ("QWERTYUIOP", "", "too_common"),
        ("aaaaaaaaaaaa", "", "all_same_char"),
        ("lowercase-only-pass-1!", "", "uppercase"),
        ("NoNumbersInHere-pass!", "", "number"),
        ("NoSymbolsInHere12345", "", "symbol"),
        ("Xq-ann@example.com-9", "ann@example.com", "contains_email_name"),
    ],
)
def test_each_rule_reports_its_id(password: str, email: str, rule: str) -> None:
    assert rule in PasswordPolicy().check(password, email)


def test_all_broken_rules_are_listed_together() -> None:
    assert PasswordPolicy().check("aaa") == [
        "min_length",
        "uppercase",
        "number",
        "symbol",
        "all_same_char",
    ]


def test_spaces_do_not_count_as_symbols_and_other_scripts_count() -> None:
    assert "symbol" in PasswordPolicy().check("Correct horse battery 9")
    assert (
        PasswordPolicy().check(
            "\u0416\u0443\u0440\u0430\u0432\u043b\u044c-9-\u0417\u0430\u043c\u043e\u043a"
        )
        == []
    )


def test_short_email_name_is_not_a_rule() -> None:
    assert PasswordPolicy().check("Some-bo-secret-1!", "bo@example.com") == []
    assert "contains_email_name" in PasswordPolicy().check("Some-bob-secret-1!", "bob@example.com")


def test_min_length_is_configurable() -> None:
    assert PasswordPolicy(min_length=30).check(GOOD) == ["min_length"]
    assert PasswordPolicy(min_length=5).check("Xk3p!") == []


def test_product_can_ban_extra_words() -> None:
    policy = PasswordPolicy(extra_common=frozenset({"CompanyName2026!"}))
    assert policy.check("Companyname2026!") == ["too_common"]


def test_assert_ok_raises_with_rule_ids() -> None:
    with pytest.raises(WeakPassword) as err:
        PasswordPolicy().assert_ok("short")
    assert err.value.rules == ["min_length", "uppercase", "number", "symbol"]
    PasswordPolicy().assert_ok(GOOD)


def test_hash_is_argon2id_and_verifies() -> None:
    h = PasswordHasher(**FAST)
    hashed = h.hash(GOOD)
    assert hashed.startswith("$argon2id$")
    assert h.verify(hashed, GOOD)
    assert not h.verify(hashed, GOOD + "x")


def test_the_same_password_in_another_unicode_form_is_the_same_password() -> None:
    h = PasswordHasher(**FAST)
    composed, decomposed = "caf\u00e9 au lait 2024", "cafe\u0301 au lait 2024"
    hashed = h.hash(composed)
    assert h.verify(hashed, decomposed) and h.verify(hashed, "\uff43af\u00e9 au lait 2024")
    assert not h.verify(hashed, "cafe au lait 2024")
    legacy = h._hasher.hash(decomposed)  # made before normalisation, over the raw text
    assert h.verify(legacy, decomposed)
    fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in "password123")  # normalised first
    assert "too_common" in PasswordPolicy().check(fullwidth)


def test_same_password_hashes_differently() -> None:
    h = PasswordHasher(**FAST)
    assert h.hash(GOOD) != h.hash(GOOD)


def test_garbage_hash_does_not_raise() -> None:
    h = PasswordHasher(**FAST)
    assert h.verify("not-a-hash", GOOD) is False
    assert h.verify("", GOOD) is False


def test_oversized_password_is_refused_before_hashing() -> None:
    h = PasswordHasher(**FAST)
    hashed = h.hash(GOOD)
    assert h.verify(hashed, "x" * (MAX_PASSWORD_LENGTH + 1)) is False
    with pytest.raises(WeakPassword):
        h.hash("x" * (MAX_PASSWORD_LENGTH + 1))


def test_needs_rehash_after_cost_increase() -> None:
    old = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(GOOD)
    assert PasswordHasher(time_cost=2, memory_cost=8, parallelism=1).needs_rehash(old)
    assert not PasswordHasher(**FAST).needs_rehash(old)


def test_unknown_account_still_costs_one_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    h = PasswordHasher(**FAST)
    calls: list[str] = []
    real = h._hasher

    class Spy:
        def hash(self, password: str) -> str:
            return real.hash(password)

        def verify(self, hashed: str, password: str) -> bool:
            calls.append(hashed)
            return real.verify(hashed, password)

    monkeypatch.setattr(h, "_hasher", Spy())
    assert h.verify_or_dummy(None, GOOD) is False
    assert len(calls) == 1  # the dummy hash was verified
    assert h.verify_or_dummy(None, GOOD) is False
    assert len(calls) == 2 and calls[0] == calls[1]  # same dummy reused

    real_hash = h.hash(GOOD)
    calls.clear()
    assert h.verify_or_dummy(real_hash, GOOD) is True
    assert h.verify_or_dummy(real_hash, "wrong") is False
    assert len(calls) == 2


def test_the_shipped_common_password_list_is_used() -> None:
    from qauth.identity.passwords import _COMMON, PasswordPolicy

    assert len(_COMMON) > 5000 and all(w == w.lower() for w in _COMMON)
    policy = PasswordPolicy()
    for weak in (
        "Password2024!",
        "iloveyou2024",
        "QWERTYUIOP123",
        "1q2w3e4r5t6y",
        "ｐａｓｓｗｏｒｄ１２３４",
    ):
        assert "too_common" in policy.check(weak), weak
    assert "too_common" not in policy.check("Correct-horse-battery-staple-7")


def test_hashing_is_bounded_and_refuses_when_no_slot_frees_up() -> None:
    """SRV-076: with every slot taken, a hash waits briefly and then gives a 503, not a pile-up."""
    import pytest

    from qauth.errors import AuthError
    from qauth.identity.passwords import PasswordHasher

    hasher = PasswordHasher(
        time_cost=1, memory_cost=8, parallelism=1, max_concurrency=1, wait_seconds=0.05
    )
    stored = hasher.hash("Correct-horse-battery-9")
    held = hasher._slot()  # the one slot is busy
    with pytest.raises(AuthError) as busy:
        hasher.verify(stored, "Correct-horse-battery-9")
    assert busy.value.code == "server_busy" and busy.value.status == 503
    held.__exit__()
    assert hasher.verify(stored, "Correct-horse-battery-9")
