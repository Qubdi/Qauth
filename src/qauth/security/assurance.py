# SPDX-License-Identifier: Apache-2.0
"""Assurance levels: how strongly a session proved who the person is.

    aal1  one factor: a password, or a single sign-on provider
    aal2  two factors: a password plus an authenticator code or a security key, or a passkey (something the person
          has, unlocked by something they are or know: the device checked it was them)

The level belongs to the session and is never higher than what was actually proved. A session
at aal1 for someone who has two-step verification set up can be raised with a step-up that
includes the second factor. Products ask for a level with `kit.require_aal(2)`; apps that sign in
through the OpenID Connect provider get it back as `acr` and `amr` in the ID token.
"""

from __future__ import annotations

AAL1, AAL2 = 1, 2

_SECOND_FACTORS = {"totp": "otp", "recovery": "otp", "webauthn": "hwk"}


def level_for(method: str) -> int:
    """The level a sign-in method earns. `password+totp` has two factors; `sso:x` has one."""
    # SEC-113: a code mailed to the person's address is a check of the mailbox, not a second factor
    if method == "password+email":
        return AAL1
    return AAL2 if method.startswith("password+") or method == "passkey" else AAL1


def amr_for(method: str, aal: int = AAL1) -> list[str]:
    """Authentication method references for the ID token: RFC 8176 values, except `fed`, a
    private value for a sign-in done at an external identity provider."""
    if method.startswith("sso:"):
        refs = ["fed"]
    elif method == "passkey":
        return ["pop", "mfa"]  # a key the person holds, and the device's own check of who they are
    else:
        refs = ["pwd"]
    if method == "password+email":
        pass  # still one factor: `pwd` alone
    elif method.startswith("password+"):
        refs.append(_SECOND_FACTORS.get(method.split("+", 1)[1], "mfa"))
    elif aal >= AAL2:  # raised later by a step-up that included the second factor
        refs.append("mfa")
    return refs


def acr_for(aal: int) -> str:
    return f"aal{AAL2 if aal >= AAL2 else AAL1}"
