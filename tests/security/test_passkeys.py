# SPDX-License-Identifier: Apache-2.0
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from flows import add_key, service_signed_in
from qauth import RequestContext
from qauth.email import MemoryMailer
from qauth.errors import AuthError, Conflict, InvalidCredentials, InvalidToken, NotFound
from qauth.models import AuditLog, OutboxMessage, RecoveryCode, User, WebAuthnCredential
from virtual_authenticator import VirtualAuthenticator

PW = "Correct-horse-battery-9"
HOME = RequestContext(ip="198.51.100.1")
Factory = async_sessionmaker[AsyncSession]


@pytest.fixture
def qk(make_qauth):  # type: ignore[no-untyped-def]
    return make_qauth(public_url="https://app.example.com", mailer=MemoryMailer())


async def mfa_login(q, s, email="ann@example.com"):  # type: ignore[no-untyped-def]
    result = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    assert result.status == "mfa_required"
    return result


# ---- adding keys ----


async def test_not_available_without_a_public_url(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(q, s)
        with pytest.raises(AuthError) as err:
            await q.passkeys.registration_options(s, principal)
        assert (err.value.code, err.value.status) == ("webauthn_not_configured", 404)
        assert q.passkeys.available() is False


async def test_adding_a_key_needs_a_fresh_step_up(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s, step_up=False)
        with pytest.raises(AuthError) as err:
            await qk.passkeys.registration_options(s, principal)
        assert err.value.code == "step_up_required"


async def test_the_first_key_turns_mfa_on_and_gives_recovery_codes(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        options, _state = await qk.passkeys.registration_options(s, principal)
        assert (
            options["rp"]["id"] == "app.example.com"
            and options["user"]["name"] == "ann@example.com"
        )
        assert (
            options["challenge"]
            and options["excludeCredentials"] == []
            and options["attestation"] == "none"
        )
        first, done = await add_key(qk, s, principal)
        assert done.recovery_codes and len(done.recovery_codes) == 10
        row = (await s.execute(select(WebAuthnCredential))).scalar_one()
        assert row.credential_id == first.id and row.name == "YubiKey" and row.transports == ["usb"]
        stored = await s.get(User, user.id)
        assert (
            stored.mfa_enabled and stored.mfa_secret_enc is None
        )  # a key, not an authenticator app
        assert (await s.execute(select(RecoveryCode))).scalars().all()
        second, done2 = await add_key(qk, s, principal, name="Phone")
        assert done2.recovery_codes is None  # codes are only issued with the first factor
        again, _ = await qk.passkeys.registration_options(s, principal)
        assert {c["id"] for c in again["excludeCredentials"]} == {
            first.id,
            second.id,
        }  # no duplicates
        mails = [m.subject for m in (await s.execute(select(OutboxMessage))).scalars()]
        assert mails.count("A security key was added") == 2


async def test_registration_refuses_anything_unproven(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        _, other, _ = await service_signed_in(qk, s, "bob@example.com")
        key = VirtualAuthenticator()

        async def attempt(credential_for, state_for=principal, **kw):  # type: ignore[no-untyped-def]
            options, state = await qk.passkeys.registration_options(s, state_for)
            return await qk.passkeys.register(
                s,
                principal,
                state=kw.get("state", state),
                credential=credential_for(options),
                name="x",
            )

        bad = {
            "another site (wrong origin)": lambda o: key.create(
                o, origin="https://evil.example.com"
            ),
            "another relying party id": lambda o: key.create(o, rp_id="evil.example.com"),
            "a different challenge": lambda o: key.create(o, challenge="d3Jvbmc"),
        }
        for name, make in bad.items():
            with pytest.raises(AuthError) as err:
                await attempt(make)
            assert err.value.code == "invalid_security_key", name
        with pytest.raises(InvalidToken):  # a state token someone else was given
            options, state = await qk.passkeys.registration_options(s, other)
            await qk.passkeys.register(
                s, principal, state=state, credential=key.create(options), name="x"
            )
        with pytest.raises(InvalidToken):
            await attempt(lambda o: key.create(o), state="not-a-state")
        assert (await s.execute(select(WebAuthnCredential))).scalars().all() == []
        options, state = await qk.passkeys.registration_options(s, principal)
        await qk.passkeys.register(
            s, principal, state=state, credential=key.create(options), name="ok"
        )
        with pytest.raises(InvalidToken):  # a challenge answers only once
            await qk.passkeys.register(
                s, principal, state=state, credential=key.create(options), name="again"
            )
        options, state = await qk.passkeys.registration_options(s, principal)
        with pytest.raises(Conflict) as dup:  # the same physical key cannot be added twice
            await qk.passkeys.register(
                s, principal, state=state, credential=key.create(options), name="dup"
            )
        assert dup.value.code == "security_key_exists"


async def test_at_most_ten_keys(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        for i in range(10):
            await add_key(qk, s, principal, name=f"key{i}")
        with pytest.raises(AuthError) as err:
            await qk.passkeys.registration_options(s, principal)
        assert err.value.code == "too_many_keys"


async def test_repeated_options_calls_cannot_register_past_the_cap(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-340: options handed out while there was room cannot all be redeemed."""
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        for i in range(9):
            await add_key(qk, s, principal, name=f"key{i}")
        pending = []
        for _ in range(3):  # each is asked while only nine keys exist
            auth = VirtualAuthenticator()
            options, state = await qk.passkeys.registration_options(s, principal)
            pending.append((auth.create(options), state))
        await qk.passkeys.register(
            s, principal, state=pending[0][1], credential=pending[0][0], name="tenth"
        )
        with pytest.raises(AuthError) as err:
            await qk.passkeys.register(
                s, principal, state=pending[1][1], credential=pending[1][0], name="eleventh"
            )
        assert err.value.code == "too_many_keys"


# ---- signing in with a key ----


async def test_a_key_completes_the_login(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        key, _ = await add_key(qk, s, principal)
        first = await mfa_login(qk, s)
        assert first.mfa_methods == ("webauthn", "recovery") and first.webauthn_options
        assert [c["id"] for c in first.webauthn_options["allowCredentials"]] == [key.id]
        done = await qk.mfa.complete_login(
            s, ticket=first.mfa_ticket, webauthn=key.get(first.webauthn_options), ctx=HOME
        )
        assert (
            done.status == "ok"
            and (await qk.sessions.authenticate(s, done.tokens.access_token)).email
            == "ann@example.com"
        )
        row = (await s.execute(select(WebAuthnCredential))).scalar_one()
        assert row.sign_count == key.sign_count and row.last_used_at is not None
        methods = [
            r.details
            for r in (
                await s.execute(select(AuditLog).where(AuditLog.event == "auth.sign_in"))
            ).scalars()
        ]
        assert {"method": "password+webauthn"} in methods
        with pytest.raises(InvalidToken):  # the ticket works once
            await qk.mfa.complete_login(
                s, ticket=first.mfa_ticket, webauthn=key.get(first.webauthn_options)
            )


async def test_login_refuses_every_bad_assertion(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    qk = make_qauth(
        public_url="https://app.example.com", mfa_attempts=50
    )  # six bad tries must not lock
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        key, _ = await add_key(qk, s, principal)
        attacker = VirtualAuthenticator()
        prime = await mfa_login(qk, s)  # one real sign-in, so the key's counter is above zero
        await qk.mfa.complete_login(
            s, ticket=prime.mfa_ticket, webauthn=key.get(prime.webauthn_options), ctx=HOME
        )
        other = await mfa_login(qk, s)
        stale_options = other.webauthn_options
        fresh = await mfa_login(qk, s)
        options = fresh.webauthn_options
        before = (await s.execute(select(WebAuthnCredential.sign_count))).scalar_one()
        cases = {
            "signed by another key": key.get(options, key=attacker.key),
            "a key that was never registered": attacker.get(options),
            "another site": key.get(options, origin="https://evil.example.com"),
            "a different challenge": key.get(options, challenge="d3Jvbmc"),
            "another login's challenge": key.get(stale_options),
            "a counter that did not go up": key.get(options, sign_count=1),  # the stored count is 1
        }
        for name, credential in cases.items():
            try:
                await qk.mfa.complete_login(
                    s, ticket=fresh.mfa_ticket, webauthn=credential, ctx=HOME
                )
            except InvalidCredentials:
                continue
            pytest.fail(f"accepted: {name}")
        assert (
            await s.execute(select(WebAuthnCredential.sign_count))
        ).scalar_one() == before  # unchanged
        # SEC-362: only the counter that did not go up is recorded as a possible clone
        clones = (
            (
                await s.execute(
                    select(AuditLog).where(AuditLog.event == "mfa.security_key_clone_suspected")
                )
            )
            .scalars()
            .all()
        )
        assert len(clones) == 1 and clones[0].outcome == "failure"
        good = key.get(options)
        assert (
            await qk.mfa.complete_login(s, ticket=fresh.mfa_ticket, webauthn=good, ctx=HOME)
        ).status == "ok"
        again = await mfa_login(qk, s)
        with pytest.raises(InvalidCredentials):  # replaying an old assertion (same counter)
            await qk.mfa.complete_login(s, ticket=again.mfa_ticket, webauthn=good, ctx=HOME)


async def test_a_ticket_without_keys_cannot_be_answered_with_one(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    import pyotp

    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        start = await qk.mfa.begin_enrollment(s, principal)
        await qk.mfa.confirm_enrollment(
            s, principal, pyotp.TOTP(start.secret).at(int(qk.clock().timestamp()))
        )
        ticket = await mfa_login(qk, s)
        assert ticket.mfa_methods == ("totp", "recovery") and ticket.webauthn_options is None
        stranger = VirtualAuthenticator()
        with pytest.raises(InvalidCredentials):
            await qk.mfa.complete_login(
                s, ticket=ticket.mfa_ticket, webauthn=stranger.get({"challenge": "YWJj"}), ctx=HOME
            )


async def test_wrong_assertions_are_throttled_like_wrong_codes(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(public_url="https://app.example.com", mfa_attempts=3)
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(q, s)
        key, _ = await add_key(q, s, principal)
        attacker = VirtualAuthenticator()
        ticket = await mfa_login(q, s)
        for _ in range(3):
            with pytest.raises(InvalidCredentials):
                await q.mfa.complete_login(
                    s,
                    ticket=ticket.mfa_ticket,
                    webauthn=key.get(ticket.webauthn_options, key=attacker.key),
                    ctx=HOME,
                )
        with pytest.raises(InvalidCredentials):  # locked: even the real key is refused
            await q.mfa.complete_login(
                s, ticket=ticket.mfa_ticket, webauthn=key.get(ticket.webauthn_options), ctx=HOME
            )


async def test_a_key_only_account_can_still_use_a_recovery_code(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, _ = await service_signed_in(qk, s)
        _, done = await add_key(qk, s, principal)
        ticket = await mfa_login(qk, s)
        with pytest.raises(InvalidCredentials):
            await qk.mfa.complete_login(
                s, ticket=ticket.mfa_ticket, code="123456", ctx=HOME
            )  # no authenticator app
        ok = await qk.mfa.complete_login(
            s, ticket=ticket.mfa_ticket, code=done.recovery_codes[0], ctx=HOME
        )
        assert ok.status == "ok"


# ---- step-up and sensitive actions with a key ----


async def test_step_up_with_a_key_and_what_it_unlocks(qk, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, tokens = await service_signed_in(qk, s)
        key, _ = await add_key(qk, s, principal)
        clock.advance(minutes=6)  # the first step-up is stale
        principal = await qk.sessions.authenticate(s, tokens.access_token)
        with pytest.raises(AuthError) as err:
            await qk.credentials.change_password(
                s, principal, current_password=PW, new_password="A-brand-new-passphrase-1"
            )
        assert err.value.code == "mfa_required"  # no code to type, and no fresh step-up
        with pytest.raises(AuthError) as err2:
            await qk.stepup.perform(
                s, principal, password=PW
            )  # password alone is not enough any more
        assert err2.value.code == "mfa_required"
        options, state = await qk.passkeys.assertion_state(s, principal)
        with pytest.raises(InvalidCredentials):
            await qk.stepup.perform(
                s,
                principal,
                password=PW,
                webauthn_state=state,
                webauthn=key.get(options, key=VirtualAuthenticator().key),
            )
        options, state = await qk.passkeys.assertion_state(s, principal)
        await qk.stepup.perform(
            s, principal, password=PW, webauthn_state=state, webauthn=key.get(options)
        )
        fresh = await qk.sessions.authenticate(s, tokens.access_token)
        qk.stepup.require(fresh)
        await qk.credentials.change_password(
            s, fresh, current_password=PW, new_password="A-brand-new-passphrase-1"
        )  # the fresh step-up stands in for a code
        assert user.id


async def test_a_state_answers_once_and_belongs_to_one_person(qk, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, principal, tokens = await service_signed_in(qk, s)
        key, _ = await add_key(qk, s, principal)
        _, bob, _ = await service_signed_in(qk, s, "bob@example.com")
        options, state = await qk.passkeys.assertion_state(s, principal)
        good = key.get(options)
        await qk.stepup.perform(s, principal, password=PW, webauthn_state=state, webauthn=good)
        with pytest.raises(InvalidCredentials):  # replaying the whole answer
            await qk.stepup.perform(s, principal, password=PW, webauthn_state=state, webauthn=good)
        with pytest.raises(AuthError):
            await qk.passkeys.assertion_state(s, bob)  # Bob has no keys yet
        bobs_key, _ = await add_key(qk, s, bob)
        options, state = await qk.passkeys.assertion_state(s, principal)
        with pytest.raises(InvalidCredentials):  # Bob cannot answer with Ann's state
            await qk.stepup.perform(
                s, bob, password=PW, webauthn_state=state, webauthn=bobs_key.get(options)
            )
        assert tokens


# ---- removing keys ----


async def test_removing_keys(qk, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, tokens = await service_signed_in(qk, s)
        _, bob, bob_tokens = await service_signed_in(qk, s, "bob@example.com")
        k1, _ = await add_key(qk, s, principal, name="one")
        await add_key(qk, s, principal, name="two")
        rows = await qk.passkeys.credentials(s, user.id)
        clock.advance(minutes=6)
        stale = await qk.sessions.authenticate(s, tokens.access_token)
        with pytest.raises(AuthError) as err:
            await qk.passkeys.remove(s, stale, rows[0].id)
        assert err.value.code == "step_up_required"
        options, state = await qk.passkeys.assertion_state(s, stale)
        await qk.stepup.perform(
            s, stale, password=PW, webauthn_state=state, webauthn=k1.get(options)
        )
        fresh = await qk.sessions.authenticate(s, tokens.access_token)
        await qk.stepup.perform(s, bob, password=PW)  # Bob's step-up went stale too
        bob_fresh = await qk.sessions.authenticate(s, bob_tokens.access_token)
        with pytest.raises(NotFound):
            await qk.passkeys.remove(s, bob_fresh, rows[0].id)  # someone else's key
        await qk.passkeys.remove(s, fresh, rows[0].id)
        assert (await s.get(User, user.id)).mfa_enabled  # one key is left
        await qk.passkeys.remove(s, fresh, rows[1].id)
        gone = await s.get(User, user.id)
        assert (
            not gone.mfa_enabled and (await s.execute(select(RecoveryCode))).scalars().all() == []
        )
        assert (
            await qk.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        ).status == "ok"  # no second factor now


async def test_removing_the_last_key_keeps_mfa_when_an_app_is_set_up(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    import pyotp

    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        await add_key(qk, s, principal)
        start = await qk.mfa.begin_enrollment(s, principal)  # a key-only person may add an app
        await qk.mfa.confirm_enrollment(
            s, principal, pyotp.TOTP(start.secret).at(int(qk.clock().timestamp()))
        )
        (row,) = await qk.passkeys.credentials(s, user.id)
        await qk.passkeys.remove(s, principal, row.id)
        assert (await s.get(User, user.id)).mfa_enabled  # the authenticator app is still a factor
        ticket = await mfa_login(qk, s)
        assert ticket.mfa_methods == ("totp", "recovery")


async def test_disabling_mfa_or_an_admin_reset_removes_the_keys(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        _, done = await add_key(qk, s, principal)
        await qk.mfa.admin_reset(s, user.id)
        assert await qk.passkeys.credentials(s, user.id) == []
        ann2, p2, _ = await service_signed_in(qk, s, "bob@example.com")
        await add_key(qk, s, p2)
        await qk.mfa.disable(s, p2, password=PW, code="")  # a fresh step-up stands in for a code
        assert (
            await qk.passkeys.credentials(s, ann2.id) == []
            and not (await s.get(User, ann2.id)).mfa_enabled
        )
        assert done.recovery_codes


async def test_export_lists_keys_by_name_only_and_deleting_the_account_removes_them(
    qk, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, principal, _ = await service_signed_in(qk, s)
        key, _ = await add_key(qk, s, principal, name="Work key")
        export = await qk.privacy.export_user(s, user.id)
        assert export["security_keys"][0]["name"] == "Work key"
        assert key.id not in str(export) and "public_key" not in str(export)
        await qk.privacy.delete_user(s, user.id)
        assert (await s.execute(select(WebAuthnCredential))).scalars().all() == []


async def test_options_for_an_unknown_app_mint_no_signing_key(qk, session_factory) -> None:  # type: ignore[no-untyped-def]
    """SEC-300: an anonymous caller naming a made-up app must not create a key per call."""
    import uuid

    from sqlalchemy import func, select

    from qauth.models import SigningKey

    async with session_factory() as s:
        await qk.keys.ring(s)
        before = (await s.execute(select(func.count()).select_from(SigningKey))).scalar_one()
        for _ in range(3):
            realm = await qk.realms.for_sign_in(s, "no-such-app")
            options, state = await qk.passkeys.login_options(s, realm)
            assert state and options
        after = (await s.execute(select(func.count()).select_from(SigningKey))).scalar_one()
    assert after == before
    assert uuid.UUID(str(realm))
