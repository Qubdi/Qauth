# SPDX-License-Identifier: Apache-2.0
"""Login, sessions, refresh-token rotation and immediate revocation."""

from __future__ import annotations

import asyncio
import math
import uuid
import weakref
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn.helpers import bytes_to_base64url

from ..audit import NO_CONTEXT, Events
from ..config import RequestContext
from ..errors import AuthError, InvalidCredentials
from ..models import INSTANCE_REALM_ID, KnownAddress, User
from .accounts import canonical_email
from .sessions_common import (
    LoginResult,
    _user_actor,
)

if TYPE_CHECKING:
    from ..app import Qauth
    from .sessions_common import TokenPair


class LoginMixin:
    """Sessions: login (split out of sessions.py, REPO-031)."""

    if TYPE_CHECKING:  # what Sessions (the class this is mixed into) provides
        q: Qauth
        _locks: weakref.WeakValueDictionary[str, asyncio.Lock]

        async def start_session(
            self,
            session: AsyncSession,
            user: User,
            ctx: RequestContext,
            *,
            method: str,
            idp_sid: str | None = None,
        ) -> TokenPair: ...

    # ---- login ----

    async def login(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
        ctx: RequestContext = NO_CONTEXT,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> LoginResult:
        """Check the password, among the people of one pool (the instance's unless `realm_id`). Wrong password, unknown email, disabled and password-less
        accounts all raise the same InvalidCredentials, and each costs one password hash (a locked or rate-limited one costs none)."""
        # SEC-093: attempts on one account are handled one after another inside this process, so
        # a parallel burst cannot all pass the lock check before the first failure is counted. (Copies of the
        # server running side by side still race; the per-address rate limit bounds that.)
        email_norm = canonical_email(email)
        key = email_norm if realm_id == INSTANCE_REALM_ID else f"{realm_id}:{email_norm}"
        async with self._account_lock(key):
            return await self._login(
                session, email=email, password=password, ctx=ctx, realm_id=realm_id
            )

    def _account_lock(self, key: str) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        return lock

    async def _login(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
        ctx: RequestContext,
        realm_id: uuid.UUID,
    ) -> LoginResult:
        q, cfg = self.q, self.q.config
        now = q.clock()
        email_norm = canonical_email(email)
        # the same address in another pool is another person: it must not share a lockout
        acct = q.keyed.hash(
            email_norm if realm_id == INSTANCE_REALM_ID else f"{realm_id}:{email_norm}"
        )
        ip_hash = q.keyed.hash(ctx.ip_key)
        k_rate, k_pair, k_acct = (
            f"login:rate:{ip_hash}",
            f"login:ae:{acct}:{ip_hash}",
            f"login:a:{acct}",
        )
        throttle = q.stores.throttle

        user = await q.accounts.get_by_email(session, email_norm, realm_id)
        rate = await throttle.hit(session, k_rate, window=60, now=now)
        await session.commit()

        retry_at: datetime | None = None
        if rate > cfg.rate_limit_per_minute:
            retry_at = now + timedelta(seconds=60)

        async def lock_until() -> datetime | None:
            pair_lock = await throttle.check(session, k_pair, now)
            acct_lock = await throttle.check(session, k_acct, now)
            if (
                acct_lock is not None
                and user is not None
                and await self._is_known(session, user, ctx)
            ):
                acct_lock = None  # the owner's usual address is not locked out by strangers
            return max((lock for lock in (pair_lock, acct_lock) if lock is not None), default=None)

        locked = await lock_until()
        if locked is not None:
            retry_at = max(retry_at, locked) if retry_at else locked

        stored = user.password_hash if user is not None else None
        if retry_at is not None:
            # SEC-301: already rate-limited or locked, so nothing is verified (a flood of attempts
            # on a locked account must not cost one argon2 hash each). Whether a lock exists is
            # already told by Retry-After, and it is the same for known and unknown addresses.
            valid = False
        else:
            valid = await asyncio.to_thread(
                q.hasher.verify_or_dummy, stored, password
            )  # one verification
        if retry_at is None:
            # parallel guesses all pass the check above before any of them has failed, so look
            # again now that the (slow) verification is done
            locked = await lock_until()
            retry_at = locked
        if not await q.sso.password_allowed(session, realm_id, user):
            # SEC-111: counted, and answered with the lock's Retry-After, exactly like any other
            # address, so a lockout cannot tell a pool administrator (who may still use a password
            # in an SSO-only pool) from anybody else
            return await self._fail(
                session,
                email_norm,
                user,
                ctx,
                "password_login_disabled",
                retry_at,
                count=retry_at is None,
                keys=(k_pair, k_acct),
                realm_id=realm_id,
            )
        if retry_at is not None:
            return await self._fail(
                session,
                email_norm,
                user,
                ctx,
                "locked",
                retry_at,
                realm_id=realm_id,
                budgeted=True,
            )
        if user is None:
            # counted like any wrong password (on keyed hashes), so a lockout, and the Retry-After
            # it brings, looks the same for an address with no account
            return await self._fail(
                session,
                email_norm,
                None,
                ctx,
                "unknown_email",
                None,
                count=True,
                keys=(k_pair, k_acct),
                realm_id=realm_id,
            )
        if not valid:
            reason = "no_password" if stored is None else "bad_password"
            return await self._fail(
                session,
                email_norm,
                user,
                ctx,
                reason,
                None,
                count=True,
                keys=(k_pair, k_acct),
                realm_id=realm_id,
            )
        if user.status != "active":
            return await self._fail(
                session,
                email_norm,
                user,
                ctx,
                "disabled",
                None,
                count=True,
                keys=(k_pair, k_acct),
                realm_id=realm_id,
            )

        if (
            not user.email_verified
            and (
                cfg.require_verified_email
                or (
                    user.self_registered and user.realm_id != INSTANCE_REALM_ID
                )  # sign-up to a pool
                or (user.self_registered and (await q.signup.settings(session))["require_verified"])
            )
            # if email stopped working the gate stays on (nobody could verify, so they wait for an
            # administrator); instance admins are let in, so the instance cannot lock itself out
            and (user.is_admin is False or await q.email.enabled(session))
        ):
            await session.commit()
            raise AuthError("email_not_verified", status=403)  # only revealed after the password
        if stored is not None:
            max_age = (await q.realms.password_rules(session, user.realm_id)).max_age_days
            changed = user.password_changed_at or user.created_at
            if max_age is not None and now - changed > timedelta(days=max_age):
                user.must_change_password = True
        if stored is not None:
            await self._recheck_breach(session, user, password, ctx)
        new_address = not await self._is_known(session, user, ctx) and await self._has_history(
            session, user
        )
        risk = await q.risk.assess(session, user, ctx, address_new=new_address)
        asks_code = (
            not user.mfa_enabled and risk.challenging and await q.risk.can_challenge(session, user)
        )
        if not asks_code:  # a code mail says it already
            self._risk_alert(session, user, ctx, risk)
        if stored is not None and q.hasher.needs_rehash(stored):
            user.password_hash = await asyncio.to_thread(q.hasher.hash, password)
        user.last_login_at = now
        if asks_code:
            # an unusual place and no authenticator: a code sent to their own verified email
            code, digest = q.risk.new_code(user)
            ticket = await self._mfa_ticket(session, user, {"rk": "email", "ec": digest})
            q.email.queue(
                session,
                user.email,
                "Your sign-in code",
                f"Your sign-in code is {code}. It works once, for {cfg.mfa_ticket_ttl // 60} minutes."
                " Someone is signing in to your account from a new "
                f"{' and '.join(r.removeprefix('new ') for r in risk.reasons() if r != 'new address')}."
                "\n\nIf this was not you, do not give anyone this code.",
                realm_id=user.realm_id,
            )
            q.audit.write(
                session,
                Events.RISK_CHALLENGE,
                actor=_user_actor(user),
                ctx=ctx,
                target_type="user",
                target_id=str(user.id),
                details={"signals": risk.reasons(), "method": "email"},
            )
            await session.commit()
            return LoginResult("mfa_required", mfa_ticket=ticket, mfa_methods=("email",))
        if user.mfa_enabled:
            made = await q.passkeys.authentication_options(session, user)
            ticket = await self._mfa_ticket(
                session, user, {"wch": bytes_to_base64url(made[1])} if made else None
            )
            methods = (
                *(("totp",) if user.mfa_secret_enc else ()),
                *(("webauthn",) if made else ()),
                "recovery",
            )
            await session.commit()
            return LoginResult(
                "mfa_required",
                mfa_ticket=ticket,
                mfa_methods=methods,
                webauthn_options=made[0] if made else None,
            )
        device = await self.sign_in_succeeded(session, user, ctx)
        pair = await self.start_session(session, user, ctx, method="password")
        await session.commit()
        return LoginResult(
            "ok",
            tokens=pair,
            must_change_password=user.must_change_password,
            mfa_enrollment_required=await q.accounts.mfa_enrollment_required(session, user),
            device_id=device,
        )

    async def passkey_login(
        self,
        session: AsyncSession,
        *,
        state: str,
        credential: dict[str, Any],
        ctx: RequestContext = NO_CONTEXT,
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
    ) -> LoginResult:
        """Sign in with a passkey alone: no password, and no second step, because the device held
        the key and checked it was the person (two factors). Every refusal is the same
        `InvalidCredentials`, so nothing says whether an account exists."""
        q, cfg = self.q, self.q.config
        now = q.clock()
        ip_hash = q.keyed.hash(ctx.ip_key)
        rate = await q.stores.throttle.hit(session, f"login:rate:{ip_hash}", window=60, now=now)
        await session.commit()

        async def refuse(reason: str, user: User | None = None) -> Any:
            if await q.unauthenticated_failure(session, "passkey", ctx) is not None:
                q.audit.write(
                    session,
                    Events.SIGN_IN_FAILED,
                    outcome="failure",
                    ctx=ctx,
                    realm_id=realm_id,
                    target_type="user",
                    target_id=str(user.id) if user else "",
                    details={"reason": reason, "method": "passkey"},
                )
            await session.commit()
            raise InvalidCredentials()

        if rate > cfg.rate_limit_per_minute:
            raise InvalidCredentials(retry_after=60)
        try:
            user = await q.passkeys.find_for_login(session, state, credential, realm_id)
        except InvalidCredentials:
            return await refuse("bad_passkey")
        if user.status != "active":
            return await refuse("disabled", user)
        if not await q.sso.password_allowed(session, realm_id, user):
            return await refuse("password_login_disabled", user)  # the pool requires single sign-on
        if not user.email_verified and (
            cfg.require_verified_email
            or (user.self_registered and user.realm_id != INSTANCE_REALM_ID)
            or (user.self_registered and (await q.signup.settings(session))["require_verified"])
        ):
            await session.commit()
            raise AuthError("email_not_verified", status=403)
        new_address = not await self._is_known(session, user, ctx) and await self._has_history(
            session, user
        )
        self._risk_alert(
            session, user, ctx, await q.risk.assess(session, user, ctx, address_new=new_address)
        )
        user.last_login_at = now
        device = await self.sign_in_succeeded(session, user, ctx)
        pair = await self.start_session(session, user, ctx, method="passkey")
        await session.commit()
        return LoginResult("ok", tokens=pair, device_id=device)

    async def _recheck_breach(
        self, session: AsyncSession, user: User, password: str, ctx: RequestContext
    ) -> None:
        """The password is right. If the breach check is on, look it up again (a password can
        appear in a breach long after it was chosen) at most every `breach_recheck_hours` per
        person; if it is listed now, the person must choose a new one before anything else. They
        are not locked out, and an unreachable service changes nothing."""
        q, cfg = self.q, self.q.config
        checker = q.breach_checker
        if checker is None or cfg.breach_recheck_hours <= 0 or user.must_change_password:
            return
        if not await q.stores.ephemeral.claim(
            session,
            f"breach-recheck:{user.id.hex}",
            ttl=cfg.breach_recheck_hours * 3600,
            now=q.clock(),
        ):
            return
        lookup = getattr(checker, "lookup", None)
        key = f"breach-recheck:{user.id.hex}"
        # DB-061: the claim is saved and the transaction (and its pooled connection) ends before
        # the up-to-3-second call to the breach service. What is pending on `user` (a password
        # age flag) would be committed by this sign-in anyway.
        await session.commit()
        try:
            found = await lookup(password) if lookup else await checker.is_breached(password)
        except Exception:  # noqa: BLE001 - a broken checker must never stop a sign-in
            found = None
        if found is None:
            # SRV-054: an outage is not a recheck; give the claim back so the next sign-in tries
            # again instead of waiting out `breach_recheck_hours` (stores without release keep it)
            release = getattr(q.stores.ephemeral, "release", None)
            if release is not None:
                await release(session, key)
            return
        if not found:
            return
        user.must_change_password = True
        q.audit.write(
            session,
            Events.PASSWORD_BREACHED,
            actor=_user_actor(user),
            ctx=ctx,
            target_type="user",
            target_id=str(user.id),
        )
        q.recovery.alert(
            session,
            user,
            "Choose a new password",
            "The password you use to sign in has appeared in a known data breach, so you will be asked"
            " to choose a new one. Do not use it anywhere else.",
        )

    def _risk_alert(
        self, session: AsyncSession, user: User, ctx: RequestContext, risk: Any
    ) -> None:
        """Tell the person about a sign-in from somewhere new (the pool's choice may be off)."""
        if not risk.unusual:
            return
        what = ", ".join(r.removeprefix("new ") for r in risk.reasons())
        self.q.recovery.alert(
            session,
            user,
            "New sign-in to your account",
            f"Your account was just signed in to from a new {what} (address {ctx.ip or 'unknown'}"
            + (f", country {ctx.country}" if ctx.country else "")
            + ").",
        )

    async def sign_in_succeeded(
        self, session: AsyncSession, user: User, ctx: RequestContext
    ) -> str:
        """Called once every step of a sign-in has passed (after two-step verification when it is
        on): only now is the address trusted and the address-and-account failure count cleared. A
        password alone must not lift a lockout or mark an address as the owner's."""
        q = self.q
        ip_hash = q.keyed.hash(ctx.ip_key)
        email_norm = canonical_email(user.email)
        # the key the failures were counted under: a pool's people have their own (see login)
        acct = q.keyed.hash(
            email_norm if user.realm_id == INSTANCE_REALM_ID else f"{user.realm_id}:{email_norm}"
        )
        await q.stores.throttle.reset(session, f"login:ae:{acct}:{ip_hash}")
        await self._remember(session, user, ctx)
        return await q.risk.remember(session, user, ctx)  # the device id to give the browser

    async def _fail(
        self,
        session: AsyncSession,
        email: str,
        user: User | None,
        ctx: RequestContext,
        reason: str,
        retry_at: datetime | None,
        *,
        count: bool = False,
        keys: tuple[str, str] = ("", ""),
        realm_id: uuid.UUID = INSTANCE_REALM_ID,
        budgeted: bool = False,
    ) -> Any:
        q, cfg = self.q, self.q.config
        now = q.clock()
        if budgeted and await q.unauthenticated_failure(session, "login-locked", ctx) is None:
            # SEC-301: attempts on a locked key write audit rows only within a per-address budget
            await session.commit()
            wait = None if retry_at is None else max(1, math.ceil((retry_at - now).total_seconds()))
            raise InvalidCredentials(retry_after=wait)
        if count:
            fail_a = await q.stores.throttle.fail(
                session,
                keys[0],
                limit=cfg.login_attempts,
                window=cfg.login_window,
                lockout=cfg.lockout_seconds,
                now=now,
            )
            fail_b = await q.stores.throttle.fail(
                session,
                keys[1],
                limit=cfg.login_attempts * cfg.account_ceiling_multiplier,
                window=cfg.login_window,
                lockout=cfg.lockout_seconds,
                now=now,
            )
            ceiling = cfg.login_attempts * cfg.account_ceiling_multiplier
            for result, limit in ((fail_a, cfg.login_attempts), (fail_b, ceiling)):
                if result.locked_until is not None and result.count == limit:  # just locked
                    q.audit.write(
                        session,
                        Events.LOCKOUT,
                        outcome="failure",
                        ctx=ctx,
                        realm_id=realm_id,
                        identifier=email,
                        target_type="user",
                        target_id=str(user.id) if user else "",
                    )
        q.audit.write(
            session,
            Events.SIGN_IN_FAILED,
            outcome="failure",
            ctx=ctx,
            realm_id=realm_id,
            identifier=email,
            target_type="user",
            target_id=str(user.id) if user else "",
            details={"reason": reason},
        )
        await session.commit()
        wait = None if retry_at is None else max(1, math.ceil((retry_at - now).total_seconds()))
        raise InvalidCredentials(retry_after=wait)

    async def _known_rows(
        self, session: AsyncSession, user: User, ctx: RequestContext
    ) -> list[KnownAddress]:
        # looked up under every live key (SEC-128): while secret_key_previous is set, rows written
        # under the old key still count, so rotating the secret does not turn every usual address
        # into a "new address"
        hashes = self.q.keyed.hashes(ctx.ip_key)
        rows = await session.execute(
            select(KnownAddress).where(
                KnownAddress.user_id == user.id, KnownAddress.ip_hash.in_(hashes)
            )
        )
        return list(rows.scalars())

    async def _is_known(self, session: AsyncSession, user: User, ctx: RequestContext) -> bool:
        cutoff = self.q.clock() - timedelta(days=self.q.config.known_address_days)
        return any(row.last_success > cutoff for row in await self._known_rows(session, user, ctx))

    async def _has_history(self, session: AsyncSession, user: User) -> bool:
        """True if this person has signed in from at least one address before (so a new address
        is worth an alert, and the very first sign-in is not)."""
        rows = await session.execute(
            select(KnownAddress.ip_hash).where(KnownAddress.user_id == user.id).limit(1)
        )
        return rows.first() is not None

    async def _remember(self, session: AsyncSession, user: User, ctx: RequestContext) -> None:
        now = self.q.clock()
        rows = await self._known_rows(session, user, ctx)
        if rows:
            for row in rows:
                row.last_success = now
            return
        ip_hash = self.q.keyed.hash(ctx.ip_key)
        try:
            async with session.begin_nested():
                session.add(KnownAddress(user_id=user.id, ip_hash=ip_hash, last_success=now))
        except IntegrityError:
            pass  # another request remembered it first

    async def _mfa_ticket(
        self, session: AsyncSession, user: User, claims: dict[str, Any] | None = None
    ) -> str:
        ring = await self.q.keys.ring(session, user.realm_id)
        return self.q.keys.issue(
            ring,
            sub=str(user.id),
            typ="mfa",
            ttl=self.q.config.mfa_ticket_ttl,
            # a password reset or "sign out everywhere" raises the version and so ends the ticket
            claims={**(claims or {}), "sv": user.session_version},
        )
