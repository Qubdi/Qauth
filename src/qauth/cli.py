# SPDX-License-Identifier: Apache-2.0
"""Command line tools for operators: recover access and run maintenance without the web UI.

Settings come from the environment:
  QAUTH_DATABASE_URL   SQLAlchemy async URL, for example postgresql+asyncpg://...
  QAUTH_SECRET_KEY     the same secret the application uses
  QAUTH_REDIS_URL      optional
  QAUTH_PRODUCT        name recorded in audit rows (default "cli")
  QAUTH_<FIELD>        any other QauthConfig setting, as the server reads it (QAUTH_ISSUER,
                       QAUTH_AUDIT_RETENTION_DAYS, QAUTH_PUBLIC_URL, ...)

Passwords are read from standard input or a prompt, never from an argument, so they do not end up
in shell history or the process list.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import getpass
import os
import sys
import types
import typing
from collections.abc import Sequence

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from . import Qauth, QauthConfig
from .audit import Actor, Events
from .errors import AuthError
from .migrations import migrate
from .models import INSTANCE_REALM_ID
from .operations.maintenance import run_maintenance


def _operator() -> str:
    """Who ran the command: QAUTH_OPERATOR, else the operating-system user."""
    name = os.environ.get("QAUTH_OPERATOR", "")
    if not name:
        try:
            name = getpass.getuser()
        except (
            KeyError,
            OSError,
            ImportError,
        ):  # no passwd entry (a container with an arbitrary uid)
            name = ""
    return name[:100]


CLI_ACTOR = Actor("system", "cli", _operator())


def _opt(name: str) -> str | None:
    """The variable, or the contents of the file named by `<name>_FILE` (Docker secrets)."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read().strip() or None
        except OSError as exc:
            raise SystemExit(f"error: {name}_FILE: cannot read {path}: {exc.strerror}") from exc
    return os.environ.get(name) or None


def _env(name: str, default: str | None = None) -> str:
    value = _opt(name) or default
    if not value:
        raise SystemExit(f"error: set {name}")
    return value


def _read_password(from_stdin: bool, confirm: bool = True) -> str:
    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
        if confirm and getpass.getpass("Repeat password: ") != password:
            raise SystemExit("error: the passwords do not match")
    return password


def _coerce(name: str, raw: str, annotation: object) -> object:
    """A string from the environment as the type of the config field (the server reads the same)."""
    origin = typing.get_origin(annotation)
    args = [a for a in typing.get_args(annotation) if a is not type(None)]
    if origin in (typing.Union, types.UnionType):
        return None if raw.strip().lower() in {"", "none", "null"} else _coerce(name, raw, args[0])
    if annotation is bool:
        value = raw.strip().lower()
        if value in {"1", "true", "yes", "on"}:
            return True
        if value in {"0", "false", "no", "off"}:
            return False
        raise SystemExit(f"error: QAUTH_{name}: expected true or false, got {raw!r}")
    try:
        if annotation is int:
            return int(raw)
        if annotation is float:
            return float(raw)
    except ValueError:
        raise SystemExit(f"error: QAUTH_{name}: expected a number, got {raw!r}") from None
    if origin in (tuple, frozenset):
        items = [part.strip() for part in raw.split(",") if part.strip()]
        return tuple(items) if origin is tuple else frozenset(items)
    return raw


def _config_from_env() -> QauthConfig:
    """OPS-006: every `QAUTH_<FIELD>` the server accepts (issuer, retention, webhook and
    password settings...) applies to the command line too, so a maintenance run behaves like the
    server. `QAUTH_PRODUCT` defaults to "cli"."""
    hints = typing.get_type_hints(QauthConfig)
    values: dict[str, object] = {"product": "cli"}
    for field in dataclasses.fields(QauthConfig):
        if field.name == "clock":
            continue
        raw = _opt(f"QAUTH_{field.name.upper()}")
        if raw is not None:
            values[field.name] = _coerce(field.name.upper(), raw, hints[field.name])
    values["secret_key"] = _env("QAUTH_SECRET_KEY")
    try:
        return QauthConfig(**values)  # type: ignore[arg-type]
    except ValueError as exc:
        raise SystemExit(f"error: {exc}") from exc


async def _run(args: argparse.Namespace) -> int:
    engine = create_async_engine(_env("QAUTH_DATABASE_URL"), hide_parameters=True)
    try:
        if args.command == "migrate":
            await migrate(engine)
            print("schema is up to date")
            return 0
        q = Qauth(_config_from_env())
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            return await _command(q, session, args)
    finally:
        await engine.dispose()


async def _find(q: Qauth, session: AsyncSession, email: str):  # type: ignore[no-untyped-def]
    user = await q.accounts.get_by_email(session, email)
    if user is None:
        raise AuthError("user_not_found", status=404)
    return user


async def _command(q: Qauth, session: AsyncSession, args: argparse.Namespace) -> int:
    if args.command == "create-admin":
        password = _read_password(args.password_stdin)
        user = await q.accounts.create_user(
            session,
            email=args.email,
            password=password,
            display_name=args.name or "",
            is_admin=True,
            must_change_password=False,
            actor=CLI_ACTOR,
        )
        print(f"created instance admin {user.email}")
    elif args.command == "reset-password":
        user = await _find(q, session, args.email)
        temp = await q.credentials.admin_reset_password(session, user.id, actor=CLI_ACTOR)
        print(f"temporary password for {user.email} (shown once; it must be changed at sign-in):")
        print(temp)
    elif args.command == "mfa-reset":
        user = await _find(q, session, args.email)
        await q.mfa.admin_reset(session, user.id, actor=CLI_ACTOR)
        print(f"MFA removed for {user.email}; all their sessions ended")
    elif args.command == "rotate-keys":
        if args.retire_old and not args.yes:
            print(
                "error: --retire-old also ends every access token signed with the old keys "
                "(a browser refreshes by itself, an API client must sign in again); "
                "add --yes to confirm",
                file=sys.stderr,
            )
            return 1
        kid = await q.keys.rotate(session)
        retired: list[str] = []
        if args.retire_old:
            ring = await q.keys.ring(session)
            for old in [k for k in ring.keys if k != kid]:
                await q.keys.retire(session, old)
                retired.append(old)
        # every pool of people has its own keys: they are rotated together
        others = [r for r in await q.keys.realms_with_keys(session) if r != INSTANCE_REALM_ID]
        for realm_id in others:
            new = await q.keys.rotate(session, realm_id)
            if args.retire_old:
                ring = await q.keys.ring(session, realm_id)
                for old in [k for k in ring.keys if k != new]:
                    await q.keys.retire(session, old)
                    retired.append(old)
        q.audit.write(
            session,
            Events.KEY_ROTATED,
            actor=CLI_ACTOR,
            details={"kid": kid, "retired": retired, "pools": len(others)},
        )
        await session.commit()
        print(
            f"new signing key {kid}"
            + (f" (and for {len(others)} other pool(s))" if others else "")
            + (f"; retired {len(retired)} old key(s)" if retired else "")
        )
    elif args.command == "send-outbox":
        sent, failed = await q.email.process(session, limit=args.limit)
        print(f"sent {sent} message(s), {failed} failed this pass")
    elif args.command == "deliver-app-events":
        delivered, failed = await q.app_events.deliver(session, limit=args.limit)
        print(f"delivered {delivered} event(s) to apps, {failed} failed this pass")
        return 1 if failed else 0
    elif args.command == "deliver-audit":
        total = 0
        while True:  # keep going until the sinks have caught up or one is failing
            results = await q.sinks.deliver(session, batch=args.batch)
            moved = sum(r.delivered for r in results.values())
            total += moved
            if moved == 0 or any(r.error for r in results.values()):
                break
        errors = {n: r.error for n, r in results.items() if r.error}
        print(
            f"delivered {total} event(s) to {len(results)} sink(s)"
            + (f"; failing: {errors}" if errors else "")
        )
        return 1 if errors else 0
    elif args.command == "enable-password-login":
        await q.sso.set_password_login(session, True, actor=CLI_ACTOR)
        print("password sign-in is on again")
    elif args.command == "retire-keys":
        ring = await q.keys.ring(session)
        old = [k for k in ring.keys if k != ring.current]
        for realm_id in await q.keys.realms_with_keys(session):  # and every other pool's
            if realm_id != INSTANCE_REALM_ID:
                other = await q.keys.ring(session, realm_id)
                old += [k for k in other.keys if k != other.current]
        for kid in old:
            await q.keys.retire(session, kid)
        q.audit.write(
            session,
            Events.KEY_ROTATED,
            actor=CLI_ACTOR,
            details={"retired": old, "kid": ring.current},
        )
        await session.commit()
        print(f"retired {len(old)} inactive key(s); the active key {ring.current} is unchanged")
    elif args.command == "purge-audit":
        days = args.days if args.days is not None else q.config.audit_retention_days
        if days < 1:
            print("error: --days must be at least 1", file=sys.stderr)
            return 1
        if not args.yes:
            print(
                f"error: this deletes every audit row older than {days} days; add --yes to confirm",
                file=sys.stderr,
            )
            return 1
        removed = await q.audit_retention.purge(session, days)
        print(
            f"removed {removed} audit row(s) older than {days} days "
            "(a group or app that chose its own retention keeps its own number)"
        )
    elif args.command == "rotate-secret":
        if q.config.secret_key_previous is None:
            print(
                "error: set QAUTH_SECRET_KEY to the new key and QAUTH_SECRET_KEY_PREVIOUS to the "
                "key it replaces, then run this again (see docs/CONFIGURATION.md)",
                file=sys.stderr,
            )
            return 1
        if not args.check and not args.yes:
            print(
                "error: this re-encrypts every stored secret under QAUTH_SECRET_KEY in one go; "
                "back up the database first, try --check, then add --yes",
                file=sys.stderr,
            )
            return 1
        try:
            report = await q.secret_rotation.run(
                session, dry_run=args.check, skip_unreadable=args.skip_unreadable
            )
        except AuthError as exc:
            print(
                f"error: {exc.code}: {exc.extra.get('unreadable', 0)} stored value(s) can be read with "
                "neither key, so nothing was changed. Check the two keys (or use --skip-unreadable "
                "to leave those values as they are)",
                file=sys.stderr,
            )
            return 2
        verb = "would be re-encrypted" if args.check else "re-encrypted"
        for name, n in sorted(report.rotated.items()):
            print(f"{n} {name} {verb}")
        for name, n in sorted(report.current.items()):
            print(f"{n} {name} already under the current key")
        for name, n in sorted(report.unreadable.items()):
            print(f"{n} {name} could not be read with either key (left as they are)")
        print("not carried over (a keyed hash cannot be re-keyed):")
        for line in report.not_carried_over:
            print(f"  - {line}")
        if not args.check:
            print("now remove QAUTH_SECRET_KEY_PREVIOUS once the recovery codes in use are renewed")
    elif args.command == "recheck-domains":
        lost = await q.domains.recheck(session)
        print(f"{lost} email domain(s) stopped being verified")
    elif args.command == "maintenance":
        r = await run_maintenance(q, session)
        # SRV-368: a step that failed has no count of its own, only a `failed:<step>` mark
        print(
            f"removed {r.get('sent_messages', 0)} sent message(s), {r.get('audit_rows', 0)} audit row(s), "
            f"{r.get('expired_marks', 0)} expired mark(s), "
            f"{r.get('expired_refresh_tokens', 0)} expired refresh token(s), "
            f"{r.get('idle_throttle_counters', 0)} idle throttle counter(s), "
            f"{r.get('stale_known_addresses', 0)} stale known address(es)"
        )
        failed = sorted(k.removeprefix("failed:") for k in r if k.startswith("failed:"))
        if failed:
            print("failed step(s): " + ", ".join(failed), file=sys.stderr)
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qauth", description="qauth operator tools")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate", help="create or upgrade the qauth tables")
    p = sub.add_parser("create-admin", help="create an instance administrator")
    p.add_argument("--email", required=True)
    p.add_argument("--name")
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    p = sub.add_parser("reset-password", help="set a temporary password and end all sessions")
    p.add_argument("--email", required=True)
    p = sub.add_parser(
        "mfa-reset", help="remove someone's MFA (lost device) and end their sessions"
    )
    p.add_argument("--email", required=True)
    p = sub.add_parser("rotate-keys", help="create a new signing key")
    p.add_argument("--retire-old", action="store_true", help="also remove the previous keys")
    p.add_argument("--yes", action="store_true", help="confirm --retire-old")
    p = sub.add_parser("send-outbox", help="send queued email (run it every minute or so)")
    p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser(
        "deliver-app-events",
        help="tell apps about new, disabled or deleted people (run it every minute or so)",
    )
    p.add_argument("--limit", type=int, default=200)
    p = sub.add_parser("deliver-audit", help="send new audit events to the configured sinks")
    p.add_argument("--batch", type=int, default=200)
    sub.add_parser(
        "enable-password-login",
        help="turn password sign-in back on (if SSO breaks and you are locked out)",
    )
    sub.add_parser(
        "retire-keys", help="remove the inactive signing keys once their tokens have expired"
    )
    p = sub.add_parser("purge-audit", help="delete audit rows past retention")
    p.add_argument("--days", type=int, help="keep this many days (at least 1)")
    p.add_argument("--yes", action="store_true", help="confirm the deletion")
    p = sub.add_parser(
        "rotate-secret",
        help="re-encrypt everything stored under QAUTH_SECRET_KEY_PREVIOUS under QAUTH_SECRET_KEY",
    )
    p.add_argument("--check", action="store_true", help="only count; change nothing")
    p.add_argument("--yes", action="store_true", help="confirm the change")
    p.add_argument("--skip-unreadable", action="store_true", help="leave values neither key opens")
    sub.add_parser(
        "recheck-domains",
        help="look again at verified email domains (the server does this by itself every hour)",
    )
    sub.add_parser("maintenance", help="purge old audit rows, expired marks and refresh tokens")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except AuthError as exc:
        print(f"error: {exc.code}" + (f" {exc.extra}" if exc.extra else ""), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
