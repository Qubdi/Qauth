# SPDX-License-Identifier: Apache-2.0
"""A small notes product protected by qauth.

Run it:

    export DATABASE_URL=postgresql+asyncpg://user:pass@localhost/notes
    export QAUTH_SECRET_KEY=$(python -c "from qauth import QauthConfig; print(QauthConfig.generate_secret())")
    export QAUTH_SETUP_TOKEN=choose-a-long-random-value
    export QAUTH_COOKIE_SECURE=false        # only for plain-http local development
    fastapi dev examples/app.py

Then create the first admin:

    curl -X POST localhost:8000/auth/bootstrap -H 'content-type: application/json' \
      -d '{"email":"you@example.com","password":"A-long-passphrase-1!","setup_token":"..."}'
"""

import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import create_async_engine

from qauth import Principal, Qauth, QauthConfig, Scope
from qauth.fastapi import AuthKit, session_dependency
from qauth.migrations import migrate


class NoteIn(BaseModel):
    text: str = Field(max_length=2000)


def create_app(
    database_url: str,
    secret_key: str,
    *,
    setup_token: str | None = None,
    cookie_secure: bool = True,
) -> FastAPI:
    engine = create_async_engine(database_url)
    q = Qauth(QauthConfig(secret_key=secret_key, product="notes", setup_token=setup_token))

    # 1. Declare what the product can do, and which roles get which permission.
    q.registry.register(
        "notes",
        {
            "notes.note.read": "Read notes",
            "notes.note.create": "Create notes",
            "notes.note.delete": "Delete notes",
        },
    )
    q.registry.set_role("viewer", ["notes.note.read"])
    q.registry.set_role("member", ["notes.note.read", "notes.note.create"])
    q.registry.set_role("admin", ["notes.*"])

    # 2. React to what happens (for example, release a lock when a session ends).
    @q.events.on("session.revoked")
    async def on_session_revoked(session_ids, user_id, reason):
        print(f"sessions {len(session_ids)} ended for {user_id}: {reason}")

    kit = AuthKit(q, session_dependency(engine), cookie_secure=cookie_secure)
    notes: dict[str, dict[str, str]] = {}  # a real product would use its own tables

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await migrate(engine)  # create or upgrade the qauth_* tables
        yield
        await engine.dispose()

    app = FastAPI(title="Notes", lifespan=lifespan)
    kit.install(app)  # mounts /auth/* and the error handlers

    def workspace(request: Request) -> Scope:
        return Scope("workspace", request.path_params["wid"])

    # 3. Protect routes. `kit.Principal` is any signed-in person or API token.
    @app.get("/whoami")
    async def whoami(principal: kit.Principal) -> dict[str, str]:
        return {"email": principal.email, "kind": principal.kind}

    # `kit.require(permission, scope)` also checks the permission in that workspace.
    Reader = Annotated[Principal, Depends(kit.require("notes.note.read", scope=workspace))]
    Writer = Annotated[Principal, Depends(kit.require("notes.note.create", scope=workspace))]
    Deleter = Annotated[Principal, Depends(kit.require("notes.note.delete", scope=workspace))]
    FreshLogin = Annotated[Principal, Depends(kit.require_step_up())]

    @app.get("/w/{wid}/notes")
    async def list_notes(wid: str, principal: Reader) -> list[dict[str, str]]:
        return [n for n in notes.values() if n["workspace"] == wid]

    @app.post("/w/{wid}/notes", status_code=201)
    async def create_note(wid: str, body: NoteIn, principal: Writer) -> dict[str, str]:
        note = {"id": uuid.uuid4().hex, "workspace": wid, "text": body.text, "by": principal.email}
        notes[note["id"]] = note
        return note

    @app.delete("/w/{wid}/notes/{nid}", status_code=204)
    async def delete_note(wid: str, nid: str, principal: Deleter, fresh: FreshLogin) -> None:
        # Deleting needs the permission AND a recent step-up (password and MFA re-entered).
        # only a note of this workspace: the permission was checked for `wid`, not for every one
        note = notes.get(nid)
        if note is None or note["workspace"] != wid:
            raise HTTPException(status_code=404)
        notes.pop(nid)

    app.state.qauth = q  # handy for tests and admin scripts
    return app


def _from_env() -> FastAPI:
    return create_app(
        os.environ["DATABASE_URL"],
        os.environ["QAUTH_SECRET_KEY"],
        setup_token=os.environ.get("QAUTH_SETUP_TOKEN"),
        cookie_secure=os.environ.get("QAUTH_COOKIE_SECURE", "true").lower() != "false",
    )


if os.environ.get("DATABASE_URL"):  # so importing this file in tests does not need a database
    app = _from_env()
