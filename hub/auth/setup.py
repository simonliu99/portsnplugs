"""First-account web setup, unlocked by a one-time code printed to the container log."""

import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from hmac import compare_digest
from secrets import token_bytes

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError

from hub.auth.http import AuthHTTP, SetupRequest, SetupStatus
from hub.auth.store import AccountsExist, Store, accounts_exist, create_account
from hub.db import connect, transaction
from hub.demo import FixtureUnavailable

CODE = re.compile(r"[0-9a-f]{4}(?:-[0-9a-f]{4}){7}")
OPERATOR = "web-setup"
CLOSED = "Setup is complete"
UNAVAILABLE = "Setup is unavailable"
USERNAME_RULE = "Username must be 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit"
PASSWORD_RULE = "Password must contain 12 to 1024 characters"
CodeSource = Callable[[], bytes]
Announce = Callable[[str], None]


def new_code() -> bytes:
    digits = token_bytes(16).hex()
    return "-".join(digits[index:index + 4] for index in range(0, len(digits), 4)).encode("ascii")


def print_line(line: str) -> None:
    print(line, flush=True)


def code_matches(value: str, expected: bytes) -> bool:
    # The format check keeps compare_digest on ASCII input; it raises TypeError on other text.
    if not value.isascii() or CODE.fullmatch(value) is None:
        return False
    return compare_digest(value.encode("ascii"), expected)


class Setup:
    """The current setup code, held in memory only; a start with no account arms a new one."""

    def __init__(self, store: Store, *, code_source: CodeSource = new_code, announce: Announce = print_line) -> None:
        self.store = store
        self.code_source = code_source
        self.announce = announce
        self.code: bytes | None = None

    def occupied(self) -> bool:
        with closing(connect(self.store.database)) as conn, transaction(conn):
            self.store.verify_site(conn)
            return accounts_exist(conn)

    def arm(self) -> None:
        self.code = None
        if self.occupied():
            return
        code = self.code_source()
        self.code = code
        self.announce(f"Setup code: {code.decode('ascii')}")

    def disarm(self, snapshot: bytes) -> None:
        # A request that read an older code never clears a newer one.
        if self.code is snapshot:
            self.code = None


def setup_router(auth: AuthHTTP, setup: Setup) -> APIRouter:
    router = APIRouter(prefix="/auth")

    @router.get("/setup")
    def setup_status() -> SetupStatus:
        snapshot = setup.code
        if snapshot is None:
            return SetupStatus(required=False)
        try:
            occupied = setup.occupied()
        except (FixtureUnavailable, sqlite3.Error) as exc:
            raise HTTPException(503, UNAVAILABLE) from exc
        if occupied:
            setup.disarm(snapshot)
        return SetupStatus(required=not occupied)

    @router.post("/setup", status_code=204)
    def create_first_account(request: Request, body: SetupRequest) -> Response:
        auth.require_bootstrap_csrf(request)
        snapshot = setup.code
        if snapshot is None:
            raise HTTPException(409, CLOSED)
        store = auth.store
        try:
            # Any account closes setup before the code is examined.
            if setup.occupied():
                setup.disarm(snapshot)
                raise HTTPException(409, CLOSED)
            if not code_matches(body.setup_code, snapshot):
                raise HTTPException(403, "Invalid setup code")
            create_account(
                store.database, body.username, "editor", body.password, OPERATOR, store.clock(),
                verify_site=store.verify_site, first=True,
            )
        # FixtureUnavailable is a ValueError, so the storage mapping comes first.
        except (FixtureUnavailable, sqlite3.Error) as exc:
            raise HTTPException(503, UNAVAILABLE) from exc
        except AccountsExist:
            setup.disarm(snapshot)
            raise HTTPException(409, CLOSED) from None
        except ValidationError:
            raise HTTPException(400, USERNAME_RULE) from None
        except ValueError:
            raise HTTPException(400, PASSWORD_RULE) from None
        setup.disarm(snapshot)
        return Response(status_code=204)

    return router
