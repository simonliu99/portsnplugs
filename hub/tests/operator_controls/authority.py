import sqlite3
from dataclasses import dataclass

from fastapi import HTTPException, Request

from hub.auth.http import AuthHTTP
from hub.auth.store import Session, token_digest
from hub.tests.operator_controls import journal
from hub.tests.operator_controls.custody import Custody


@dataclass(frozen=True)
class Login:
    session: Session
    token_hash: str
    epoch: int
    expires_at: str
    site: str
    context: tuple[str, str]


def request_boundary(auth: AuthHTTP, request: Request) -> None:
    if auth.origin is None or request.scope["scheme"] != "https":
        raise HTTPException(400, "HTTPS required")
    if request.headers.get("host") != auth.origin.authority:
        raise HTTPException(400, "Invalid Host")
    if "authorization" in request.headers:
        raise HTTPException(403, "Browser session required")


def login(auth: AuthHTTP, conn: sqlite3.Connection, request: Request, *, write: bool = False) -> Login:
    site = str(auth.store.verify_site(conn)["id"])
    context = journal.context(conn, site)
    session = auth.require_session(conn, request)
    if write:
        auth.require_csrf(request, session)
    token = auth.session_token(request)
    assert token is not None
    digest = token_digest(token)
    row = conn.execute(
        "SELECT epoch, expires_at FROM sessions WHERE token_hash = ? AND account_id = ?",
        (digest, session.account_id),
    ).fetchone()
    if row is None:
        raise HTTPException(401, "Sign in required")
    return Login(session, digest, row["epoch"], row["expires_at"], site, context)


def require_grant(conn: sqlite3.Connection, current: Login, custody: Custody) -> None:
    grant = conn.execute(
        "SELECT epoch, site, recovery, commissioning FROM test_control_grant WHERE account = ?",
        (current.session.account_id,),
    ).fetchone()
    if (
        current.session.role != "editor" or grant is None or grant["epoch"] != current.epoch
        or grant["site"] != current.site or grant["recovery"] != current.context[1]
        or grant["commissioning"] != custody.commissioning
    ):
        raise HTTPException(403, "Synthetic control grant required")
