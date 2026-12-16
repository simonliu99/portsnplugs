import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from secrets import token_urlsafe
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request, Response
from pydantic import BaseModel, Field

from hub.audit import write as audit
from hub.auth import store
from hub.auth.http import AuthHTTP, ReadAccess, expire_session_cookie, set_device_cookie
from hub.db import connect, transaction
from hub.demo import FixtureUnavailable
from hub.models import Role, StrictModel

AccountID = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]
NewPassword = Annotated[str, Field(strict=True, min_length=12, max_length=1024, repr=False)]


class AccountCreate(StrictModel):
    username: store.Username
    role: Role
    password: NewPassword


class AccountRole(StrictModel):
    role: Role


class PasswordChange(StrictModel):
    current_password: Annotated[str, Field(strict=True, min_length=1, max_length=1024, repr=False)]
    new_password: NewPassword


class AccountView(BaseModel):
    id: str
    username: str
    role: Role
    enabled: bool
    recovery_pending: bool


class AccountList(BaseModel):
    accounts: list[AccountView]


class PasswordReset(BaseModel):
    password: Annotated[str, Field(repr=False)]


@contextmanager
def account_access(
    auth: AuthHTTP, request: Request, *, editor: bool, write: bool = True,
) -> Iterator[ReadAccess]:
    try:
        with closing(connect(auth.store.database)) as conn, transaction(conn, write=write):
            site = auth.store.verify_site(conn)
            session = auth.require_session(conn, request)
            auth.require_csrf(request, session)
            if editor and session.role != "editor":
                raise HTTPException(403, "Editor access required")
            yield ReadAccess(conn, site, session)
    except (FixtureUnavailable, sqlite3.Error) as exc:
        raise HTTPException(503, "Account operation is unavailable") from exc
    except (store.DuplicateAccount, store.LastEditor) as exc:
        raise HTTPException(409, str(exc)) from exc


def target_account(access: ReadAccess, account_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = access.conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Account does not exist")
    if row["recovery_pending"]:
        raise HTTPException(409, "Account is pending recovery. Use host recovery.")
    return row


def reset_target(access: ReadAccess, account_id: str) -> sqlite3.Row:
    if account_id == access.session.account_id:
        raise HTTPException(409, "Use Change password for your own account")
    return target_account(access, account_id)


def account_response(*, end_session: bool) -> Response:
    response = Response(status_code=204)
    if end_session:
        expire_session_cookie(response)
    return response


def accounts_router(auth: AuthHTTP) -> APIRouter:
    router = APIRouter()

    @router.post("/accounts/list")
    def list_accounts(request: Request) -> AccountList:
        with account_access(auth, request, editor=True) as access:
            accounts = [AccountView.model_validate(dict(row)) for row in access.conn.execute(
                "SELECT id, username, role, enabled, recovery_pending FROM accounts ORDER BY username",
            )]
            audit.append(access.conn, access.session.actor, auth.store.clock(), audit.AccountListEvent(access.site["id"]))
        return AccountList(accounts=accounts)

    @router.post("/accounts", status_code=201)
    def create_account(request: Request, change: AccountCreate) -> AccountView:
        with account_access(auth, request, editor=True, write=False):
            pass
        with auth.store.hash_slots:
            credential_hash = store.hash_password(change.password)
        with account_access(auth, request, editor=True) as access:
            account_id = store.insert_account(
                access.conn, change.username, change.role, credential_hash, access.session.actor, auth.store.clock(),
            )
        return AccountView(id=account_id, username=change.username, role=change.role, enabled=True, recovery_pending=False)

    def apply_change(
        request: Request, account_id: str | None, action: Literal["disable", "role", "sessions.revoke"],
        *, editor: bool, role: Role | None = None,
    ) -> Response:
        with account_access(auth, request, editor=editor) as access:
            target_id = access.session.account_id if account_id is None else account_id
            target = target_account(access, target_id)
            store.mutate_account(access.conn, target, action, access.session.actor, auth.store.clock(), role=role)
        return account_response(end_session=target_id == access.session.account_id)

    @router.post("/accounts/{account_id}/disable", status_code=204)
    def disable_account(request: Request, account_id: AccountID) -> Response:
        return apply_change(request, account_id, "disable", editor=True)

    @router.patch("/accounts/{account_id}/role", status_code=204)
    def change_account_role(request: Request, account_id: AccountID, change: AccountRole) -> Response:
        return apply_change(request, account_id, "role", editor=True, role=change.role)

    @router.post("/accounts/{account_id}/reset")
    def reset_account_password(request: Request, account_id: AccountID) -> PasswordReset:
        with account_access(auth, request, editor=True, write=False) as access:
            reset_target(access, account_id)
        password = token_urlsafe(32)
        with auth.store.hash_slots:
            credential_hash = store.hash_password(password)
        with account_access(auth, request, editor=True) as access:
            target = reset_target(access, account_id)
            store.mutate_account(
                access.conn, target, "reset", access.session.actor, auth.store.clock(), new_hash=credential_hash,
            )
        return PasswordReset(password=password)

    @router.post("/accounts/{account_id}/sessions/revoke", status_code=204)
    def revoke_account_sessions(request: Request, account_id: AccountID) -> Response:
        return apply_change(request, account_id, "sessions.revoke", editor=True)

    @router.post("/me/password", status_code=204)
    def change_password(request: Request, change: PasswordChange) -> Response:
        with account_access(auth, request, editor=False) as access:
            candidate = target_account(access, access.session.account_id)
            allowed = store.reserve_password_check(access.conn, candidate["id"], auth.store.clock())
        if not allowed:
            raise HTTPException(429, "Password check temporarily unavailable")

        with auth.store.hash_slots:
            if not store.password_matches(candidate["credential_hash"], change.current_password):
                raise HTTPException(403, "Current password is incorrect")
            credential_hash = store.hash_password(change.new_password)

        with account_access(auth, request, editor=False) as access:
            target = target_account(access, access.session.account_id)
            if any(target[key] != candidate[key] for key in ("id", "epoch", "credential_hash")):
                raise HTTPException(403, "Account changed during password check")
            store.mutate_account(
                access.conn, target, "password.change", access.session.actor, auth.store.clock(), new_hash=credential_hash,
            )
            generation = store.restore_generation(access.conn)
        response = account_response(end_session=True)
        set_device_cookie(response, store.issue_device(credential_hash, generation, auth.store.clock()))
        return response

    @router.post("/me/sessions/revoke", status_code=204)
    def revoke_my_sessions(request: Request) -> Response:
        return apply_change(request, None, "sessions.revoke", editor=False)

    return router
