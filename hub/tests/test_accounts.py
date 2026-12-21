import json
import logging
import select
import sqlite3
import subprocess
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Literal

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub import backup
from hub.api import accounts as http
from hub.app import create_app
from hub.audit import write as audit
from hub.auth import store
from hub.auth.http import DEVICE_COOKIE, SESSION_COOKIE
from hub.db import connect, transaction
from hub.demo import fixture_initialize, fixture_open
from hub.readers.refresh import Clock
from hub.tests.support import (
    ORIGIN,
    Account,
    TestClock,
    cli,
    cli_argv,
    login,
    mounted_api,
    provision,
    seeded,
)
from hub.tests.test_auth import cookie_lane, sign_in
from hub.tests.test_backup import local_storage as local_storage

API = "/api/v1"
ACCOUNTS = API + "/accounts"
AUDIT = API + "/audit"
LAST_EDITOR = "The site must keep an enabled editor"
UNAVAILABLE = {"detail": "Account operation is unavailable"}
INVALID = {"detail": [{"type": "invalid_request", "loc": ["body"], "msg": "Invalid request"}]}
HOST = "account-test-operator"
WINDOW = 60
WAIT = 15
PASSWORD = "  synthetic initial password  "
NEXT_PASSWORD = "  synthetic replacement password  "
STARTUP_VIEWER = "startup-viewer"
PUBLIC = {"id", "username", "role", "enabled", "recovery_pending"}
Action = Literal["list", "create", "disable", "role", "reset", "revoke", "password", "own-revoke"]


@dataclass(frozen=True)
class Operation:
    method: str
    suffix: str
    success: int

    @property
    def editor(self) -> bool:
        return self.suffix.startswith("/accounts")


OPERATIONS: dict[str, Operation] = {
    "list": Operation("POST", "/accounts/list", 200),
    "create": Operation("POST", "/accounts", 201),
    "disable": Operation("POST", "/accounts/{account_id}/disable", 204),
    "role": Operation("PATCH", "/accounts/{account_id}/role", 204),
    "reset": Operation("POST", "/accounts/{account_id}/reset", 200),
    "revoke": Operation("POST", "/accounts/{account_id}/sessions/revoke", 204),
    "password": Operation("POST", "/me/password", 204),
    "own-revoke": Operation("POST", "/me/sessions/revoke", 204),
}


@dataclass
class Site:
    db: Path
    clock: TestClock
    app: FastAPI
    client: TestClient

    def browser(self) -> TestClient:
        return TestClient(self.app, base_url=str(self.client.base_url))


@contextmanager
def running(db: Path, clock: TestClock, origin: str | None = ORIGIN) -> Iterator[Site]:
    app = create_app(database=db, origin=origin, fixture="dual", clock=clock, schedule=False)
    with TestClient(app, base_url=origin or "https://alternate.test") as client:
        yield Site(db, clock, app, client)


@contextmanager
def occupied_site(db: Path) -> Iterator[Site]:
    clock = TestClock()
    store.create_account(db, STARTUP_VIEWER, "viewer", "synthetic startup password", HOST, clock())
    with running(db, clock) as current:
        yield current


@pytest.fixture
def site(tmp_path: Path) -> Iterator[Site]:
    with occupied_site(seeded(tmp_path)) as current:
        yield current


@pytest.fixture
def initialized_site(tmp_path: Path) -> Iterator[Site]:
    db = tmp_path / "inventory.db"
    fixture_initialize(db, "dual")
    with occupied_site(db) as current:
        yield current


def account_row(db: Path, account: Account) -> sqlite3.Row:
    with closing(connect(db)) as conn:
        row = store.lookup_account(conn, account.username)
        assert row is not None
        return row


def rows(db: Path, query: str, *args: object) -> list[tuple[object, ...]]:
    with closing(connect(db)) as conn:
        return [tuple(row) for row in conn.execute(query, args)]


def snapshot(db: Path) -> tuple[list[tuple[object, ...]], ...]:
    return (
        rows(db, "SELECT * FROM accounts ORDER BY id"),
        rows(db, "SELECT * FROM sessions ORDER BY token_hash"),
        rows(db, "SELECT * FROM login_attempts ORDER BY bucket"),
        rows(db, "SELECT * FROM audit_events ORDER BY id"),
    )


def call(
    client: TestClient, security: dict[str, str], action: str, *, target: str = "0" * 32,
    current: str = PASSWORD, body: dict[str, str] | None = None,
) -> httpx.Response:
    operation = OPERATIONS[action]
    if body is None:
        if action == "create":
            body = {"username": "new-viewer", "role": "viewer", "password": PASSWORD}
        elif action == "role":
            body = {"role": "editor"}
        elif action == "password":
            body = {"current_password": current, "new_password": NEXT_PASSWORD}
    response: httpx.Response = client.request(
        operation.method, API + operation.suffix.format(account_id=target), headers=security, json=body,
    )
    return response


def host_change(db: Path, account: Account, action: str, *args: str, password: str | None = None) -> None:
    result = cli(db, "accounts", action, account.username, "--operator", HOST, *args, password=password)
    assert result.returncode == 0, result.stderr


def pending(db: Path, account: Account) -> None:
    with closing(connect(db)) as conn:
        conn.execute(
            "UPDATE accounts SET enabled = 0, credential_hash = NULL, recovery_pending = 1 WHERE username = ?",
            (account.username,),
        )


@pytest.mark.parametrize("origin", [ORIGIN, None], ids=["fixed", "request-derived"])
@pytest.mark.parametrize("action", list(OPERATIONS))
def test_mounted_account_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, origin: str | None, action: Action,
) -> None:
    monkeypatch.delenv("PORTSNPLUGS_ORIGIN", raising=False)
    db = seeded(tmp_path)
    editor, viewer, target = provision(db, "editor"), provision(db), provision(db)
    target_id = account_row(db, target)["id"]
    stores: list[store.Store] = []
    initialize = store.Store.__init__

    def capture(instance: store.Store, database: Path, clock: Clock, verify_site: store.SiteCheck) -> None:
        initialize(instance, database, clock, verify_site)
        stores.append(instance)

    monkeypatch.setattr(store.Store, "__init__", capture)
    with running(db, TestClock(), origin) as current:
        with closing(current.browser()) as viewer_client, closing(current.browser()) as anon:
            admin = login(current.client, editor)
            reader = login(viewer_client, viewer)
            assert {
                (method, path) for method, path in mounted_api(
                    current.app, {"POST", "PATCH", "GET", "DELETE", "PUT", "HEAD", "OPTIONS"},
                )
                if path.startswith((ACCOUNTS, API + "/me/"))
            } == {(operation.method, API + operation.suffix) for operation in OPERATIONS.values()}
            before = snapshot(db)
            hashed: list[str] = []
            hash_password, password_matches = store.hash_password, store.password_matches

            def hash_spy(password: str) -> str:
                hashed.append("hash")
                return hash_password(password)

            def verify_spy(verifier: str, password: str) -> bool:
                hashed.append("verify")
                return password_matches(verifier, password)

            monkeypatch.setattr(store, "hash_password", hash_spy)
            monkeypatch.setattr(store, "password_matches", verify_spy)
            for browser, headers, status in (
                (anon, admin, 401),
                (current.client, {**admin, "Origin": "https://wrong.test"}, 403),
                (current.client, {"X-CSRF-Token": admin["X-CSRF-Token"]}, 403),
                (current.client, {**admin, "X-CSRF-Token": "wrong"}, 403),
                (current.client, {"Origin": admin["Origin"]}, 403),
                *(((viewer_client, reader, 403),) if OPERATIONS[action].editor else ()),
            ):
                response = call(browser, headers, action, target=target_id, current=editor.password)
                assert response.status_code == status
                assert snapshot(db) == before
                assert not hashed, "Password work ran before authorization"

            instance, = stores
            verify_site = instance.verify_site

            def volume_failure(_conn: sqlite3.Connection) -> sqlite3.Row:
                raise sqlite3.OperationalError("synthetic volume failure")

            monkeypatch.setattr(instance, "verify_site", volume_failure)
            response = call(current.client, admin, action, target=target_id, current=editor.password)
            assert (response.status_code, response.json()) == (503, UNAVAILABLE)
            assert snapshot(db) == before and not hashed

            if action in {"create", "reset"}:
                def late_volume_failure(conn: sqlite3.Connection) -> sqlite3.Row:
                    if hashed:
                        return volume_failure(conn)
                    return verify_site(conn)

                monkeypatch.setattr(instance, "verify_site", late_volume_failure)
                response = call(current.client, admin, action, target=target_id)
                assert hashed == ["hash"]
                assert (response.status_code, response.json()) == (503, UNAVAILABLE)
                assert snapshot(db) == before

            monkeypatch.setattr(instance, "verify_site", verify_site)
            response = call(current.client, admin, action, target=target_id, current=editor.password)
            assert response.status_code == OPERATIONS[action].success


def test_account_list_and_create_contract(site: Site) -> None:
    editor = Account("test-z-editor", "synthetic sorting editor password")
    disabled = Account("test-n-disabled", "synthetic disabled password")
    legacy = Account("test-a-pending", "synthetic pending password")
    store.create_account(site.db, editor.username, "editor", editor.password, HOST, site.clock())
    store.create_account(site.db, disabled.username, "viewer", disabled.password, HOST, site.clock())
    store.create_account(site.db, legacy.username, "editor", legacy.password, HOST, site.clock())
    host_change(site.db, disabled, "disable")
    pending(site.db, legacy)
    secure = login(site.client, editor)
    listed = call(site.client, secure, "list")
    assert listed.status_code == 200
    expected = {
        editor.username: ("editor", True, False), disabled.username: ("viewer", False, False),
        legacy.username: ("editor", False, True), STARTUP_VIEWER: ("viewer", True, False),
    }
    expected_rows = [
        dict(id=account_row(site.db, Account(name, ""))["id"], username=name, role=role,
             enabled=enabled, recovery_pending=recovery)
        for name, (role, enabled, recovery) in sorted(expected.items())
    ]
    assert listed.json() == {"accounts": expected_rows}

    for role in ("editor", "viewer"):
        submitted = {"username": f"created-{role}", "role": role, "password": PASSWORD}
        created = call(site.client, secure, "create", body=submitted)
        assert created.status_code == 201
        account = Account(submitted["username"], PASSWORD)
        row = account_row(site.db, account)
        assert created.json() == dict(id=row["id"], username=account.username, role=role, enabled=True, recovery_pending=False)
        assert row["role"] == role
        with closing(site.browser()) as new_browser:
            assert sign_in(new_browser, account.username, account.password).json()["role"] == role
        before = snapshot(site.db)
        assert call(site.client, secure, "create", body=submitted).status_code == 409
        assert snapshot(site.db) == before

    before = snapshot(site.db)
    valid = {"username": "unused", "role": "viewer", "password": PASSWORD}
    for invalid in ({"username": "invalid name"}, {"role": "owner"}, {"password": "x"},
                    {"password": "a" * 1025}, {"extra": "unknown"}):
        response = call(site.client, secure, "create", body={**valid, **invalid})
        assert (response.status_code, response.json()) == (422, INVALID)
        assert snapshot(site.db) == before
    for action in ("disable", "role", "reset", "revoke"):
        assert call(site.client, secure, action).status_code == 404
        invalid_id = call(site.client, secure, action, target="bad")
        assert (invalid_id.status_code, invalid_id.json()) == (422, INVALID)
    assert call(site.client, secure, "reset", target=account_row(site.db, editor)["id"]).status_code == 409
    personal = {"current_password": editor.password, "new_password": NEXT_PASSWORD}
    for invalid in ({"current_password": ""}, {"current_password": "x" * 1025}, {"new_password": "short"},
                    {"new_password": "x" * 1025}, {"extra": "unknown"}):
        failed = call(site.client, secure, "password", body={**personal, **invalid})
        assert (failed.status_code, failed.json()) == (422, INVALID)
    assert snapshot(site.db) == before


@pytest.mark.parametrize("action", ["disable", "role", "reset", "revoke"])
def test_pending_recovery_target_refused(site: Site, action: Action) -> None:
    editor, legacy = provision(site.db, "editor"), provision(site.db, "editor")
    pending(site.db, legacy)
    secure = login(site.client, editor)
    before = snapshot(site.db)
    response = call(site.client, secure, action, target=account_row(site.db, legacy)["id"])
    assert response.status_code == 409
    assert snapshot(site.db) == before


@pytest.mark.parametrize("action", list(OPERATIONS))
def test_account_audit_actor_subject_and_rollback(
    site: Site, monkeypatch: pytest.MonkeyPatch, action: Action,
) -> None:
    editor, target = provision(site.db, "editor"), provision(site.db)
    actor_id, target_id = account_row(site.db, editor)["id"], account_row(site.db, target)["id"]
    secure = login(site.client, editor)
    with closing(site.browser()) as target_browser:
        login(target_browser, target)
        before = snapshot(site.db)
        append = audit.append
        entered: list[str] = []

        def fail_event(conn: sqlite3.Connection, actor: audit.Actor, now: datetime, event: audit.Event) -> None:
            append(conn, actor, now, event)
            entered.append(type(event).__name__)
            raise sqlite3.OperationalError("synthetic audit append failure")

        monkeypatch.setattr(audit, "append", fail_event)
        denied = call(site.client, secure, action, target=target_id, current=editor.password)
        assert len(entered) == 1
        assert (denied.status_code, denied.json()) == (503, UNAVAILABLE)
        assert "set-cookie" not in denied.headers
        after_failure = snapshot(site.db)
        assert after_failure[:2] == before[:2]
        assert after_failure[3] == before[3]
        if action != "password":
            assert after_failure[2] == before[2]

        monkeypatch.setattr(audit, "append", append)
        response = call(site.client, secure, action, target=target_id, current=editor.password)
        assert response.status_code == OPERATIONS[action].success
        assert snapshot(site.db)[3][:-1] == before[3]
        event, = rows(site.db, """
            SELECT action, actor_kind, actor_id, actor_label, subject_kind, subject_id, before_json, after_json
            FROM audit_events ORDER BY id DESC LIMIT 1
            """)
        kind, which = {
            "list": ("account.list", rows(site.db, "SELECT id FROM site")[0][0]),
            "create": ("account.create", response.json().get("id") if action == "create" else None),
            "disable": ("account.disable", target_id), "role": ("account.role", target_id),
            "reset": ("account.reset", target_id), "revoke": ("account.sessions.revoke", target_id),
            "password": ("account.password.change", actor_id), "own-revoke": ("account.sessions.revoke", actor_id),
        }[action]
        assert event[:6] == (kind, "account", actor_id, editor.username, "site" if action == "list" else "account", which)
        viewer = {"role": "viewer", "enabled": True}
        admin = {"role": "editor", "enabled": True}
        states = {
            "list": (None, None), "create": (None, viewer), "disable": (viewer, {**viewer, "enabled": False}),
            "role": (viewer, admin), "reset": (viewer, viewer), "revoke": (viewer, viewer),
            "password": (admin, admin), "own-revoke": (admin, admin),
        }
        assert tuple(json.loads(raw) if isinstance(raw, str) else None for raw in event[6:]) == states[action]


def test_account_audit_projects_with_filter(site: Site) -> None:
    editor, viewer = provision(site.db, "editor"), provision(site.db)
    secure = login(site.client, editor)
    actor_id = account_row(site.db, editor)["id"]
    target_id = account_row(site.db, viewer)["id"]
    assert call(site.client, secure, "list").status_code == 200
    assert call(site.client, secure, "revoke", target=target_id).status_code == 204
    with closing(site.browser()) as browser:
        viewer_security = login(browser, viewer)
        assert call(browser, viewer_security, "password", current=viewer.password).status_code == 204
    for action, actor, username, subject in (
        ("account.list", actor_id, editor.username, {"kind": "site", "id": rows(site.db, "SELECT id FROM site")[0][0]}),
        ("account.sessions.revoke", actor_id, editor.username, {"kind": "account", "id": target_id}),
        ("account.password.change", target_id, viewer.username, {"kind": "account", "id": target_id}),
    ):
        response = site.client.get(AUDIT, params={"action": action, "actor_kind": "account", "actor_id": actor})
        assert response.status_code == 200
        event, = response.json()["events"]
        assert event["action"] == action
        assert event["actor"] == {"kind": "account", "id": actor, "label": username}
        assert event["subject"] == subject


@pytest.mark.parametrize(("surface", "action"), [("web", "disable"), ("web", "role"), ("cli", "disable"), ("cli", "role")])
def test_last_editor_is_protected(site: Site, surface: str, action: Action) -> None:
    editor, disabled, legacy = (provision(site.db, "editor") for _ in range(3))
    provision(site.db)
    host_change(site.db, disabled, "disable")
    pending(site.db, legacy)
    secure = login(site.client, editor)
    before = snapshot(site.db)
    body = {"role": "viewer"} if action == "role" else None
    target = account_row(site.db, editor)["id"]
    args = ("--role", "viewer") if action == "role" else ()
    if surface == "web":
        response = call(site.client, secure, action, target=target, body=body)
        assert (response.status_code, response.json()) == (409, {"detail": LAST_EDITOR})
        assert "set-cookie" not in response.headers
    else:
        result = cli(site.db, "accounts", action, editor.username, "--operator", HOST, *args)
        assert (result.returncode, result.stderr) == (1, f"Command refused: {LAST_EDITOR}\n")
    assert snapshot(site.db) == before
    assert site.client.get("/auth/session").status_code == 200
    provision(site.db, "editor")
    if surface == "web":
        allowed = call(site.client, secure, action, target=target, body=body)
        assert allowed.status_code == 204
        assert expired_session_headers(allowed) == [EXPIRED_SESSION]
    else:
        host_change(site.db, editor, action, *args)
    assert site.client.get("/auth/session").status_code == 401


CLI_WRITER = """
import sys
from contextlib import contextmanager
import hub.db as db

ordering = sys.argv.pop(1)
connect = db.connect

def traced_connect(*args, **kwargs):
    conn = connect(*args, **kwargs)
    conn.execute('PRAGMA busy_timeout = 30000')
    return conn

db.connect = traced_connect
from hub.auth import store
from hub.cli import main
transaction = store.transaction

@contextmanager
def held_transaction(conn, *, write=False):
    if write and ordering == 'web':
        print('writer ready', flush=True)
        assert sys.stdin.readline() == 'begin\\n'

        def trace(statement):
            if statement == 'BEGIN IMMEDIATE':
                print('writer requested', flush=True)
        conn.set_trace_callback(trace)
    with transaction(conn, write=write):
        if write and ordering == 'cli':
            print('writer acquired', flush=True)
            assert sys.stdin.readline() == 'proceed\\n'
        yield

store.transaction = held_transaction
main()
"""


@pytest.mark.parametrize("winner", ["web", "cli"])
def test_cli_and_web_compete_for_last_editor(site: Site, monkeypatch: pytest.MonkeyPatch, winner: str) -> None:
    editor, other = provision(site.db, "editor"), provision(site.db, "editor")
    own_id = account_row(site.db, editor)["id"]
    secure = login(site.client, editor)
    web_ready, release = Event(), Event()

    def web_connect(db: Path) -> sqlite3.Connection:
        conn = connect(db, timeout=30)
        if winner == "cli":
            def trace(statement: str) -> None:
                if statement == "BEGIN IMMEDIATE":
                    web_ready.set()
            conn.set_trace_callback(trace)
        return conn

    @contextmanager
    def web_transaction(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
        with transaction(conn, write=write):
            if write and winner == "web":
                web_ready.set()
                assert release.wait(WAIT), "Web writer was never released"
            yield

    monkeypatch.setattr(http, "connect", web_connect)
    monkeypatch.setattr(http, "transaction", web_transaction)
    initial = snapshot(site.db)
    argv = cli_argv(site.db, "accounts", "disable", other.username, "--operator", HOST)
    with ThreadPoolExecutor() as pool:
        try:
            with subprocess.Popen(
                [argv[0], "-c", CLI_WRITER, winner, *argv[3:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            ) as child:
                assert child.stdout is not None and child.stdin is not None
                try:
                    ready, _, _ = select.select([child.stdout], [], [], WAIT)
                    if winner == "cli":
                        assert ready and child.stdout.readline() == "writer acquired\n", "CLI did not acquire the writer"
                        web = pool.submit(call, site.client, secure, "disable", target=own_id)
                        assert web_ready.wait(WAIT), "Web writer did not request BEGIN IMMEDIATE"
                    else:
                        assert ready and child.stdout.readline() == "writer ready\n", "CLI did not reach the account writer"
                        web = pool.submit(call, site.client, secure, "disable", target=own_id)
                        assert web_ready.wait(WAIT), "Web writer did not acquire BEGIN IMMEDIATE"
                        child.stdin.write("begin\n")
                        child.stdin.flush()
                        ready, _, _ = select.select([child.stdout], [], [], WAIT)
                        assert ready and child.stdout.readline() == "writer requested\n", "CLI did not request the writer"
                finally:
                    release.set()
                    try:
                        stdout, stderr = child.communicate(input="proceed\n" if winner == "cli" else None, timeout=WAIT)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate(timeout=WAIT)
                        raise
            response = web.result(timeout=WAIT)
        finally:
            release.set()

    assert "unavailable volume" not in stdout + stderr
    assert response.status_code != 503
    if winner == "web":
        assert response.status_code == 204
        assert (child.returncode, stderr) == (1, f"Command refused: {LAST_EDITOR}\n")
        survivor = other
    else:
        assert child.returncode == 0, stderr
        assert (response.status_code, response.json()) == (409, {"detail": LAST_EDITOR})
        survivor = editor
    assert rows(site.db, "SELECT username FROM accounts WHERE role = 'editor' AND enabled = 1") == [(survivor.username,)]
    assert len(snapshot(site.db)[3]) == len(initial[3]) + 1, "Exactly one disable may commit"


@pytest.mark.parametrize("action", ["create", "reset", "role"])
def test_demoted_actor_cannot_commit_account_write(site: Site, monkeypatch: pytest.MonkeyPatch, action: Action) -> None:
    editor, target = provision(site.db, "editor"), provision(site.db)
    provision(site.db, "editor")
    secure = login(site.client, editor)
    before = account_row(site.db, target)
    initial_count = len(snapshot(site.db)[0])
    ready, release = Event(), Event()
    hash_password = store.hash_password

    def hold() -> None:
        ready.set()
        assert release.wait(WAIT), "Account operation was never released"

    def pending_hash(password: str) -> str:
        result = hash_password(password)
        hold()
        return result

    @contextmanager
    def pending_transaction(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
        if write:
            hold()
        with transaction(conn, write=write):
            yield

    if action == "role":
        monkeypatch.setattr(http, "transaction", pending_transaction)
    else:
        monkeypatch.setattr(store, "hash_password", pending_hash)
    with ThreadPoolExecutor() as pool:
        request = pool.submit(call, site.client, secure, action, target=before["id"])
        try:
            assert ready.wait(WAIT), "The stale request did not reach its pause"
            host_change(site.db, editor, "role", "--role", "viewer")
            demoted = snapshot(site.db)
            assert account_row(site.db, editor)["role"] == "viewer"
        finally:
            release.set()
        response = request.result(timeout=WAIT)
    assert response.status_code == 401
    assert "password" not in response.json()
    assert len(snapshot(site.db)[0]) == initial_count
    assert tuple(account_row(site.db, target)) == tuple(before)
    assert snapshot(site.db)[3] == demoted[3]


def session_count(db: Path, account_id: str) -> int:
    return len(rows(db, "SELECT token_hash FROM sessions WHERE account_id = ?", account_id))


def replay(client: TestClient, token: str) -> httpx.Response:
    response: httpx.Response = client.get("/auth/session", headers={"Cookie": f"{SESSION_COOKIE}={token}"})
    return response


EXPIRED_SESSION = f'{SESSION_COOKIE}=""; HttpOnly; Max-Age=0; Path=/; SameSite=strict; Secure'


def expired_session_headers(response: httpx.Response) -> list[str]:
    return [header for header in response.headers.get_list("set-cookie") if header.startswith(SESSION_COOKIE + "=")]


@pytest.mark.parametrize(("action", "admin_self"), [
    ("disable", False), ("role", False), ("reset", False), ("password", False),
    ("own-revoke", False), ("revoke", False), ("revoke", True),
])
def test_account_actions_revoke_all_target_sessions(
    initialized_site: Site, action: Action, admin_self: bool,
) -> None:
    site = initialized_site
    editor = provision(site.db, "editor")
    target = provision(site.db, "editor" if admin_self else "viewer")
    stranger = provision(site.db)
    admin = login(site.client, editor)
    with closing(site.browser()) as first, closing(site.browser()) as second, closing(site.browser()) as unrelated:
        security = login(first, target)
        login(second, target)
        login(unrelated, stranger)
        old_cookie = first.cookies[SESSION_COOKIE]
        second_cookie = second.cookies[SESSION_COOKIE]
        assert old_cookie != second_cookie
        before = account_row(site.db, target)
        assert session_count(site.db, before["id"]) == 2
        assert first.get("/auth/session").status_code == second.get("/auth/session").status_code == 200

        own = admin_self or action in {"password", "own-revoke"}
        response = call(first if own else site.client, security if own else admin, action, target=before["id"], current=target.password)
        assert response.status_code == OPERATIONS[action].success
        assert expired_session_headers(response) == ([EXPIRED_SESSION] if own else [])
        assert account_row(site.db, target)["epoch"] == before["epoch"] + 1
        assert session_count(site.db, before["id"]) == 0
        assert replay(first, old_cookie).status_code == replay(second, second_cookie).status_code == 401
        assert unrelated.get("/auth/session").status_code == site.client.get("/auth/session").status_code == 200

        if action in {"disable", "password", "reset"}:
            assert sign_in(second, target.username, target.password).status_code == 401
        replacement = response.json()["password"] if action == "reset" else NEXT_PASSWORD if action == "password" else target.password
        if action != "disable":
            signed = sign_in(second, target.username, replacement)
            assert signed.status_code == 200
            assert signed.json()["role"] == ("editor" if admin_self or action == "role" else "viewer")
        else:
            disabled = account_row(site.db, target)
            reset = call(site.client, admin, "reset", target=before["id"])
            assert reset.status_code == 200
            after_reset = account_row(site.db, target)
            assert (after_reset["enabled"], after_reset["role"]) == (0, disabled["role"])
            assert sign_in(second, target.username, reset.json()["password"]).status_code == 401
            repeated = call(site.client, admin, "disable", target=before["id"])
            assert repeated.status_code == 204
            assert account_row(site.db, target)["epoch"] == after_reset["epoch"] + 1
            assert session_count(site.db, before["id"]) == 0


def test_ordinary_logout_only_ends_the_callers_session(initialized_site: Site) -> None:
    site = initialized_site
    viewer = provision(site.db)
    security = login(site.client, viewer)
    with closing(site.browser()) as second:
        login(second, viewer)
        assert site.client.post("/auth/logout", headers=security).status_code == 204
        assert site.client.get("/auth/session").status_code == 401
        assert second.get("/auth/session").status_code == 200


@pytest.mark.parametrize("action", ["reset", "role", "disable", "password", "revoke"])
def test_pending_login_cannot_cross_account_change(
    initialized_site: Site, monkeypatch: pytest.MonkeyPatch, action: Action,
) -> None:
    site = initialized_site
    editor, target = provision(site.db, "editor"), provision(site.db)
    admin = login(site.client, editor)
    with closing(site.browser()) as pending_login, closing(site.browser()) as own_client:
        own_security = login(own_client, target) if action == "password" else {}
        before = account_row(site.db, target)
        if action == "revoke":
            assert before["enabled"] and session_count(site.db, before["id"]) == 0
        verified, release = Event(), Event()
        password_matches = store.password_matches

        def pause_after_verify(verifier: str, password: str) -> bool:
            matched = password_matches(verifier, password)
            if not verified.is_set():
                assert matched, "Login did not verify the real password"
                verified.set()
                assert release.wait(WAIT), "Login was never released"
            return matched

        monkeypatch.setattr(store, "password_matches", pause_after_verify)
        with ThreadPoolExecutor() as pool:
            request = pool.submit(sign_in, pending_login, target.username, target.password)
            try:
                assert verified.wait(WAIT), "Login did not finish password verification"
                response = call(own_client if action == "password" else site.client,
                                own_security if action == "password" else admin,
                                action, target=before["id"], current=target.password)
                assert response.status_code == OPERATIONS[action].success
                if action == "revoke":
                    after = account_row(site.db, target)
                    assert (after["credential_hash"], after["enabled"]) == (before["credential_hash"], before["enabled"])
            finally:
                release.set()
            attempted = request.result(timeout=WAIT)
        assert attempted.status_code == 401, "Login published a session across account invalidation"
        assert SESSION_COOKIE not in attempted.cookies
        assert session_count(site.db, before["id"]) == 0


def test_committed_login_cookie_is_invalid_after_revoke(
    initialized_site: Site, monkeypatch: pytest.MonkeyPatch,
) -> None:
    site = initialized_site
    editor, target = provision(site.db, "editor"), provision(site.db)
    secure = login(site.client, editor)
    account_id = account_row(site.db, target)["id"]
    committed, release = Event(), Event()
    original = store.Store.login

    def delay_delivery(
        instance: store.Store, username: str, password: str, previous_token: str | None, device: str | None,
    ) -> store.LoginResult:
        result = original(instance, username, password, previous_token, device)
        assert result.session is not None and result.token is not None
        assert session_count(site.db, account_id) == 1
        committed.set()
        assert release.wait(WAIT), "The committed login response was never released"
        return result

    monkeypatch.setattr(store.Store, "login", delay_delivery)
    with closing(site.browser()) as held, ThreadPoolExecutor() as pool:
        request = pool.submit(sign_in, held, target.username, target.password)
        try:
            assert committed.wait(WAIT), "Login did not commit before response delivery"
            assert call(site.client, secure, "revoke", target=account_id).status_code == 204
        finally:
            release.set()
        delivered = request.result(timeout=WAIT)
        assert delivered.status_code == 200 and SESSION_COOKIE in delivered.cookies
        assert replay(held, delivered.cookies[SESSION_COOKIE]).status_code == 401
        assert session_count(site.db, account_id) == 0


@pytest.mark.parametrize("role", ["editor", "viewer"])
def test_password_change_requires_current_and_revalidates(
    site: Site, monkeypatch: pytest.MonkeyPatch, role: Literal["editor", "viewer"],
) -> None:
    actor = provision(site.db, role)
    editor = provision(site.db, "editor")
    independent = provision(site.db)
    with closing(site.browser()) as other:
        admin = login(other, editor)
        secure = login(site.client, actor)
        before = snapshot(site.db)
        wrong = call(site.client, secure, "password", current="wrong password")
        assert wrong.status_code == 403
        assert "set-cookie" not in wrong.headers
        after_wrong = snapshot(site.db)
        assert after_wrong[:2] == before[:2] and after_wrong[3] == before[3]
        verified, release = Event(), Event()
        password_matches = store.password_matches

        def pause_after_verify(verifier: str, password: str) -> bool:
            matched = password_matches(verifier, password)
            assert matched
            verified.set()
            assert release.wait(WAIT), "Password verification was never released"
            return matched

        identifier = account_row(site.db, actor)["id"]
        monkeypatch.setattr(store, "password_matches", pause_after_verify)
        with ThreadPoolExecutor() as pool:
            attempt = pool.submit(call, site.client, secure, "password", current=actor.password)
            try:
                assert verified.wait(WAIT)
                # The independent writer must finish before the blocked hash is released.
                unrelated = call(other, admin, "revoke", target=account_row(site.db, independent)["id"])
                assert unrelated.status_code == 204, "Unrelated account write did not commit during hashing"
                action = "reset" if role == "editor" else "revoke"
                committed = call(other, admin, action, target=identifier)
                assert committed.status_code == OPERATIONS[action].success, "Independent account write did not commit during hashing"
                after_write = snapshot(site.db)
            finally:
                release.set()
            response = attempt.result(timeout=WAIT)
        assert response.status_code == 401
        assert "set-cookie" not in response.headers
        assert snapshot(site.db) == after_write
        monkeypatch.setattr(store, "password_matches", password_matches)

        current = committed.json()["password"] if action == "reset" else actor.password
        secure = login(site.client, Account(actor.username, current))
        success = call(site.client, secure, "password", current=current)
        assert success.status_code == 204
        assert site.client.get("/auth/session").status_code == 401
        assert sign_in(site.client, actor.username, current).status_code == 401
        response = sign_in(site.client, actor.username, NEXT_PASSWORD)
        assert response.status_code == 200 and response.json()["role"] == role


def test_password_check_budget_isolated(site: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    actor, independent = provision(site.db), provision(site.db)
    secure = login(site.client, actor)
    identifier = account_row(site.db, actor)["id"]
    with closing(site.browser()) as other, closing(site.browser()) as anonymous:
        other_security = login(other, independent)
        password_matches = store.password_matches
        checked: list[bool] = []

        def record(verifier: str, password: str) -> bool:
            result = password_matches(verifier, password)
            checked.append(result)
            return result

        monkeypatch.setattr(store, "password_matches", record)
        before = snapshot(site.db)
        for attempt in range(5):
            assert call(site.client, secure, "password", current=f"wrong {attempt}").status_code == 403
        for attempt in range(5, 9):
            assert call(site.client, secure, "password", current=f"wrong {attempt}").status_code == 429
        assert checked == [False] * 5
        after = snapshot(site.db)
        assert after[:2] == before[:2] and after[3] == before[3]
        assert rows(site.db, "SELECT bucket, count FROM login_attempts WHERE bucket LIKE 'password-change:%'") == [
            (f"password-change:{identifier}", 6),
        ]
        assert call(other, other_security, "password", current="other wrong password").status_code == 403
        assert checked == [False] * 6
        assert sign_in(anonymous, actor.username, actor.password).status_code == 200
        assert checked[-1] is True
        site.clock.advance(WINDOW)
        assert call(site.client, secure, "password", current=actor.password).status_code == 204
        assert checked == [False] * 6 + [True, True]


def exhaust_ordinary(browser: TestClient, account: Account) -> None:
    for _ in range(5):
        assert sign_in(browser, account.username, "ordinary wrong password").status_code == 401
    assert sign_in(browser, account.username, account.password).status_code == 429


def test_known_browser_allowance_dies_with_editor_reset(initialized_site: Site) -> None:
    site = initialized_site
    editor, target = provision(site.db, "editor"), provision(site.db)
    secure = login(site.client, editor)
    with closing(site.browser()) as remembered, closing(site.browser()) as anonymous:
        login(remembered, target)
        old_device = remembered.cookies[DEVICE_COOKIE]
        site.clock.advance(WINDOW)
        exhaust_ordinary(anonymous, target)
        assert sign_in(remembered, target.username, target.password, old_device).status_code == 200
        reset = call(site.client, secure, "reset", target=account_row(site.db, target)["id"])
        assert reset.status_code == 200
        changed = Account(target.username, reset.json()["password"])
        assert sign_in(remembered, changed.username, changed.password, old_device).status_code == 429
        site.clock.advance(WINDOW)
        assert sign_in(remembered, changed.username, changed.password).status_code == 200
        assert cookie_lane(anonymous, site.db, site.clock(), changed, remembered.cookies[DEVICE_COOKIE]) == "known"


def test_password_change_keeps_this_browser_known(
    initialized_site: Site, monkeypatch: pytest.MonkeyPatch,
) -> None:
    site = initialized_site
    actor = provision(site.db)
    known_security = login(site.client, actor)
    identifier = account_row(site.db, actor)["id"]
    with closing(site.browser()) as second, closing(site.browser()) as attempt:
        login(second, actor)
        known_cookie, old_cookie = site.client.cookies[DEVICE_COOKIE], second.cookies[DEVICE_COOKIE]
        site.clock.advance(WINDOW)
        reserve = store.reserve_attempt
        attempts: list[tuple[str, str]] = []

        def record(conn: sqlite3.Connection, bucket: str, now: datetime) -> Literal["admitted", "refused", "repeated"]:
            outcome = reserve(conn, bucket, now)
            attempts.append((bucket, outcome))
            return outcome

        monkeypatch.setattr(store, "reserve_attempt", record)
        for _ in range(4):
            assert sign_in(attempt, actor.username, "remembered wrong password", known_cookie).status_code == 401
        known = f"known:{identifier}"
        assert attempts == [(known, "admitted")] * 4
        exhaust_ordinary(attempt, actor)
        assert attempts[-1] == (identifier, "refused")
        window_start = int(site.clock().timestamp())

        def bucket(name: str) -> list[tuple[object, ...]]:
            return rows(site.db, "SELECT window_start, count FROM login_attempts WHERE bucket = ?", name)

        assert bucket(known) == [(window_start, 4)] and bucket(identifier) == [(window_start, 6)]
        changed = call(site.client, known_security, "password", current=actor.password)
        assert changed.status_code == 204 and site.client.get("/auth/session").status_code == 401
        new_device = changed.cookies.get(DEVICE_COOKIE)
        assert sign_in(site.client, actor.username, NEXT_PASSWORD, new_device).status_code == 200
        assert attempts[-1] == (known, "admitted") and bucket(known) == [(window_start, 5)]
        assert sign_in(second, actor.username, NEXT_PASSWORD, old_cookie).status_code == 429
        assert attempts[-1] == (identifier, "repeated")
        ordinary = bucket(identifier)
        assert sign_in(site.client, actor.username, NEXT_PASSWORD, new_device).status_code == 429
        assert attempts[-1] == (known, "refused"), "The final refusal must come from the known-browser bucket"
        assert bucket(known) == [(window_start, 6)] and bucket(identifier) == ordinary
        assert new_device is not None
        cookies = changed.headers.get_list("set-cookie")
        device_header, = [header for header in cookies if header.startswith(DEVICE_COOKIE + "=")]
        assert device_header.split("; ")[1:] == [
            "HttpOnly", "Max-Age=7776000", "Path=/", "SameSite=strict", "Secure",
        ]


def absent(channel: str, content: bytes, secrets: tuple[str, ...]) -> None:
    if any(secret.encode() in content for secret in secrets):
        pytest.fail(f"An account secret was present in {channel}", pytrace=False)


def test_account_secrets_confined_to_auth_and_reset_delivery(
    site: Site, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG, logger="hub")
    editor, viewer = provision(site.db, "editor"), provision(site.db)
    secure = login(site.client, editor)
    token = site.client.cookies[SESSION_COOKIE]
    device = site.client.cookies[DEVICE_COOKIE]
    target = account_row(site.db, viewer)
    initial = call(site.client, secure, "create", body={"username": "canary-viewer", "role": "viewer", "password": PASSWORD})
    assert initial.status_code == 201 and initial.json().keys() == PUBLIC
    reset = call(site.client, secure, "reset", target=target["id"])
    assert reset.status_code == 200 and set(reset.json()) == {"password"}
    delivered = reset.json()["password"]
    assert store.password_matches(account_row(site.db, viewer)["credential_hash"], delivered)
    rejected = call(site.client, secure, "create", body={"username": "Bad Username", "role": "viewer", "password": PASSWORD})
    assert (rejected.status_code, rejected.json()) == (422, INVALID)
    later = call(site.client, secure, "list")
    assert later.status_code == 200 and all(entry.keys() == PUBLIC for entry in later.json()["accounts"])
    for response in (initial, reset, rejected, later):
        assert response.headers.get("cache-control") == "no-store"
        assert "set-cookie" not in response.headers
    bad_target = call(site.client, secure, "reset")
    assert bad_target.status_code == 404 and bad_target.headers.get("cache-control") == "no-store"
    evidence = site.client.get(AUDIT)
    assert evidence.status_code == 200
    export = site.db.parent / "account-canary-export.json"
    exported = cli(site.db, "export", "--for-web", "--file", str(export), "--operator", HOST)
    assert exported.returncode == 0, exported.stderr
    stdout, stderr = capsys.readouterr()
    secrets = (PASSWORD, viewer.password, delivered, target["credential_hash"], account_row(site.db, viewer)["credential_hash"],
               token, store.token_digest(token), secure["X-CSRF-Token"], device)
    for name, content in (
        ("create response", initial.content), ("validation error", rejected.content), ("account list", later.content),
        ("handler error", bad_target.content), ("audit API", evidence.content), ("inventory export", export.read_bytes()),
        ("audit rows", repr(snapshot(site.db)[3]).encode()), ("application log", caplog.text.encode()),
        ("application stdout", stdout.encode()), ("application stderr", stderr.encode()),
    ):
        absent(name, content, secrets)


@pytest.mark.usefixtures("local_storage")
def test_account_auth_state_survives_plain_backup_and_restore(tmp_path: Path) -> None:
    source, destination, folder = (tmp_path / name for name in ("source", "destination", "backups"))
    for directory in (source, destination, folder):
        directory.mkdir(mode=0o700)
    db = seeded(source)
    restored = destination / db.name
    volume = fixture_open(db, "dual")
    clock = TestClock()
    editor, target, control = provision(db, "editor"), provision(db), provision(db)
    with running(db, clock) as site, closing(site.browser()) as browser, closing(site.browser()) as probe:
        admin = login(site.client, editor)
        identifier = account_row(db, target)["id"]
        reset = call(site.client, admin, "reset", target=identifier)
        assert reset.status_code == 200
        delivered = reset.json()["password"]
        security = login(browser, Account(target.username, delivered))
        old_device = browser.cookies[DEVICE_COOKIE]
        changed = call(browser, security, "password", current=delivered)
        assert changed.status_code == 204 and not changed.content
        changed_device = changed.cookies[DEVICE_COOKIE]
        changed_account = Account(target.username, NEXT_PASSWORD)
        signed = sign_in(browser, target.username, NEXT_PASSWORD, changed_device)
        assert signed.status_code == 200
        saved_token = browser.cookies[SESSION_COOKIE]
        saved_digest = store.token_digest(saved_token)
        stored_csrf = signed.json()["csrf_token"]
        assert browser.get("/auth/session").status_code == 200
        assert cookie_lane(probe, db, clock(), changed_account, changed_device) == "known"
        assert session_count(db, account_row(db, control)["id"]) == 0
        assert rows(db, "SELECT account_id, csrf_token FROM sessions WHERE token_hash = ?", saved_digest) == [
            (identifier, stored_csrf),
        ]
        assert rows(db, "SELECT count FROM login_attempts WHERE bucket = ?", f"password-change:{identifier}") == [(1,)]
        live = snapshot(db)
        with closing(connect(db)) as conn:
            generation = store.restore_generation(conn)
        raw = (editor.password, target.password, control.password, delivered, NEXT_PASSWORD, saved_token, old_device, changed_device)
        for entry in (db, db.with_name(db.name + "-wal")):
            if entry.exists():
                absent("source database", entry.read_bytes(), raw)
        artifact = backup.backup(db, folder, volume.settings.site_id, volume.profile)

    copied = snapshot(artifact)
    for index, table in enumerate(("account", "session", "attempt")):
        if copied[index] != live[index]:
            pytest.fail(f"Backup lost or changed {table} rows", pytrace=False)
    with closing(connect(artifact)) as conn:
        assert store.restore_generation(conn) == generation
    assert artifact.stat().st_mode & 0o777 == 0o600
    absent("plain backup", artifact.read_bytes(), raw)
    backup.restore(restored, artifact, volume.settings.site_id, volume.profile, HOST, clock())
    after = snapshot(restored)
    if after[0] != copied[0] or after[2] != copied[2]:
        pytest.fail("Restore changed account or attempt rows", pytrace=False)
    if after[1]:
        pytest.fail("Restore kept session rows", pytrace=False)
    with closing(connect(restored)) as conn:
        assert store.restore_generation(conn) != generation, "Restore kept the source generation"
    absent("restored database", restored.read_bytes(), raw)
    with running(restored, clock) as recovered, closing(recovered.browser()) as probe:
        assert replay(recovered.client, saved_token).status_code == 401
        assert cookie_lane(probe, restored, clock(), changed_account, changed_device) == "ordinary"
        login(recovered.client, changed_account)
        fresh_device = recovered.client.cookies[DEVICE_COOKIE]
        assert cookie_lane(probe, restored, clock(), changed_account, fresh_device) == "known"


def test_cli_account_fallback_and_existing_volume(tmp_path: Path) -> None:
    db = tmp_path / "inventory.db"
    fixture_initialize(db, "dual")
    legacy = provision(db, "editor")
    # Model a pre-invariant volume where the sole editor was disabled.
    with closing(connect(db)) as conn:
        conn.execute("UPDATE accounts SET enabled = 0 WHERE username = ?", (legacy.username,))
    old = tuple(account_row(db, legacy))
    with running(db, TestClock()) as site:
        assert tuple(account_row(db, legacy)) == old
        assert site.client.get("/auth/setup").json() == {"required": False}
        host_change(db, legacy, "enable")
        secure = login(site.client, legacy)
        event, = site.client.get(AUDIT, params={"action": "account.create"}).json()["events"]
        assert event["actor"]["kind"] == "host" and event["subject"]["id"] == old[0]
        extra = Account("cli-viewer", PASSWORD)
        host_change(db, extra, "create", "--role", "viewer", password=extra.password)
        with closing(site.browser()) as browser:
            login(browser, extra)
            host_change(db, extra, "role", "--role", "editor")
            assert browser.get("/auth/session").status_code == 401
            login(browser, extra)
            host_change(db, extra, "reset", password=NEXT_PASSWORD)
            assert browser.get("/auth/session").status_code == 401
            login(browser, Account(extra.username, NEXT_PASSWORD))
            host_change(db, extra, "disable")
            assert browser.get("/auth/session").status_code == 401
            host_change(db, extra, "enable")
            login(browser, Account(extra.username, NEXT_PASSWORD))
            assert call(site.client, secure, "list").status_code == 200
        target_id = account_row(db, extra)["id"]
        assert rows(db, """
            SELECT action, actor_kind, actor_id, actor_label FROM audit_events
            WHERE subject_id = ? AND action LIKE 'account.%' ORDER BY id
            """, target_id) == [
            (kind, "host", audit.host_actor(HOST).id, HOST)
            for kind in ("account.create", "account.role", "account.reset", "account.disable", "account.enable")
        ]
