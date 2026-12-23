import re
import sqlite3
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
from sqlite3 import Connection
from threading import Event
from typing import Any

import httpx
import pytest
from argon2 import Parameters, PasswordHasher, Type, extract_parameters
from argon2 import _password_hasher as argon2_hasher
from argon2.low_level import verify_secret
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub import backup as recovery
from hub.app import create_app
from hub.audit import write as audit_write
from hub.auth import store
from hub.auth.http import BOOTSTRAP_COOKIE, BOOTSTRAP_SECONDS, SESSION_COOKIE, canonical_origin
from hub.db import connect, transaction
from hub.demo import fixture_initialize, fixture_open
from hub.readers.fixture import packaged_settings
from hub.tests.compat import materialize, provision_v2
from hub.tests.support import (
    INVENTORY,
    NAME_GROUPS,
    ORIGIN,
    Account,
    TestClock,
    cli,
    fixture_client,
    login,
    mounted_api,
    name_bucket,
    name_group,
    provision,
    seeded,
    shard_name,
    write_headers,
)

DEVICE_COOKIE_NAME = "__Host-pp-device"


def sign_in(client: TestClient, username: str, password: str, device: str | None = None) -> httpx.Response:
    """Sign in from a browser holding no cookie but, when given, the device cookie."""
    origin = str(client.base_url).rstrip("/")
    client.cookies.clear()
    csrf = client.get("/auth/bootstrap").json()["csrf_token"]
    if device is not None:
        client.cookies.set(DEVICE_COOKIE_NAME, device, domain=client.base_url.host, path="/")
    response: httpx.Response = client.post(
        "/auth/login", headers={"Origin": origin, "X-CSRF-Token": csrf},
        json={"username": username, "password": password},
    )
    return response


def effective_count(conn: Connection, bucket: str, now: datetime) -> int:
    row = conn.execute("SELECT window_start, count FROM login_attempts WHERE bucket = ?", (bucket,)).fetchone()
    if row is None or int(now.timestamp()) >= row["window_start"] + 60:
        return 0
    return int(row["count"])


def cookie_lane(
    client: TestClient, database: Path, now: datetime, account: Account, device: str | None,
) -> str:
    """Name the bucket one correct sign-in spends: its effective counts in the request's window."""
    with closing(connect(database)) as conn:
        account_id = conn.execute("SELECT id FROM accounts WHERE username = ?", (account.username,)).fetchone()[0]
        buckets = (name_bucket(account.username), f"known:{account_id}")
        before = [effective_count(conn, bucket, now) for bucket in buckets]
    response = sign_in(client, account.username, account.password, device)
    if response.status_code != 200:
        return f"status {response.status_code}"
    with closing(connect(database)) as conn:
        after = [effective_count(conn, bucket, now) for bucket in buckets]
    delta = (after[0] - before[0], after[1] - before[1])
    return {(1, 0): "ordinary", (0, 1): "known", (0, 0): "neither"}.get(delta, "both")


def test_exact_origin() -> None:
    assert canonical_origin("HTTPS://PortsNPlugs.Test:443").url == ORIGIN
    assert canonical_origin("http://portsnplugs.localhost:8021").authority == "portsnplugs.localhost:8021"
    assert canonical_origin("http://[::1]:8021").authority == "[::1]:8021"
    for value in (
        "", "http://portsnplugs.test", "https://name@portsnplugs.test", "https://portsnplugs.test/",
        "https://portsnplugs.test?", "https://portsnplugs.test#", "https://portsnplugs.test:",
        "https://portsnplugs.test:0", "https://portsnplugs.test:65536", "https://bad_host",
        "https://portsnplugs.test\n",
    ):
        with pytest.raises(ValueError):
            canonical_origin(value)


@pytest.mark.parametrize(
    ("fixture", "node_id"), [("minimal", "host-1"), ("dual", "compute"), ("training", "training-workstation")],
)
@pytest.mark.parametrize(
    ("environment", "origin"),
    [(True, "http://portsnplugs.localhost:8021"), (True, ORIGIN), (False, ORIGIN)],
)
def test_every_api_read_requires_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fixture: str, node_id: str, environment: bool, origin: str,
) -> None:
    database = seeded(tmp_path, fixture)
    if environment:
        file = tmp_path / "settings.json"
        file.write_bytes(packaged_settings(fixture))
        monkeypatch.delenv("PORTSNPLUGS_DEMO", raising=False)
        monkeypatch.setenv("PORTSNPLUGS_FIXTURE", fixture)
        monkeypatch.setenv("PORTSNPLUGS_SETTINGS", str(file))
        monkeypatch.setenv("PORTSNPLUGS_ORIGIN", origin)
        app = create_app(database=database, schedule=False)
    else:
        app = create_app(database=database, fixture=fixture, origin=origin, schedule=False)
    mounted = {path for _, path in mounted_api(app, {"GET", "HEAD"})}
    assert {
        "/api/v1/networking", "/api/v1/power", "/api/v1/nodes",
        "/api/v1/nodes/{node_id}", "/api/v1/sources", "/api/v1/inventory", "/api/v1/audit", "/api/v1/site",
        "/api/v1/reader-sources",
    } <= mounted
    account = provision(database)
    editor = provision(database, "editor")
    paths = {path.replace("{node_id}", node_id) for path in mounted}
    with TestClient(app, base_url=origin) as client:
        assert client.get("/readyz").json() == {"status": "ready"}
        assert client.get("/openapi.json").status_code == 404
        for path in paths:
            response = client.get(path)
            assert response.status_code == 401, path
            assert response.headers["cache-control"] == "no-store"
        if origin.startswith("https:"):
            login(client, account)
            assert {path: client.get(path).status_code for path in paths} == (
                dict.fromkeys(paths, 200)
                | {"/api/v1/audit": 403, "/api/v1/reader-sources": 403, "/api/v1/inventory": 403}
            )
            login(client, editor)
            snapshot = client.get("/api/v1/inventory")
            assert snapshot.status_code == 200 and snapshot.headers["etag"]


def test_legacy_profile_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    settings = tmp_path / "dual.json"
    settings.write_bytes(packaged_settings("dual"))
    monkeypatch.setenv("PORTSNPLUGS_DEMO", "dual")
    monkeypatch.setenv("PORTSNPLUGS_FIXTURE", "dual")
    monkeypatch.setenv("PORTSNPLUGS_ORIGIN", ORIGIN)
    monkeypatch.setenv("PORTSNPLUGS_SETTINGS", str(settings))
    with pytest.raises(ValueError, match="legacy anonymous demo setting"):
        with TestClient(create_app(database=database, schedule=False), base_url=ORIGIN):
            pytest.fail("Legacy settings admitted the application")


def test_login_logout_boundary(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    clock = TestClock()
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        credentials = {"username": account.username, "password": account.password}
        assert client.get("/readyz").status_code == 200
        assert client.get("/readyz", headers={"Host": "elsewhere.test"}).status_code == 400
        assert client.get("/readyz", headers=[("Host", "portsnplugs.test")] * 2).status_code == 400
        for header in ("Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP"):
            assert client.get("/readyz", headers={header: "portsnplugs.test"}).status_code == 400
        assert client.get("/readyz", headers={"Cookie": "test=1; test=2"}).status_code == 400
        assert client.get("/readyz", headers=[("Cookie", "a=1"), ("Cookie", "b=2")]).status_code == 400
        boot = client.get("/auth/bootstrap")
        initial_csrf = boot.json()["csrf_token"]
        primary = {"Origin": ORIGIN, "X-CSRF-Token": initial_csrf}
        assert boot.headers["cache-control"] == "no-store"
        assert boot.headers["set-cookie"].startswith(BOOTSTRAP_COOKIE + "=")
        assert client.post("/auth/login", json=credentials).status_code == 403
        assert client.post("/auth/login", headers={"Origin": ORIGIN}, json=credentials).status_code == 403
        assert client.post(
            "/auth/login", headers={**primary, "Origin": "https://elsewhere.test"}, json=credentials,
        ).status_code == 403
        for name in ("Origin", "X-CSRF-Token"):
            assert client.post(
                "/auth/login", headers=[*primary.items(), (name, primary[name])], json=credentials,
            ).status_code == 400
        assert client.post(
            "/auth/login", headers={**primary, "X-CSRF-Token": "invalid"}, json=credentials,
        ).status_code == 403
        clock.advance(BOOTSTRAP_SECONDS)
        assert client.post("/auth/login", headers=primary, json=credentials).status_code == 403
        assert conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE action LIKE 'login.%'").fetchone()[0] == 0

        boot = client.get("/auth/bootstrap")
        primary["X-CSRF-Token"] = boot.json()["csrf_token"]
        response = client.post("/auth/login", headers=primary, json=credentials)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        session = response.json()
        assert session["role"] == "editor" and session["username"] == account.username
        assert session["csrf_token"] != primary["X-CSRF-Token"]
        cookie = next(value for value in response.headers.get_list("set-cookie") if value.startswith(SESSION_COOKIE + "="))
        assert {"Secure", "HttpOnly", "Path=/", "SameSite=strict", "Max-Age=28800"} <= set(cookie.split("; ")[1:])
        assert all(not flag.lower().startswith("domain=") for flag in cookie.split("; ")[1:])
        token = client.cookies.get(SESSION_COOKIE)
        assert token is not None
        persisted = conn.execute("SELECT token_hash, csrf_token, epoch FROM sessions").fetchone()
        assert tuple(persisted) == (store.token_digest(token), session["csrf_token"], 1)
        assert client.get("/auth/session").json() == session
        assert client.post("/auth/logout", headers=primary).status_code == 403
        csrf = {"Origin": ORIGIN, "X-CSRF-Token": session["csrf_token"]}
        assert client.post("/auth/logout", headers={**csrf, "Origin": "null"}).status_code == 403
        assert client.post("/auth/logout", headers=csrf).status_code == 204
        assert client.get("/auth/session").status_code == 401
        assert client.get("/api/v1/nodes", headers={"Cookie": f"{SESSION_COOKIE}={token}"}).status_code == 401
        events = list(conn.execute("SELECT action, actor_id, subject_id FROM audit_events ORDER BY id"))
        assert [row["action"] for row in events] == ["account.create", "login.success", "logout"]
        assert events[0]["actor_id"] != events[0]["subject_id"]
        assert events[0]["subject_id"] == events[1]["actor_id"] == events[2]["actor_id"]
        audit = repr([tuple(row) for row in conn.execute("SELECT * FROM audit_events")])
        assert all(value not in audit for value in (account.password, token, session["csrf_token"]))


PINNED = Parameters(
    type=Type.ID, version=19, salt_len=16, hash_len=32, time_cost=3, memory_cost=65_536, parallelism=1,
)
NOT_SIGNED_IN = b'{"detail":"Invalid username or password"}'
THROTTLED = b'{"detail":"Sign-in temporarily unavailable"}'
UNAVAILABLE = b'{"detail":"Sign-in is unavailable"}'


def test_cases_hash_passwords_at_the_quick_cost(tmp_path: Path) -> None:
    database = fresh_site(tmp_path)
    account = provision(database)
    stored = stored_verifier(database, account.username)
    assert extract_parameters(stored).memory_cost == 10_000
    full = PasswordHasher(time_cost=PINNED.time_cost, memory_cost=PINNED.memory_cost, parallelism=PINNED.parallelism)
    set_account(database, account.username, "credential_hash = ?", full.hash(account.password))
    with fixture_client(database) as client, pytest.raises(AssertionError, match="needs full_password_cost"):
        sign_in(client, account.username, account.password)


@pytest.mark.usefixtures("full_password_cost")
def test_product_password_cost_is_pinned() -> None:
    assert extract_parameters(store.hash_password(token_hex(12))) == PINNED


class NativeChecks:

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[tuple[str, str]] = []
        real = verify_secret

        def spy(hash_value: bytes, secret: bytes, kind: Type) -> Any:
            try:
                result = real(hash_value, secret, kind)
            except Exception as exc:
                self.calls.append((hash_value.decode("ascii"), type(exc).__name__))
                raise
            self.calls.append((hash_value.decode("ascii"), "match"))
            return result

        monkeypatch.setattr(argon2_hasher, "verify_secret", spy)


def envelope(response: httpx.Response) -> tuple[int, bytes, list[tuple[str, str]]]:
    headers = sorted((name.lower(), value) for name, value in response.headers.multi_items())
    assert not {"set-cookie", "retry-after"} & {name for name, _ in headers}, headers
    return response.status_code, response.content, headers


def seed_attempts(database: Path, entries: list[tuple[str, int, int]]) -> None:
    with closing(connect(database)) as conn, transaction(conn, write=True):
        conn.executemany(
            "INSERT INTO login_attempts VALUES (?, ?, ?)"
            " ON CONFLICT (bucket) DO UPDATE SET window_start = excluded.window_start, count = excluded.count",
            entries,
        )


def attempt_state(database: Path) -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
    with closing(connect(database)) as conn:
        return (
            [tuple(row) for row in conn.execute("SELECT * FROM login_attempts ORDER BY bucket")],
            [tuple(row) for row in conn.execute("SELECT * FROM audit_events WHERE action = 'login.failed' ORDER BY id")],
        )


def second_of(clock: TestClock) -> int:
    return int(clock().timestamp())


def fresh_site(directory: Path) -> Path:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    database = directory / "inventory.db"
    fixture_initialize(database, "dual")
    return database


def set_account(database: Path, username: str, assignment: str, *values: object) -> None:
    with closing(connect(database)) as conn:
        assert conn.execute(f"UPDATE accounts SET {assignment} WHERE username = ?", (*values, username)).rowcount == 1


def stored_verifier(database: Path, username: str) -> str:
    with closing(connect(database)) as conn:
        return str(conn.execute("SELECT credential_hash FROM accounts WHERE username = ?", (username,)).fetchone()[0])


BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def corrupt(verifier: str, field: str) -> str:
    prefix, salt, tag = verifier.rsplit("$", 2)
    if field == "salt":
        return f"{prefix}$!{salt[1:]}${tag}"
    return f"{prefix}${salt}${tag[:-1]}{BASE64[BASE64.index(tag[-1]) | 1]}"


def test_rate_limits_persist_per_shard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    shared = [shard_name(prefix, 3) for prefix in ("limit-a", "limit-b", "limit-c", "limit-d", "limit-e", "limit-f")]
    lone = shard_name("limit-absent", 4)
    known = provision(database, username=shard_name("limit-account", 5))
    assert len(set(shared)) == 6
    assert [name_group(name) for name in [*shared, lone, known.username]] == [3] * 6 + [4, 5]
    subject = account_id(database, known.username)
    checks = NativeChecks(monkeypatch)
    LIMIT = store.ACCOUNT_LIMIT

    with fixture_client(database, clock=clock) as client:
        assert [wrong(client, name, 1)[0] for name in shared] == [401] * LIMIT + [429]
        assert len(checks.calls) == LIMIT
        assert wrong(client, lone, LIMIT + 1) == [401] * LIMIT + [429]
        assert wrong(client, known.username, LIMIT + 1) == [401] * LIMIT + [429]
        assert len(checks.calls) == 3 * LIMIT
    start = second_of(clock)
    with fixture_client(database, clock=clock) as client:
        assert [wrong(client, name, 1)[0] for name in (shared[0], lone, known.username)] == [429] * 3
        assert len(checks.calls) == 3 * LIMIT
        assert attempt_state(database)[0] == [("name:3", start, 6), ("name:4", start, 6), ("name:5", start, 6)]
        clock.advance(store.WINDOW_SECONDS)
        assert [wrong(client, name, 1)[0] for name in (shared[5], lone, known.username)] == [401] * 3
        assert len(checks.calls) == 3 * LIMIT + 3
    reopened = start + store.WINDOW_SECONDS
    assert attempt_state(database)[0] == [("name:3", reopened, 1), ("name:4", reopened, 1), ("name:5", reopened, 1)]
    assert outcomes(database, "unknown") == (["rejected"] * LIMIT + ["throttled"]) * 2 + ["rejected"] * 2
    assert outcomes(database, subject) == ["rejected"] * LIMIT + ["throttled", "rejected"]
    with closing(connect(database)) as conn:
        failures = list(conn.execute("SELECT * FROM audit_events WHERE action = 'login.failed'"))
    assert {row["actor_kind"] for row in failures} == {"unauthenticated"}
    assert {row["actor_id"] for row in failures} == {None}
    assert all(username not in repr([tuple(row) for row in failures]) for username in [*shared, lone, known.username])


def outcomes(database: Path, subject: str) -> list[str]:
    with closing(connect(database)) as conn:
        return [
            row[0] for row in conn.execute(
                "SELECT json_extract(after_json, '$.outcome') FROM audit_events"
                " WHERE action = 'login.failed' AND subject_id = ? ORDER BY id",
                (subject,),
            )
        ]


def account_id(database: Path, username: str) -> str:
    with closing(connect(database)) as conn:
        return str(conn.execute("SELECT id FROM accounts WHERE username = ?", (username,)).fetchone()[0])


def wrong(client: TestClient, username: str, count: int) -> list[int]:
    """Send wrong passwords from a browser holding no device cookie."""
    client.cookies.clear()
    statuses = []
    for _ in range(count):
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        response = client.post(
            "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            json={"username": username, "password": "wrong-" + token_hex(10)},
        )
        statuses.append(response.status_code)
    return statuses


def test_throttled_attempts_write_one_audit_event_per_bucket_per_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    clock = TestClock()
    account = provision(database, username=shard_name("audit-account", 0))
    absent = shard_name("audit-absent", 1)
    assert (name_group(account.username), name_group(absent)) == (0, 1)
    subject = account_id(database, account.username)
    verifications = 0

    def deny(verifier: str, password: str) -> bool:
        nonlocal verifications
        verifications += 1
        return False

    monkeypatch.setattr(store, "password_matches", deny)
    LIMIT = store.ACCOUNT_LIMIT
    with fixture_client(database, clock=clock) as client:
        assert wrong(client, account.username, LIMIT + 20) == [401] * LIMIT + [429] * 20
        assert verifications == LIMIT
        assert wrong(client, absent, LIMIT + 3) == [401] * LIMIT + [429] * 3
    assert outcomes(database, subject) == ["rejected"] * LIMIT + ["throttled"]
    with fixture_client(database, clock=clock) as client:
        assert wrong(client, account.username, 3) == [429] * 3
    assert outcomes(database, subject) == ["rejected"] * LIMIT + ["throttled"]
    assert outcomes(database, "unknown") == ["rejected"] * LIMIT + ["throttled"]
    clock.advance(store.WINDOW_SECONDS)
    with fixture_client(database, clock=clock) as client:
        assert wrong(client, account.username, LIMIT + 4) == [401] * LIMIT + [429] * 4
    assert outcomes(database, subject) == (["rejected"] * LIMIT + ["throttled"]) * 2
    assert verifications == 3 * LIMIT


def test_sign_in_survives_failures_on_every_other_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    clock = TestClock()
    attacked = [provision(database, username=shard_name("avail-account", index)) for index in range(1, 8)]
    target = provision(database, username=shard_name("avail-target", 0))
    names = [account.username for account in attacked] + [shard_name("avail-absent", 8)]
    assert [name_group(name) for name in [target.username, *names]] == list(range(9))
    real = store.password_matches
    monkeypatch.setattr(store, "password_matches", lambda h, p: p == target.password and real(h, p))
    with fixture_client(database, clock=clock) as client:
        assert [wrong(client, name, store.ACCOUNT_LIMIT) for name in names] == [[401] * store.ACCOUNT_LIMIT] * 8
        assert sign_in(client, target.username, target.password).status_code == 200
        assert [wrong(client, name, 1) for name in names] == [[429]] * 8


def test_known_browser_signs_in_while_its_account_is_locked_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    clock = TestClock()
    owner = provision(database, "editor")
    real = store.password_matches
    monkeypatch.setattr(store, "password_matches", lambda h, p: p == owner.password and real(h, p))
    LIMIT = store.ACCOUNT_LIMIT
    with fixture_client(database, clock=clock) as client:
        first = sign_in(client, owner.username, owner.password)
        assert first.status_code == 200
        device = first.cookies.get("__Host-pp-device")
        clock.advance(store.WINDOW_SECONDS)
        for _ in range(3):
            assert wrong(client, owner.username, LIMIT + 1) == [401] * LIMIT + [429]
            assert sign_in(client, owner.username, owner.password).status_code == 429
            response = sign_in(client, owner.username, owner.password, device)
            assert response.status_code == 200
            device = response.cookies.get("__Host-pp-device")
            clock.advance(store.WINDOW_SECONDS)
        # The known bucket holds five attempts of its own.
        client.cookies.clear()
        statuses = []
        for _ in range(LIMIT):
            csrf = client.get("/auth/bootstrap").json()["csrf_token"]
            client.cookies.set("__Host-pp-device", device, domain=client.base_url.host, path="/")
            statuses.append(client.post(
                "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
                json={"username": owner.username, "password": "wrong-" + token_hex(10)},
            ).status_code)
        assert statuses == [401] * LIMIT
        assert sign_in(client, owner.username, owner.password, device).status_code == 429


def set_cookie_attributes(response: httpx.Response, name: str) -> set[str]:
    for header in response.headers.get_list("set-cookie"):
        if header.startswith(f"{name}="):
            return {part.strip() for part in header.split(";")[1:]}
    return set()


def test_device_cookie_is_bound_to_account_credential_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    clock = TestClock()
    account = provision(database, "editor")
    other = provision(database, "editor")
    with fixture_client(database, clock=clock) as client:
        response = sign_in(client, account.username, account.password)
        assert response.status_code == 200
        attributes = {item.lower() for item in set_cookie_attributes(response, "__Host-pp-device")}
        assert {"secure", "httponly", "samesite=strict", "path=/", "max-age=7776000"} <= attributes
        assert not any(item.startswith("domain") for item in attributes)
        cookie = response.cookies["__Host-pp-device"]
        expires, mac = cookie.split(".")
        with closing(connect(database)) as conn:
            stored = repr([
                tuple(row) for (table,) in conn.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
                for row in conn.execute(f'SELECT * FROM "{table}"')
            ])
        assert mac not in stored and cookie not in stored

        def lane(who: Account, value: str | None) -> str:
            clock.advance(store.WINDOW_SECONDS)
            return cookie_lane(client, database, clock(), who, value)

        assert lane(account, cookie) == "known"
        assert lane(account, None) == "ordinary"
        assert lane(account, f"{expires}.{'0' * 64}") == "ordinary"
        assert lane(account, f"{int(expires) + 1}.{mac}") == "ordinary"
        assert lane(other, cookie) == "ordinary"
        # Kept at sign-out.
        session = sign_in(client, account.username, account.password, cookie)
        csrf = {"Origin": ORIGIN, "X-CSRF-Token": session.json()["csrf_token"]}
        assert client.post("/auth/logout", headers=csrf).status_code == 204
        assert client.cookies.get("__Host-pp-device") == session.cookies["__Host-pp-device"]
        cookie = session.cookies["__Host-pp-device"]
        expiry = int(cookie.split(".")[0])
        clock.now = datetime.fromtimestamp(expiry - 1, UTC)
        assert cookie_lane(client, database, clock(), account, cookie) == "known"
        clock.now = datetime.fromtimestamp(expiry, UTC)
        assert cookie_lane(client, database, clock(), account, cookie) == "ordinary"
        clock.advance(store.WINDOW_SECONDS)
        cookie = sign_in(client, account.username, account.password).cookies["__Host-pp-device"]
        reset = Account(account.username, token_hex(24))
        store.change_account(database, reset.username, "reset", "fixture-operator", clock(), password=reset.password)
        assert cookie_lane(client, database, clock(), reset, cookie) == "ordinary"

    # A disabled account has no known bucket: its cookie spends the ordinary one.
    with fixture_client(database, clock=clock) as client:
        clock.advance(store.WINDOW_SECONDS)
        cookie = sign_in(client, other.username, other.password).cookies["__Host-pp-device"]
        assert cli(database, "accounts", "disable", other.username, "--operator", "fixture-operator").returncode == 0
        clock.advance(store.WINDOW_SECONDS)
        assert wrong(client, other.username, store.ACCOUNT_LIMIT) == [401] * store.ACCOUNT_LIMIT
        assert sign_in(client, other.username, other.password, cookie).status_code == 429

    with closing(connect(database)) as conn:
        conn.execute("DELETE FROM auth_restore_state")
    with fixture_client(database, clock=clock) as client:
        clock.advance(store.WINDOW_SECONDS)
        third = provision(database)
        assert sign_in(client, third.username, third.password).json() == {"detail": "Sign-in is unavailable"}


def generation_of(database: Path) -> str | None:
    with closing(connect(database)) as conn:
        if conn.execute("SELECT 1 FROM sqlite_schema WHERE name = 'auth_restore_state'").fetchone() is None:
            return None
        row = conn.execute("SELECT generation FROM auth_restore_state").fetchone()
        return None if row is None else str(row[0])


def test_known_browser_survives_restart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform != "linux":
        monkeypatch.setattr(recovery, "require_local_directory", lambda _descriptor: None)
    clock = TestClock()
    volumes = {name: tmp_path / name for name in ("migrated", "restored", "backups")}
    for folder in volumes.values():
        folder.mkdir(mode=0o700)
    migrated = volumes["migrated"] / "inventory.db"
    fixture_initialize(migrated, "dual")
    account = provision(migrated, "editor")
    site = fixture_open(migrated, "dual").settings.site_id
    artifact = recovery.backup(migrated, volumes["backups"], site, "demo:dual")
    restored = volumes["restored"] / "inventory.db"
    recovery.restore(restored, artifact, site, "demo:dual", "fixture-operator", clock())

    results: dict[str, dict[str, object]] = {}
    for name, database in (("migrated", migrated), ("restored", restored)):
        with fixture_client(database, clock=clock) as client:
            clock.advance(store.WINDOW_SECONDS)
            device = sign_in(client, account.username, account.password).cookies.get(DEVICE_COOKIE_NAME)
        before = generation_of(database)
        with fixture_client(database, clock=clock) as client:
            clock.advance(store.WINDOW_SECONDS)
            after = generation_of(database)
            print(name, "generation", before, after)
            results[name] = {
                "generation_kept_after_reopen": before is not None and after == before,
                "reopen_cookie_lane": cookie_lane(client, database, clock(), account, device),
                "cookieless_lane": cookie_lane(client, database, clock(), account, None),
            }
    expected = {"generation_kept_after_reopen": True, "reopen_cookie_lane": "known", "cookieless_lane": "ordinary"}
    assert results == {"migrated": expected, "restored": expected}


@pytest.mark.parametrize("action", ["disable", "role", "reset", "expiry"])
def test_sessions_revoke_or_expire(tmp_path: Path, action: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    provision(database, "editor")
    clock = TestClock()
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        login(client, account)
        query = "SELECT id, username, epoch FROM accounts WHERE username = ?"
        original = tuple(conn.execute(query, (account.username,)).fetchone())
        assert client.get("/api/v1/networking").status_code == 200
        if action == "expiry":
            clock.advance(store.SESSION_SECONDS)
        else:
            extra = ["--role", "viewer"] if action == "role" else []
            replacement = token_hex(24) if action == "reset" else None
            result = cli(database, "accounts", action, account.username, "--operator", "host-test", *extra, password=replacement)
            assert result.returncode == 0, result.stderr
            assert tuple(conn.execute(query, (account.username,)).fetchone()) == (
                *original[:2], original[2] + 1,
            )
            assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        assert client.get("/api/v1/networking").status_code == 401
        assert client.get("/auth/session").status_code == 401


def test_reset_between_verification_and_session_publication(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    verified, finish = Event(), Event()
    original = store.password_matches

    def pause_after_verification(verifier: str, value: str) -> bool:
        passed = original(verifier, value)
        assert passed
        verified.set()
        assert finish.wait(20)
        return passed

    monkeypatch.setattr(store, "password_matches", pause_after_verification)
    with fixture_client(database) as client, ThreadPoolExecutor() as pool:
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        future = pool.submit(
            client.post, "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            json={"username": account.username, "password": account.password},
        )
        try:
            assert verified.wait(20)
            result = cli(database, "accounts", "reset", account.username, "--operator", "host-test", password=token_hex(24))
            assert result.returncode == 0, result.stderr
        finally:
            finish.set()
        response = future.result(timeout=20)
        assert response.status_code == 401
        assert SESSION_COOKIE not in client.cookies
    with closing(connect(database)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        assert [row[0] for row in conn.execute("SELECT action FROM audit_events ORDER BY id")] == [
            "account.create", "account.reset", "login.failed",
        ]


def any_host_app(database: Path, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.delenv("PORTSNPLUGS_ORIGIN", raising=False)
    return create_app(database=database, fixture="dual", schedule=False)


def test_unset_origin_accepts_any_host_and_requires_matching_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = seeded(tmp_path)
    account = provision(database)
    app = any_host_app(database, monkeypatch)
    # Plain HTTP binds only to loopback hosts, as a configured origin does.
    with TestClient(app, base_url="http://a.test:8080") as client:
        assert client.get("/readyz").status_code == 400
    with TestClient(app, base_url="http://portsnplugs.localhost:8080") as client:
        assert client.get("/readyz").status_code == 200
    for origin in ("https://a.test:8443", "https://192.0.2.7:8443"):
        with TestClient(app, base_url=origin) as client:
            assert client.get("/readyz").status_code == 200
            assert client.get("/auth/session").status_code == 401
            login(client, account)
            assert client.get("/api/v1/nodes").status_code == 200
            for other in ("https://b.test:8443", origin.replace(":8443", ":9443"), origin.replace("https:", "http:")):
                bootstrap = client.get("/auth/bootstrap").json()["csrf_token"]
                response = client.post(
                    "/auth/login", headers={"Origin": other, "X-CSRF-Token": bootstrap},
                    json={"username": account.username, "password": account.password},
                )
                assert (response.status_code, response.json()) == (403, {"detail": "Invalid Origin"}), other
            for host in ("a b", "x:0", "name@x", "bad_host", "A.TEST", "a.test:443", "a.test/x"):
                response = client.get("/readyz", headers={"Host": host})
                assert (response.status_code, response.json()) == (400, {"detail": "Invalid Host"}), host


def test_unset_origin_mutation_binds_to_connected_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    with TestClient(any_host_app(database, monkeypatch), base_url="https://a.test:8443") as client:
        security = login(client, account)
        assert security["Origin"] == "https://a.test:8443"
        headers = write_headers(client, security)
        revision = int(headers["If-Match"].strip('"').removeprefix("inventory-"))
        created = client.post(INVENTORY + "/assets", headers=headers, json={"kind": "ups", "name": "first"})
        assert created.status_code == 201, created.text
        assert created.headers["etag"] == f'"inventory-{revision + 1}"'
        crossed = client.post(
            INVENTORY + "/assets", headers={**headers, "Origin": "https://b.test:8443", "If-Match": created.headers["etag"]},
            json={"kind": "ups", "name": "second"},
        )
        assert crossed.status_code == 403
        assert crossed.json() == {"detail": "Invalid Origin"}
        inventory = client.get(INVENTORY)
        assert inventory.json()["revision"] == revision + 1
    with closing(connect(database)) as conn:
        names = {row[0] for row in conn.execute("SELECT name FROM assets")}
    assert "first" in names and "second" not in names


def test_set_origin_refuses_other_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    account = provision(database)
    monkeypatch.setenv("PORTSNPLUGS_ORIGIN", ORIGIN)
    app = create_app(database=database, fixture="dual", schedule=False)
    with TestClient(app, base_url="https://a.test:8443") as client:
        response = client.get("/readyz")
        assert (response.status_code, response.json()) == (400, {"detail": "Invalid Host"})
        refused = client.post(
            "/auth/login", headers={"Origin": "https://a.test:8443"},
            json={"username": account.username, "password": account.password},
        )
        assert (refused.status_code, refused.json()) == (400, {"detail": "Invalid Host"})
        assert client.get("/readyz", headers={"Host": "a.test:8443", "Origin": ORIGIN}).status_code == 400
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/readyz").status_code == 200
        login(client, account)
        assert client.get("/api/v1/nodes").status_code == 200


PARITY_GROUPS = {
    "spent-absent-12": 10, "other-absent-36": 11, "é-absent-25": 12, "active-8": 13,
    "disabled-25": 14, "pending-51": 15, "previous-session-63": 16,
}


def post_login(client: TestClient, username: str, password: str) -> httpx.Response:
    csrf = client.get("/auth/bootstrap").json()["csrf_token"]
    response: httpx.Response = client.post(
        "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        json={"username": username, "password": password},
    )
    return response


def test_spent_absent_group_preserves_other_absent_allowance(tmp_path: Path) -> None:
    spent, other = "spent-absent-12", "other-absent-36"
    assert (name_group(spent), name_group(other)) == (10, 11)
    database = fresh_site(tmp_path)
    provision(database, username="active-8")
    with fixture_client(database, clock=TestClock()) as client:
        assert wrong(client, spent, store.ACCOUNT_LIMIT + 1) == [401] * store.ACCOUNT_LIMIT + [429]
        response = sign_in(client, other, "wrong-" + token_hex(10))
        assert response.status_code == 401
        assert envelope(response)[1] == NOT_SIGNED_IN


def test_login_failure_response_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert {name: name_group(name) for name in PARITY_GROUPS} == PARITY_GROUPS
    database = fresh_site(tmp_path)
    clock = TestClock()
    accounts = {
        name: provision(database, username=name)
        for name in ("active-8", "disabled-25", "pending-51", "previous-session-63")
    }
    store.change_account(database, "disabled-25", "disable", "fixture-operator", clock())
    set_account(database, "pending-51", "recovery_pending = 1")
    pending_verifier = stored_verifier(database, "pending-51")
    wrong_password = "wrong-" + token_hex(10)
    compared = {
        "other-absent-36": wrong_password, "é-absent-25": wrong_password, "active-8": wrong_password,
        "disabled-25": accounts["disabled-25"].password, "pending-51": accounts["pending-51"].password,
    }
    checks = NativeChecks(monkeypatch)
    verified: dict[str, list[str]] = {}

    def each_name(client: TestClient) -> dict[str, object]:
        replies: dict[str, object] = {}
        for name, password in compared.items():
            start = len(checks.calls)
            replies[name] = (*envelope(sign_in(client, name, password)), len(checks.calls) - start)
            verified[name] = [verifier for verifier, _ in checks.calls[start:]]
        return replies

    def alike(replies: dict[str, object], status: int, body: bytes, work: int) -> None:
        first = replies["other-absent-36"]
        assert isinstance(first, tuple)
        assert first[0] == status, f"other-absent-36 received {first[0]}"
        assert (first[1], first[3]) == (body, work)
        assert replies == dict.fromkeys(compared, first)

    with fixture_client(database, clock=clock) as client:
        assert wrong(client, "spent-absent-12", store.ACCOUNT_LIMIT + 1) == [401] * store.ACCOUNT_LIMIT + [429]
        admitted = each_name(client)
        alike(admitted, 401, NOT_SIGNED_IN, 1)
        assert verified["pending-51"] == verified["other-absent-36"] != [pending_verifier]
        for name, password in compared.items():
            assert [sign_in(client, name, password).status_code for _ in range(4)] == [401] * 4
        refused = each_name(client)
        alike(refused, 429, THROTTLED, 0)
        assert each_name(client) == refused

        owner = accounts["previous-session-63"]
        assert sign_in(client, owner.username, owner.password).status_code == 200
        session, token = client.get("/auth/session").json(), client.cookies.get(SESSION_COOKIE)
        for name, status, body in (
            (owner.username, 401, NOT_SIGNED_IN), ("other-absent-36", 429, THROTTLED),
        ):
            assert envelope(post_login(client, name, wrong_password))[:2] == (status, body)
            assert client.get("/auth/session").json() == session
            assert client.cookies.get(SESSION_COOKIE) == token

        clock.advance(store.WINDOW_SECONDS)
        assert each_name(client) == admitted
    with closing(connect(database)) as conn:
        assert [row[0] for row in conn.execute("SELECT account_id FROM sessions")] == [
            account_id(database, owner.username),
        ]


def trace(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, object]]:
    events: list[tuple[str, object]] = []
    reserve = store.reserve_attempt
    codec, mac, native = store.canonical_base64, store.device_mac, verify_secret

    def reserve_spy(conn: Connection, bucket: str, now: datetime) -> Any:
        events.append(("reserve", bucket))
        return reserve(conn, bucket, now)

    class ProfileSpy(PasswordHasher):
        def check_needs_rehash(self, hash: str | bytes) -> bool:
            events.append(("profile", hash))
            return super().check_needs_rehash(hash)

    def codec_spy(field: str) -> bool:
        events.append(("codec", field))
        return codec(field)

    def mac_spy(verifier: str, generation: str, expires: int) -> str:
        events.append(("mac", verifier))
        return mac(verifier, generation, expires)

    def native_spy(hash_value: bytes, secret: bytes, kind: Type) -> Any:
        events.append(("native", hash_value.decode("ascii")))
        return native(hash_value, secret, kind)

    monkeypatch.setattr(store, "reserve_attempt", reserve_spy)
    monkeypatch.setattr(store, "_HASHER", ProfileSpy(
        time_cost=PINNED.time_cost, memory_cost=PINNED.memory_cost, parallelism=PINNED.parallelism,
        hash_len=PINNED.hash_len, salt_len=PINNED.salt_len, type=PINNED.type,
    ))
    monkeypatch.setattr(store, "canonical_base64", codec_spy)
    monkeypatch.setattr(store, "device_mac", mac_spy)
    monkeypatch.setattr(argon2_hasher, "verify_secret", native_spy)
    return events


def work_legacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: str) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    account = provision(database)
    absent = "absent-" + token_hex(6)
    bucket = account_id(database, account.username) if legacy == "account" else "unknown"
    seed_attempts(database, [(bucket, second_of(clock), store.ACCOUNT_LIMIT)])
    order = (account.username, absent) if legacy == "account" else (absent, account.username)
    checks = NativeChecks(monkeypatch)
    with fixture_client(database, clock=clock) as client:
        statuses = [wrong(client, name, 1)[0] for name in order]
    assert (statuses, [result for _, result in checks.calls]) == ([401, 401], ["VerifyMismatchError"] * 2)


def work_verifiers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path / "current")
    clock = TestClock()
    names = ("active", "disabled", "pending", "malformed", "salt", "tag", "off-profile")
    accounts = {name: provision(database, username=f"work-{name}") for name in names}
    store.change_account(database, "work-disabled", "disable", "fixture-operator", clock())
    set_account(database, "work-pending", "recovery_pending = 1")
    set_account(database, "work-malformed", "credential_hash = ?", "not-an-argon2-verifier")
    for field in ("salt", "tag"):
        set_account(database, f"work-{field}", "credential_hash = ?", corrupt(stored_verifier(database, f"work-{field}"), field))
    off_profile = PasswordHasher(time_cost=2, memory_cost=65_536, parallelism=1, hash_len=32, salt_len=16)
    set_account(database, "work-off-profile", "credential_hash = ?", off_profile.hash(accounts["off-profile"].password))
    stored = {name: stored_verifier(database, f"work-{name}") for name in names}
    historical = materialize("v2-session", tmp_path)
    old_username, old_password, _, _ = provision_v2(historical, "v2-session")
    password = "wrong-" + "p" * 24
    checks = NativeChecks(monkeypatch)
    observed: dict[str, tuple[int, list[tuple[str, str]]]] = {}
    with fixture_client(database, clock=clock) as client:
        for name in (*names, "absent"):
            start = len(checks.calls)
            observed[name] = (sign_in(client, f"work-{name}", password).status_code, checks.calls[start:])
    with fixture_client(historical, clock=clock) as client:
        start = len(checks.calls)
        observed["historical"] = (sign_in(client, old_username, password).status_code, checks.calls[start:])
        stored["historical"] = stored_verifier(historical, old_username)
        start = len(checks.calls)
        assert sign_in(client, old_username, old_password).status_code == 200
        assert checks.calls[start:] == [(stored["historical"], "match")]

    assert {name: (status, len(calls)) for name, (status, calls) in observed.items()} == dict.fromkeys(observed, (401, 1))
    checked = {name: calls[0] for name, (_, calls) in observed.items()}
    assert {name: result for name, (_, result) in checked.items()} == dict.fromkeys(checked, "VerifyMismatchError")
    assert {name: extract_parameters(verifier) for name, (verifier, _) in checked.items()} == dict.fromkeys(checked, PINNED)
    dummy = checked["absent"][0]
    assert {name: verifier == stored.get(name) for name, (verifier, _) in checked.items()} == {
        name: name in {"active", "historical"} for name in checked
    }
    assert {name for name, (verifier, _) in checked.items() if verifier == dummy} == {
        "absent", "disabled", "pending", "malformed", "salt", "tag", "off-profile",
    }


def work_slots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    names = [provision(database).username for _ in range(3)]
    state = threading.Condition()
    entered: list[str] = []
    blocked: list[str] = []
    release = Event()
    native = verify_secret

    def held(hash_value: bytes, secret: bytes, kind: Type) -> Any:
        with state:
            entered.append(hash_value.decode("ascii"))
            state.notify_all()
        assert release.wait(30)
        return native(hash_value, secret, kind)

    class Slots(threading.BoundedSemaphore):
        def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
            if super().acquire(blocking=False):
                return True
            with state:
                blocked.append(threading.current_thread().name)
                state.notify_all()
            return super().acquire(blocking, timeout)

        def __enter__(self, blocking: bool = True, timeout: float | None = None) -> bool:
            return self.acquire(blocking, timeout)

    monkeypatch.setattr(store, "BoundedSemaphore", Slots)
    monkeypatch.setattr(argon2_hasher, "verify_secret", held)
    with fixture_client(database) as client, ThreadPoolExecutor(3) as pool:

        def attempt(name: str) -> int:
            return wrong(TestClient(client.app, base_url=ORIGIN), name, 1)[0]

        futures = [pool.submit(attempt, name) for name in names]
        try:
            with state:
                assert state.wait_for(lambda: len(entered) == 3 or (len(entered) == 2 and bool(blocked)), timeout=30)
                observed = (len(entered), len(blocked))
        finally:
            release.set()
        assert observed == (2, 1)
        assert [future.result(timeout=30) for future in futures] == [401] * 3
    assert len(entered) == 3


GENERATION_NAMES = {
    20: ("gen-active-20-3", "gen-absent-20-61", "gen-disabled-20-1", "gen-pending-20-71"),
    21: ("gen-active-21-59", "gen-absent-21-39", "gen-disabled-21-26", "gen-pending-21-5"),
    22: ("gen-active-22-43", "gen-absent-22-122", "gen-disabled-22-39", "gen-pending-22-123"),
}


def work_missing_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert {name: name_group(name) for names in GENERATION_NAMES.values() for name in names} == {
        name: group for group, names in GENERATION_NAMES.items() for name in names
    }
    database = fresh_site(tmp_path)
    clock = TestClock()
    for active, _, disabled, pending in GENERATION_NAMES.values():
        for name in (active, disabled, pending):
            provision(database, username=name)
        store.change_account(database, disabled, "disable", "fixture-operator", clock())
        set_account(database, pending, "recovery_pending = 1")
    now = second_of(clock)
    seed_attempts(database, [("name:21", now, 5), ("name:22", now, 6)])
    with closing(connect(database)) as conn:
        saved = tuple(conn.execute("SELECT * FROM auth_restore_state").fetchone())
        conn.execute("DELETE FROM auth_restore_state")
    before = attempt_state(database)
    cookies = {
        "none": None, "malformed": "not-a-device-cookie", "expired": f"{now}.{'0' * 64}",
        "in-date": f"{now + 3600}.{'0' * 64}",
    }
    checks = NativeChecks(monkeypatch)
    with fixture_client(database, clock=clock) as client:
        replies = {
            (name, kind): envelope(sign_in(client, name, "wrong-" + token_hex(10), cookie))
            for names in GENERATION_NAMES.values() for name in names for kind, cookie in cookies.items()
        }
    first = replies[("gen-active-20-3", "none")]
    assert first[:2] == (503, UNAVAILABLE)
    assert replies == dict.fromkeys(replies, first)
    assert checks.calls == []
    assert attempt_state(database) == before
    with closing(connect(database)) as conn:
        conn.execute(f"INSERT INTO auth_restore_state VALUES ({', '.join('?' * len(saved))})", saved)
    with fixture_client(database, clock=clock) as client:
        statuses = {group: [wrong(client, name, 1)[0] for name in names] for group, names in GENERATION_NAMES.items()}
    assert statuses == {20: [401] * 4, 21: [429] * 4, 22: [429] * 4}
    assert len(checks.calls) == 4


def work_fast_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    account = provision(database)
    verifier = stored_verifier(database, account.username)
    absent = "absent-" + token_hex(6)
    now = second_of(clock)
    cookies = {"none": None, "malformed": "not-a-device-cookie", "expired": f"{now}.{'0' * 64}"}
    events = trace(monkeypatch)
    observed: dict[tuple[str, int, str], tuple[int, list[tuple[str, object]]]] = {}
    expected: dict[tuple[str, int, str], tuple[int, list[tuple[str, object]]]] = {}
    with fixture_client(database, clock=clock) as client:
        for name in (account.username, absent):
            for count in (store.ACCOUNT_LIMIT, store.ACCOUNT_LIMIT + 1):
                for kind, cookie in cookies.items():
                    seed_attempts(database, [(name_bucket(name), now, count)])
                    events.clear()
                    observed[(name, count, kind)] = (sign_in(client, name, "wrong-" + token_hex(10), cookie).status_code, [*events])
                    expected[(name, count, kind)] = (429, [("reserve", name_bucket(name))])
        assert observed == expected
        dummy: object = None
        for name in (account.username, absent):
            with closing(connect(database)) as conn:
                conn.execute("DELETE FROM login_attempts WHERE bucket = ?", (name_bucket(name),))
            events.clear()
            status = sign_in(client, name, "wrong-" + token_hex(10)).status_code
            assert (status, [kind for kind, _ in events]) == (401, ["reserve", "profile", "codec", "codec", "native"])
            dummy = events[-1][1]
        assert dummy != verifier


def work_cookie_trace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    usable, salt, tag = (provision(database).username for _ in range(3))
    absent = "absent-" + token_hex(6)
    for name, field in ((salt, "salt"), (tag, "tag")):
        set_account(database, name, "credential_hash = ?", corrupt(stored_verifier(database, name), field))
    stored = {name: stored_verifier(database, name) for name in (usable, salt, tag)}
    now = second_of(clock)
    cookie = f"{now + 3600}.{'0' * 64}"
    events = trace(monkeypatch)
    replies: dict[tuple[str, int], tuple[int, bytes, list[tuple[str, str]]]] = {}
    traces: dict[tuple[str, int], list[tuple[str, object]]] = {}
    with fixture_client(database, clock=clock) as client:
        for count in (store.ACCOUNT_LIMIT, store.ACCOUNT_LIMIT + 1):
            for name in (usable, absent, salt, tag):
                seed_attempts(database, [(name_bucket(name), now, count)])
                events.clear()
                replies[(name, count)] = envelope(sign_in(client, name, "wrong-" + token_hex(10), cookie))
                traces[(name, count)] = [*events]
    first = replies[(usable, store.ACCOUNT_LIMIT)]
    assert first[:2] == (429, THROTTLED)
    assert replies == dict.fromkeys(replies, first)
    dummy = traces[(absent, store.ACCOUNT_LIMIT)][3][1]
    assert dummy not in stored.values()
    for (name, _), events_seen in traces.items():
        checked = stored.get(name, dummy)
        _, field_salt, field_tag = str(checked).rsplit("$", 2)
        mac_input = stored[usable] if name == usable else dummy
        assert events_seen == [
            ("profile", checked), ("codec", field_salt), ("codec", field_tag), ("mac", mac_input),
            ("reserve", name_bucket(name)),
        ], name


WORK: dict[str, Callable[[Path, pytest.MonkeyPatch], None]] = {
    "legacy-account": lambda path, patch: work_legacy(path, patch, "account"),
    "legacy-unknown": lambda path, patch: work_legacy(path, patch, "unknown"),
    "verifiers": work_verifiers,
    "slots": work_slots,
    "missing-generation": work_missing_generation,
    "fast-refusal": work_fast_refusal,
    "cookie-trace": work_cookie_trace,
}


@pytest.mark.usefixtures("full_password_cost")
@pytest.mark.parametrize("scenario", list(WORK))
def test_login_failure_verifier_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str) -> None:
    WORK[scenario](tmp_path, monkeypatch)


@pytest.mark.usefixtures("full_password_cost")
def test_login_ineligible_device_uses_ordinary_lane(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    names = ("unusable", "disabled", "pending", "malformed", "off-profile")
    for name in names:
        provision(database, username=f"lane-{name}")
    set_account(database, "lane-unusable", "credential_hash = ?", corrupt(stored_verifier(database, "lane-unusable"), "salt"))
    store.change_account(database, "lane-disabled", "disable", "fixture-operator", clock())
    set_account(database, "lane-pending", "recovery_pending = 1")
    set_account(database, "lane-malformed", "credential_hash = ?", "not-an-argon2-verifier")
    off_profile = PasswordHasher(time_cost=2, memory_cost=65_536, parallelism=1, hash_len=32, salt_len=16)
    set_account(database, "lane-off-profile", "credential_hash = ?", off_profile.hash(token_hex(12)))
    cookie = f"{second_of(clock) + 3600}.{'0' * 64}"
    reserved: list[str] = []
    reserve = store.reserve_attempt

    def record(conn: Connection, bucket: str, now: datetime) -> Any:
        reserved.append(bucket)
        return reserve(conn, bucket, now)

    with monkeypatch.context() as forced:
        forced.setattr(store, "reserve_attempt", record)
        forced.setattr(store, "device_matches", lambda *_: True)
        forced.setattr(store, "password_matches", lambda *_: True)
        with fixture_client(database, clock=clock) as client:
            for name in (*(f"lane-{name}" for name in names), "lane-absent"):
                response = sign_in(client, name, "forced-" + token_hex(10), cookie)
                assert reserved[-1] == name_bucket(name), f"{name} reserved {reserved[-1]}"
                assert (response.status_code, response.headers.get_list("set-cookie")) == (401, []), name
    with closing(connect(database)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0

    owner = provision(database, "editor")
    monkeypatch.setattr(store, "reserve_attempt", record)
    with fixture_client(database, clock=clock) as client:
        device = sign_in(client, owner.username, owner.password).cookies.get(DEVICE_COOKIE_NAME)
        assert device is not None
        assert sign_in(client, owner.username, "wrong-" + token_hex(10), device).status_code == 401
        assert reserved[-1] == f"known:{account_id(database, owner.username)}"


@pytest.mark.parametrize("change", ["verifier", "recovery", "unchanged"])
def test_login_rechecks_verifier_and_recovery_before_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    database = fresh_site(tmp_path)
    account = provision(database, "editor")
    verified, finish = Event(), Event()
    original = store.password_matches

    def pause_after_verification(verifier: str, value: str) -> bool:
        passed = original(verifier, value)
        assert passed
        verified.set()
        assert finish.wait(20)
        return passed

    monkeypatch.setattr(store, "password_matches", pause_after_verification)
    query = "SELECT id, epoch FROM accounts WHERE username = ?"
    with fixture_client(database) as client, ThreadPoolExecutor() as pool:
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        future = pool.submit(
            client.post, "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            json={"username": account.username, "password": account.password},
        )
        try:
            assert verified.wait(20)
            with closing(connect(database)) as conn:
                before = tuple(conn.execute(query, (account.username,)).fetchone())
            if change == "verifier":
                set_account(database, account.username, "credential_hash = ?", store.hash_password(token_hex(24)))
            elif change == "recovery":
                set_account(database, account.username, "recovery_pending = 1")
            with closing(connect(database)) as conn:
                assert tuple(conn.execute(query, (account.username,)).fetchone()) == before
        finally:
            finish.set()
        response = future.result(timeout=20)
    cookies = [header.split("=", 1)[0] for header in response.headers.get_list("set-cookie")]
    with closing(connect(database)) as conn:
        sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    if change == "unchanged":
        assert (response.status_code, sessions) == (200, 1)
        assert {SESSION_COOKIE, DEVICE_COOKIE_NAME} <= set(cookies)
    else:
        assert (response.status_code, sessions) == (401, 0)
        assert not {SESSION_COOKIE, DEVICE_COOKIE_NAME} & set(cookies)


def setup_account(database: Path, username: str, clock: TestClock) -> Account:
    from hub.tests.test_setup import Announcements, submit
    from hub.tests.test_setup import bootstrap as setup_bootstrap

    announced = Announcements()
    password = token_hex(24)
    app = create_app(database=database, fixture="dual", origin=ORIGIN, clock=clock, schedule=False, announce=announced)
    with TestClient(app, base_url=ORIGIN) as client:
        response = submit(client, setup_bootstrap(client), announced.code(0), username, password=password)
        assert response.status_code == 204, response.text
    return Account(username, password)


def restored_copy(database: Path, monkeypatch: pytest.MonkeyPatch, clock: TestClock) -> Path:
    if sys.platform != "linux":
        monkeypatch.setattr(recovery, "require_local_directory", lambda _descriptor: None)
    backups, restored = database.parent.parent / "backups", database.parent.parent / "restored"
    for folder in (backups, restored):
        folder.mkdir(mode=0o700)
    site = fixture_open(database, "dual").settings.site_id
    artifact = recovery.backup(database, backups, site, "demo:dual")
    recovery.restore(restored / database.name, artifact, site, "demo:dual", "fixture-operator", clock())
    return restored / database.name


GROUP_ZERO_ACCOUNT = "same-group-account-129"


@pytest.mark.parametrize(
    ("source", "initial_count"),
    [
        pytest.param("provisioned", None, id="provisioned"),
        pytest.param("setup", None, id="setup"),
        pytest.param("restored", None, id="restored"),
        pytest.param("setup", 4, id="setup-last-check"),
        pytest.param("setup", 5, id="setup-spent"),
    ],
)
def test_fresh_sign_in_succeeds_with_own_group_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, initial_count: int | None,
) -> None:
    assert name_group(GROUP_ZERO_ACCOUNT) == 0
    clock = TestClock()
    database = fresh_site(tmp_path / "volume")
    if source == "setup":
        account = setup_account(database, GROUP_ZERO_ACCOUNT, clock)
    else:
        account = provision(database, "editor", username=GROUP_ZERO_ACCOUNT)
    if source == "restored":
        database = restored_copy(database, monkeypatch, clock)
    now = second_of(clock)
    expected = {f"name:{index}": (now, store.ACCOUNT_LIMIT + 1) for index in range(1, NAME_GROUPS)}
    if initial_count is not None:
        expected["name:0"] = (now, initial_count)
    seed_attempts(database, [(bucket, start, count) for bucket, (start, count) in expected.items()])
    with closing(connect(database)) as conn:
        persisted = {row[0]: tuple(row[1:]) for row in conn.execute("SELECT * FROM login_attempts")}
        if initial_count is not None:
            assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    assert persisted == expected
    verifier = stored_verifier(database, account.username)
    checks = NativeChecks(monkeypatch)
    with fixture_client(database, clock=clock) as client:
        if initial_count is not None:
            response = sign_in(client, account.username, account.password)
            with closing(connect(database)) as conn:
                count = effective_count(conn, "name:0", clock())
                sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            if initial_count == 4:
                assert response.status_code == 200
                assert checks.calls == [(verifier, "match")]
                assert (count, sessions) == (5, 1)
            else:
                assert envelope(response)[:2] == (429, THROTTLED)
                assert checks.calls == []
                assert (count, sessions) == (6, 0)
            return
        assert sign_in(client, account.username, account.password).status_code == 200
        assert len(checks.calls) == 1
        seed_attempts(database, [("name:0", now, store.ACCOUNT_LIMIT + 1)])
        assert envelope(sign_in(client, account.username, account.password))[:2] == (429, THROTTLED)
        assert len(checks.calls) == 1


BLIND_NAMES = {0: ("same-group-absent-28", GROUP_ZERO_ACCOUNT), 7: ("same-group-absent-16", "same-group-account-15")}


@pytest.mark.parametrize("group", [0, 7, None], ids=["group-0", "group-7", "every-group"])
def test_blind_names_cannot_block_fresh_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, group: int | None,
) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    if group is not None:
        absent, target = BLIND_NAMES[group]
        assert (name_group(absent), name_group(target)) == (group, group)
        account = provision(database, username=target)
        checks = NativeChecks(monkeypatch)
        with fixture_client(database, clock=clock) as client:
            assert wrong(client, absent, store.ACCOUNT_LIMIT) == [401] * store.ACCOUNT_LIMIT
            assert len(checks.calls) == store.ACCOUNT_LIMIT
            response = sign_in(client, target, account.password)
            assert response.status_code == 429, f"{target} received {response.status_code}"
            assert envelope(response)[:2] == (429, THROTTLED)
            assert len(checks.calls) == store.ACCOUNT_LIMIT
        return

    account = provision(database, username=GROUP_ZERO_ACCOUNT)
    with fixture_client(database, clock=clock) as client:
        device = sign_in(client, account.username, account.password).cookies.get(DEVICE_COOKIE_NAME)
    assert device is not None
    clock.advance(store.WINDOW_SECONDS)
    seed_attempts(database, [(f"name:{index}", second_of(clock), store.ACCOUNT_LIMIT) for index in range(NAME_GROUPS)])
    checks = NativeChecks(monkeypatch)
    with fixture_client(database, clock=clock) as client:
        response = sign_in(client, account.username, account.password)
        assert response.status_code == 429, f"fresh browser received {response.status_code}"
        assert checks.calls == []
        assert sign_in(client, account.username, account.password, device).status_code == 200
        assert len(checks.calls) == 1


def ordinary_keys(database: Path) -> list[tuple[str, int]]:
    with closing(connect(database)) as conn:
        return [
            (row[0], row[1])
            for row in conn.execute("SELECT bucket, count FROM login_attempts WHERE substr(bucket, 1, 5) = 'name:'")
        ]


def test_ordinary_shard_rows_stay_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    provision(database, "editor", username=shard_name("bound-editor", 0))
    now = second_of(clock)
    seed_attempts(database, [
        ("known:control", now, 3), ("password-change:control", now, store.ACCOUNT_LIMIT + 1),
        ("unknown", now, 2), ("legacy-account", now, store.ACCOUNT_LIMIT),
    ])

    def outside() -> list[tuple[object, ...]]:
        with closing(connect(database)) as conn:
            return [tuple(row) for row in conn.execute(
                "SELECT * FROM login_attempts WHERE substr(bucket, 1, 5) != 'name:' ORDER BY bucket",
            )]

    protected = outside()
    verifications = 0

    def deny(verifier: str, password: str) -> bool:
        nonlocal verifications
        verifications += 1
        return False

    monkeypatch.setattr(store, "password_matches", deny)
    LIMIT = store.ACCOUNT_LIMIT
    for window in range(3):
        start = (verifications, len(attempt_state(database)[1]))
        with fixture_client(database, clock=clock) as client:
            for index in range(NAME_GROUPS):
                name = shard_name(f"bound-{window}", index)
                assert wrong(client, name, LIMIT + 1) == [401] * LIMIT + [429], name
        assert (verifications - start[0], len(attempt_state(database)[1]) - start[1]) == (
            LIMIT * NAME_GROUPS, (LIMIT + 1) * NAME_GROUPS,
        )
        keys = ordinary_keys(database)
        groups = sorted(
            int(match[1]) for key, _ in keys if (match := re.fullmatch(r"name:(0|[1-9][0-9]*)", key)) is not None
        )
        assert (len(groups), groups) == (len(keys), list(range(NAME_GROUPS))), keys[:3]
        assert {count for _, count in keys} == {LIMIT + 1}
        assert outside() == protected
        clock.advance(store.WINDOW_SECONDS)

    now = second_of(clock)
    seed_attempts(database, [("name:9", now, LIMIT - 1)])
    racers = [shard_name("race-a", 9), shard_name("race-b", 9)]
    throttled = outcomes(database, "unknown").count("throttled")
    barrier = threading.Barrier(2)
    with fixture_client(database, clock=clock) as client, ThreadPoolExecutor(2) as pool:

        def race(name: str) -> int:
            browser = TestClient(client.app, base_url=ORIGIN)
            csrf = browser.get("/auth/bootstrap").json()["csrf_token"]
            barrier.wait(20)
            return int(browser.post(
                "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
                json={"username": name, "password": "wrong-" + token_hex(10)},
            ).status_code)

        assert sorted(pool.map(race, racers)) == [401, 429]
    assert ("name:9", LIMIT + 1) in ordinary_keys(database)
    assert outcomes(database, "unknown").count("throttled") == throttled + 1
    before = attempt_state(database)
    with fixture_client(database, clock=clock) as client:
        assert [wrong(client, shard_name(f"repeat-{index}", 9), 1)[0] for index in range(41)] == [429] * 41
    assert attempt_state(database) == before


@pytest.mark.parametrize("spent", ["one-group", "every-group"])
def test_first_refusal_audit_fault_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spent: str) -> None:
    clock = TestClock()
    real = audit_write.append
    armed: list[str] = []

    def faulty(conn: Connection, actor: audit_write.Actor, now: datetime, event: Any) -> None:
        real(conn, actor, now, event)
        if isinstance(event, audit_write.LoginEvent) and event.outcome in armed:
            armed.clear()
            raise sqlite3.OperationalError("injected audit fault")

    monkeypatch.setattr(audit_write, "append", faulty)
    checks = NativeChecks(monkeypatch)
    LIMIT = store.ACCOUNT_LIMIT
    group = 6
    replies: dict[str, list[tuple[int, bytes, list[tuple[str, str]]]]] = {}
    for kind in ("existing", "absent"):
        database = fresh_site(tmp_path / kind)
        name = shard_name(f"fault-{kind}", group)
        assert name_group(name) == group
        subject = account_id(database, provision(database, username=name).username) if kind == "existing" else "unknown"
        editor = provision(database, "editor", username=shard_name("fault-editor", 30))
        now = second_of(clock)
        others = range(NAME_GROUPS) if spent == "every-group" else [group]
        seed_attempts(database, [(f"name:{index}", now, LIMIT + 1) for index in others if index != group])
        seed_attempts(database, [(f"name:{group}", now, LIMIT)])
        before = attempt_state(database)
        start = len(checks.calls)
        with fixture_client(database, clock=clock) as client:
            armed.append("throttled")
            failed = envelope(sign_in(client, name, "wrong-" + token_hex(10)))
            assert failed[:2] == (503, UNAVAILABLE)
            assert attempt_state(database) == before
            assert outcomes(database, subject) == []
            retried = envelope(sign_in(client, name, "wrong-" + token_hex(10)))
            assert retried[:2] == (429, THROTTLED)
            assert (f"name:{group}", LIMIT + 1) in ordinary_keys(database)
            assert outcomes(database, subject) == ["throttled"]
            after = attempt_state(database)
            assert envelope(sign_in(client, name, "wrong-" + token_hex(10))) == retried
            assert attempt_state(database) == after
            assert checks.calls[start:] == []
            replies[kind] = [failed, retried]
            clock.advance(store.WINDOW_SECONDS)
            login(client, editor)
            events = client.get("/api/v1/audit").json()["events"]
            refusals = [event for event in events if event["action"] == "login.failed"]
            assert [(event["subject"]["id"], event["after"]["outcome"]) for event in refusals] == [(subject, "throttled")]
    assert replies["existing"] == replies["absent"]

    database = fresh_site(tmp_path / "admitted")
    account = provision(database)
    start = len(checks.calls)
    with fixture_client(database, clock=clock) as client:
        armed.append("rejected")
        assert envelope(sign_in(client, account.username, "wrong-" + token_hex(10)))[:2] == (503, UNAVAILABLE)
    assert attempt_state(database) == ([(name_bucket(account.username), second_of(clock), 1)], [])
    assert len(checks.calls) - start == 1


BROWSER_NAMES = {"absent-signin-name": 9, "absent-second-signin-name": 16}


def test_browser_signin_names_use_distinct_groups() -> None:
    from hub.tests.browser import FIXTURE_ACCOUNTS

    def production(username: str) -> int:
        bucket = store.ordinary_login_bucket(username)
        assert bucket.startswith("name:")
        return int(bucket.removeprefix("name:"))

    assert production("absent-second-signin-name") == 16
    assert production("absent-signin-name") == 9
    assert {name: name_group(name) for name in BROWSER_NAMES} == BROWSER_NAMES
    fixture = {username: index for username, _, index in FIXTURE_ACCOUNTS.values()}
    assert sorted(fixture.values()) == [0, 1, 2]
    assert {name: production(name) for name in fixture} == {name: name_group(name) for name in fixture} == fixture
    assert not set(fixture.values()) & set(BROWSER_NAMES.values())
