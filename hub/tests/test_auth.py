from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from threading import Event

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.auth import store
from hub.auth.http import BOOTSTRAP_COOKIE, BOOTSTRAP_SECONDS, SESSION_COOKIE, canonical_origin
from hub.db import connect
from hub.demo import fixture_initialize
from hub.readers.fixture import packaged_settings
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    TestClock,
    cli,
    fixture_client,
    login,
    mounted_api,
    provision,
    seeded,
    write_headers,
)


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
                dict.fromkeys(paths, 200) | {"/api/v1/audit": 403, "/api/v1/reader-sources": 403}
            )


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


def test_rate_limits_persist_and_share_unknown_bucket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    clock = TestClock()
    known = [provision(database) for _ in range(8)]
    verifications = 0

    def deny(verifier: str, password: str) -> bool:
        nonlocal verifications
        assert verifier.startswith("$argon2id$")
        assert password
        verifications += 1
        return False

    monkeypatch.setattr(store, "password_matches", deny)
    unknowns = ["absent-" + token_hex(6) for _ in range(store.ACCOUNT_LIMIT + 1)]

    def attempt(client: TestClient, username: str, csrf: str) -> int:
        response = client.post(
            "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            json={"username": username, "password": token_hex(20)},
        )
        if response.status_code == 401:
            assert response.json() == {"detail": "Invalid username or password"}
        return int(response.status_code)

    with fixture_client(database, clock=clock) as client:
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        assert [attempt(client, username, csrf) for username in unknowns] == [401] * store.ACCOUNT_LIMIT + [429]
        assert verifications == store.ACCOUNT_LIMIT
    with fixture_client(database, clock=clock) as client:
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        assert attempt(client, unknowns[0], csrf) == 429
        for account in known[:-1]:
            assert [attempt(client, account.username, csrf) for _ in range(store.ACCOUNT_LIMIT)] == [401] * store.ACCOUNT_LIMIT
        assert verifications == store.GLOBAL_LIMIT
        assert attempt(client, known[-1].username, csrf) == 429
        assert verifications == store.GLOBAL_LIMIT
        clock.advance(store.WINDOW_SECONDS)
        assert attempt(client, known[-1].username, csrf) == 401
    with closing(connect(database)) as conn:
        failures = list(conn.execute("SELECT * FROM audit_events WHERE action = 'login.failed'"))
        assert len(failures) == store.GLOBAL_LIMIT + 4
        assert {row["actor_kind"] for row in failures} == {"unauthenticated"}
        assert {row["actor_id"] for row in failures} == {None}
        assert sum(row["subject_id"] == "unknown" for row in failures) == len(unknowns) + 1
        assert sum(row["subject_id"] != "unknown" for row in failures) > 0
        assert all(username not in repr([tuple(row) for row in failures]) for username in unknowns)
        assert {row[0] for row in conn.execute("SELECT bucket FROM login_attempts")} >= {"unknown", "global"}


@pytest.mark.parametrize("action", ["disable", "role", "reset", "expiry"])
def test_sessions_revoke_or_expire(tmp_path: Path, action: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    clock = TestClock()
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        login(client, account)
        original = tuple(conn.execute("SELECT id, username, epoch FROM accounts").fetchone())
        assert client.get("/api/v1/networking").status_code == 200
        if action == "expiry":
            clock.advance(store.SESSION_SECONDS)
        else:
            extra = ["--role", "viewer"] if action == "role" else []
            replacement = token_hex(24) if action == "reset" else None
            result = cli(database, "accounts", action, account.username, "--operator", "host-test", *extra, password=replacement)
            assert result.returncode == 0, result.stderr
            assert tuple(conn.execute("SELECT id, username, epoch FROM accounts").fetchone()) == (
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
