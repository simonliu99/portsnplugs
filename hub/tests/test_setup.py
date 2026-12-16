"""First-account web setup. Assertions never print a setup code: each comparison is a boolean first."""

import re
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from threading import Barrier, Event
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.audit import write as audit_write
from hub.auth import store
from hub.auth.http import BOOTSTRAP_COOKIE
from hub.auth.setup import Setup
from hub.db import connect, initialize
from hub.demo import FixtureUnavailable, fixture_initialize
from hub.live import load_site
from hub.models import utc_now
from hub.tests.compat import materialize
from hub.tests.support import ORIGIN, Account, cli, login, provision

PACKAGED_SITE = Path(__file__).resolve().parents[2] / "fixtures" / "generic" / "site.json"
LINE = re.compile(r"Setup code: [0-9a-f]{4}(?:-[0-9a-f]{4}){7}")
PASSWORD = "synthetic-setup-" + token_hex(8)
CLI_OPERATOR = "host-test"
CLOSED = (409, "Setup is complete")
INVALID_CODE = (403, "Invalid setup code")
UNAVAILABLE = (503, "Setup is unavailable")


class Code:
    """A setup code whose repr never shows its value."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __repr__(self) -> str:
        return "<setup code>"


class Announcements:
    """Captures the hub's setup announcements; its repr shows only their count."""

    def __init__(self) -> None:
        self._lines: list[str] = []

    def __call__(self, line: str) -> None:
        self._lines.append(line)

    def __repr__(self) -> str:
        return f"<{len(self._lines)} setup announcements>"

    @property
    def count(self) -> int:
        return len(self._lines)

    def well_formed(self, index: int) -> bool:
        return LINE.fullmatch(self._lines[index]) is not None

    def code(self, index: int) -> Code:
        return Code(self._lines[index].removeprefix("Setup code: "))


class Hub:
    def __init__(self, database: Path, site: Path | None = None) -> None:
        self.database = database
        self.site = site
        self.announced = Announcements()

    def client(self, *, raise_server_exceptions: bool = True) -> TestClient:
        app = create_app(
            database=self.database, fixture=None if self.site else "dual", site=self.site, origin=ORIGIN,
            schedule=False, announce=self.announced,
        )
        return TestClient(app, base_url=ORIGIN, raise_server_exceptions=raise_server_exceptions)


class HashSpy:
    """Counts password hashes after startup; an optional hook runs before each hash."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, hook: Callable[[], None] | None = None) -> None:
        self.calls = 0
        original = store.hash_password

        def spy(password: str) -> str:
            self.calls += 1
            if hook is not None:
                hook()
            return original(password)

        monkeypatch.setattr(store, "hash_password", spy)


def fixture_volume(directory: Path) -> Path:
    database = directory / "inventory.db"
    fixture_initialize(database, "dual")
    return database


def generic_volume(directory: Path) -> tuple[Path, Path]:
    site = directory / "site.json"
    site.write_bytes(PACKAGED_SITE.read_bytes())
    site.chmod(0o644)
    live = load_site(site)
    database = directory / "inventory.db"
    initialize(database, live.site_id, live.name, f"live:{live.site_id}")
    return database, site


def armed(client: TestClient, code: Code) -> bool:
    setup: Setup = client.app.state.setup  # type: ignore[attr-defined]
    return setup.code == code.text.encode("ascii")


def disarmed(client: TestClient) -> bool:
    setup: Setup = client.app.state.setup  # type: ignore[attr-defined]
    return setup.code is None


def bootstrap(client: TestClient) -> str:
    response = client.get("/auth/bootstrap")
    assert response.status_code == 200
    token: str = response.json()["csrf_token"]
    # Each submission sends its own bootstrap cookie and header pair.
    client.cookies.clear()
    return token


def submit(
    client: TestClient, token: str | None, code: Code | str, username: str, *,
    origin: str = ORIGIN, password: str = PASSWORD,
) -> httpx.Response:
    headers = {"Origin": origin}
    if token is not None:
        headers |= {"X-CSRF-Token": token, "Cookie": f"{BOOTSTRAP_COOKIE}={token}"}
    value = code.text if isinstance(code, Code) else code
    response: httpx.Response = client.post(
        "/auth/setup", headers=headers, json={"setup_code": value, "username": username, "password": password},
    )
    return response


def outcome(response: httpx.Response) -> tuple[int, Any]:
    """The status and the JSON detail, or the body text when the response is not JSON."""
    if response.headers.get("content-type", "").startswith("application/json"):
        return response.status_code, response.json().get("detail")
    return response.status_code, response.text


def near_miss(code: Code) -> Code:
    first = code.text[0]
    return Code(("0" if first != "0" else "1") + code.text[1:])


def account_rows(database: Path) -> list[tuple[Any, ...]]:
    with closing(connect(database)) as conn:
        return [tuple(row) for row in conn.execute(
            "SELECT id, username, role, enabled, recovery_pending, epoch FROM accounts ORDER BY username",
        )]


def creations(database: Path) -> list[tuple[str, str, str]]:
    """Each account.create event as (subject account ID, actor kind, actor label)."""
    with closing(connect(database)) as conn:
        return [tuple(row) for row in conn.execute(
            "SELECT subject_id, actor_kind, actor_label FROM audit_events WHERE action = 'account.create' ORDER BY id",
        )]


def audit_count(database: Path) -> int:
    with closing(connect(database)) as conn:
        count: int = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        return count


def account_id(database: Path, username: str) -> str:
    ids = [row[0] for row in account_rows(database) if row[1] == username]
    assert len(ids) == 1, username
    return str(ids[0])


def cli_create(database: Path, username: str) -> None:
    result = cli(database, "accounts", "create", username, "--role", "editor", "--operator", CLI_OPERATOR,
                 password=PASSWORD)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("kind", ["fixture", "generic"])
def test_setup_creates_first_editor_once(tmp_path: Path, kind: str) -> None:
    if kind == "generic":
        hub = Hub(*generic_volume(tmp_path))
    else:
        hub = Hub(fixture_volume(tmp_path))
    with hub.client() as client:
        assert hub.announced.count == 1
        well_formed = hub.announced.well_formed(0)
        assert well_formed, "the announcement is not one Setup code line"
        code = hub.announced.code(0)
        assert client.get("/auth/setup").json() == {"required": True}
        response = submit(client, bootstrap(client), code, "first-editor")
        assert response.status_code == 204, response.text
        closed_at_once = disarmed(client)
        assert closed_at_once, "setup stayed armed after the first account"
        (created_id, username, role, enabled, _, _), = account_rows(hub.database)
        assert (username, role, enabled) == ("first-editor", "editor", 1)
        assert creations(hub.database) == [(created_id, "host", "web-setup")]
        assert outcome(submit(client, bootstrap(client), code, "second-editor")) == CLOSED
        assert client.get("/auth/setup").json() == {"required": False}
        login(client, Account("first-editor", PASSWORD))
        assert client.get("/auth/session").json()["role"] == "editor"
    assert len(account_rows(hub.database)) == 1


@pytest.mark.parametrize("case", ["near-miss", "unicode", "overlong", "missing-csrf", "cross-origin"])
def test_wrong_code_refused_before_hashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client() as client:
        code = hub.announced.code(0)
        spy = HashSpy(monkeypatch)
        token = bootstrap(client)
        match case:
            case "near-miss":
                response = submit(client, token, near_miss(code), "setup-user")
                assert outcome(response) == INVALID_CODE
            case "unicode":
                assert outcome(submit(client, token, "ünïcode", "setup-user")) == INVALID_CODE
            case "overlong":
                response = submit(client, token, "a" * 65, "setup-user")
                assert response.status_code == 422
                assert response.json() == {
                    "detail": [{"type": "invalid_request", "loc": ["body"], "msg": "Invalid request"}],
                }
            case "missing-csrf":
                assert outcome(submit(client, None, code, "setup-user")) == (403, "Invalid CSRF token")
            case "cross-origin":
                response = submit(client, token, code, "setup-user", origin="https://elsewhere.test")
                assert outcome(response) == (403, "Invalid Origin")
        assert spy.calls == 0
        assert account_rows(hub.database) == []
        still_armed = armed(client, code)
        assert still_armed, "a refused submission changed the setup code"


USERNAME_RULE = (
    400, "Username must be 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit",
)
PASSWORD_RULE = (400, "Password must contain 12 to 1024 characters")


@pytest.mark.parametrize(
    ("username", "password", "expected"),
    [("Admin", PASSWORD, USERNAME_RULE), ("setup-user", "a" * 11, PASSWORD_RULE)],
    ids=["username", "password"],
)
def test_valid_code_with_invalid_account_keeps_setup_armed(
    tmp_path: Path, username: str, password: str, expected: tuple[int, str],
) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client() as client:
        code = hub.announced.code(0)
        events = audit_count(hub.database)
        response = submit(client, bootstrap(client), code, username, password=password)
        assert outcome(response) == expected
        echoed = username in response.text or password in response.text
        assert not echoed, "the refusal echoes a submitted value"
        assert account_rows(hub.database) == []
        assert audit_count(hub.database) == events
        still_armed = armed(client, code)
        assert still_armed, "a refused submission changed the setup code"
        response = submit(client, bootstrap(client), code, "setup-user")
        assert response.status_code == 204, response.text


def closed_volume(directory: Path, state: str) -> Path:
    if state == "v2-compat":
        return materialize("v2-account", directory)
    database = fixture_volume(directory)
    account = provision(database, "viewer" if state == "disabled" else "editor")
    if state == "disabled":
        store.change_account(database, account.username, "disable", "fixture-operator", utc_now())
    elif state == "recovery-pending":
        with closing(connect(database)) as conn, conn:
            conn.execute("UPDATE accounts SET enabled = 0, credential_hash = NULL, recovery_pending = 1")
    return database


@pytest.mark.parametrize("state", ["enabled", "disabled", "recovery-pending", "v2-compat"])
def test_setup_closed_when_any_account_exists(tmp_path: Path, state: str) -> None:
    database = closed_volume(tmp_path, state)
    with closing(sqlite3.connect(database)) as conn:
        identities = [tuple(row) for row in conn.execute("SELECT id, username, role FROM accounts ORDER BY id")]
    assert len(identities) == 1
    hub = Hub(database)
    with hub.client() as client:
        assert hub.announced.count == 0
        rows, events = account_rows(database), audit_count(database)
        assert [row[:3] for row in rows] == identities
        assert client.get("/auth/setup").json() == {"required": False}
        for value in ("0000-1111-2222-3333-4444-5555-6666-7777", "not-a-code"):
            assert outcome(submit(client, bootstrap(client), value, "setup-user")) == CLOSED
        assert (account_rows(database), audit_count(database)) == (rows, events)


def test_cli_account_after_arming_closes_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client() as client:
        code = hub.announced.code(0)
        spy = HashSpy(monkeypatch)
        cli_create(hub.database, "cli-user")
        # No status read runs first: the submission itself finds the account.
        assert outcome(submit(client, bootstrap(client), near_miss(code), "setup-user")) == CLOSED
        assert spy.calls == 0
        assert outcome(submit(client, bootstrap(client), code, "setup-user")) == CLOSED
        assert spy.calls == 0
        assert [row[1] for row in account_rows(hub.database)] == ["cli-user"]


@pytest.mark.parametrize("order", ["web-web", "cli-first", "web-first"])
def test_setup_race(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, order: str) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client() as client:
        code = hub.announced.code(0)
        if order == "web-web":
            barrier = Barrier(2, timeout=20)

            def meet() -> None:
                barrier.wait()

            spy = HashSpy(monkeypatch, meet)
            requested = ("setup-a", "setup-b")
            tokens = [bootstrap(client) for _ in requested]
            with ThreadPoolExecutor(2) as pool:
                futures = [pool.submit(submit, client, token, code, name) for token, name in zip(tokens, requested)]
                responses = [future.result(timeout=40) for future in futures]
            assert spy.calls == 2, "both submissions must reach the hash barrier"
            names = {row[0]: row[1] for row in account_rows(hub.database)}
            events = creations(hub.database)
            successful = [name for name, response in zip(requested, responses) if response.status_code == 204]
            result = (
                sorted(response.status_code for response in responses),
                sorted(names.values()),
                sorted((names.get(subject), kind, label) for subject, kind, label in events),
            )
            expected = ([204, 409], successful, [(successful[0], "host", "web-setup")])
            assert result == expected, f"combined result {result}"
            assert {subject for subject, _, _ in events} == set(names)
        elif order == "cli-first":
            entered, gate = Event(), Event()

            def hold() -> None:
                entered.set()
                assert gate.wait(20)

            spy = HashSpy(monkeypatch, hold)
            token = bootstrap(client)
            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(submit, client, token, code, "setup-user")
                try:
                    assert entered.wait(20)
                    cli_create(hub.database, "cli-user")
                finally:
                    gate.set()
                response = future.result(timeout=40)
            assert spy.calls == 1
            assert outcome(response) == CLOSED
            assert [row[1] for row in account_rows(hub.database)] == ["cli-user"]
            assert creations(hub.database) == [(account_id(hub.database, "cli-user"), "host", CLI_OPERATOR)]
        else:
            response = submit(client, bootstrap(client), code, "setup-user")
            assert response.status_code == 204, response.text
            closed_at_once = disarmed(client)
            assert closed_at_once, "setup stayed armed after the first account"
            cli_create(hub.database, "cli-user")
            assert [row[1] for row in account_rows(hub.database)] == ["cli-user", "setup-user"]
            assert creations(hub.database) == [
                (account_id(hub.database, "setup-user"), "host", "web-setup"),
                (account_id(hub.database, "cli-user"), "host", CLI_OPERATOR),
            ]
            assert client.get("/auth/setup").json() == {"required": False}
            assert outcome(submit(client, bootstrap(client), code, "setup-other")) == CLOSED


def test_restart_rotates_code(tmp_path: Path) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client():
        pass
    with hub.client() as client:
        assert hub.announced.count == 2
        first, second = hub.announced.code(0), hub.announced.code(1)
        rotated = first.text != second.text
        assert rotated, "a restart announced the same setup code"
        assert outcome(submit(client, bootstrap(client), first, "setup-user")) == INVALID_CODE
        response = submit(client, bootstrap(client), second, "setup-user")
        assert response.status_code == 204, response.text


class SiteFault:
    def __init__(self, failing_call: int) -> None:
        self.failing_call = failing_call
        self.calls = 0
        self.injected = 0
        self.active = True

    def install(self, monkeypatch: pytest.MonkeyPatch, target: Any) -> None:
        real = target.verify_site

        def verify_site(conn: sqlite3.Connection) -> sqlite3.Row:
            self.calls += 1
            if self.active and self.calls == self.failing_call:
                self.injected += 1
                raise FixtureUnavailable("Injected site fault")
            row: sqlite3.Row = real(conn)
            return row

        monkeypatch.setattr(target, "verify_site", verify_site)


class AuditFault:
    def __init__(self) -> None:
        self.injected = 0
        self.active = True

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real = audit_write.append

        def append(conn: sqlite3.Connection, actor: Any, now: Any, event: Any) -> None:
            if self.active and getattr(event, "action", None) == "account.create":
                self.injected += 1
                raise sqlite3.OperationalError("Injected audit fault")
            real(conn, actor, now, event)

        monkeypatch.setattr(audit_write, "append", append)


@pytest.mark.parametrize("fault", ["status", "read", "write", "audit"])
def test_setup_fault_then_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    hub = Hub(fixture_volume(tmp_path))
    with hub.client(raise_server_exceptions=fault != "audit") as client:
        code = hub.announced.code(0)
        injection: SiteFault | AuditFault
        if fault == "audit":
            injection = AuditFault()
            injection.install(monkeypatch)
        else:
            injection = SiteFault({"status": 1, "read": 1, "write": 2}[fault])
            injection.install(monkeypatch, client.app.state.setup.store)  # type: ignore[attr-defined]
        if fault == "status":
            response = client.get("/auth/setup")
        else:
            response = submit(client, bootstrap(client), code, "setup-user")
        if fault == "audit":
            # The audit fault follows the account insert; check that it ran before reading the response.
            assert injection.injected == 1, "the fault was not injected"
            assert outcome(response) == UNAVAILABLE
        else:
            assert outcome(response) == UNAVAILABLE
            assert injection.injected == 1, "the fault was not injected"
        assert account_rows(hub.database) == []
        assert creations(hub.database) == []
        still_armed = armed(client, code)
        assert still_armed, "a failed setup changed the setup code"

        injection.active = False
        response = submit(client, bootstrap(client), code, "setup-user")
        assert response.status_code == 204, response.text
        closed_at_once = disarmed(client)
        assert closed_at_once, "setup stayed armed after the first account"
        assert creations(hub.database) == [(account_id(hub.database, "setup-user"), "host", "web-setup")]
