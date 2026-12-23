import logging
import sqlite3
import sys
import threading
from base64 import b64encode
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from secrets import token_bytes, token_hex

import httpx
import pytest
from fastapi.testclient import TestClient

from hub import backup as recovery
from hub.app import create_app
from hub.audit import write as audit_write
from hub.auth import store
from hub.db import connect, transaction
from hub.demo import fixture_open
from hub.inventory.seed import export_seed
from hub.models import stamp
from hub.tests.support import (
    NAME_GROUPS,
    ORIGIN,
    TestClock,
    live_seeded,
    name_bucket,
    name_group,
    provision,
    seeded,
    shard_name,
)
from hub.tests.test_auth import (
    DEVICE_COOKIE_NAME,
    GENERATION_NAMES,
    NOT_SIGNED_IN,
    THROTTLED,
    UNAVAILABLE,
    account_id,
    corrupt,
    envelope,
    fresh_site,
    outcomes,
    second_of,
    seed_attempts,
    set_account,
    stored_verifier,
)

LIMIT_SETTING = "PORTSNPLUGS_ADDRESS_LIMIT"
PROXY_SETTING = "PORTSNPLUGS_TRUSTED_PROXY"
PROXY = "192.0.2.10"
FIRST, SECOND, THIRD = "198.51.100.10", "198.51.100.20", "198.51.100.30"
SCOPED = "2001:db8::1%eth0"
RIGHT, WRONG = "right", "wrong"
REFUSED = b'{"detail":"Forwarding headers are refused"}'
REPEATED = b'{"detail":"Duplicate security header"}'
UNUSABLE = b'{"detail":"The trusted proxy must send one client address"}'
Rows = list[tuple[object, ...]]


def forwarded(*values: str) -> list[tuple[str, str]]:
    return [("X-Forwarded-For", value) for value in values]


class Hub:
    def __init__(self, server: TestClient, database: Path, clock: TestClock) -> None:
        self.server = server
        self.database = database
        self.clock = clock

    def browser(self, peer: str | None) -> TestClient:
        client = (peer, 50000) if peer is not None else None
        browser = TestClient(self.server.app, base_url=ORIGIN, client=client)  # type: ignore[arg-type]
        browser.portal = self.server.portal
        return browser

    def reply(
        self, peer: str | None, username: str, password: str = WRONG, *, device: str | None = None,
        headers: Sequence[tuple[str, str]] = (),
    ) -> httpx.Response:
        browser = self.browser(peer)
        csrf = browser.get("/auth/bootstrap").json()["csrf_token"]
        if device is not None:
            browser.cookies.set(DEVICE_COOKIE_NAME, device, domain=browser.base_url.host, path="/")
        response: httpx.Response = browser.post(
            "/auth/login", headers=[("Origin", ORIGIN), ("X-CSRF-Token", csrf), *headers],
            json={"username": username, "password": password},
        )
        return response

    def status(
        self, peer: str | None, username: str, password: str = WRONG, *, device: str | None = None,
        headers: Sequence[tuple[str, str]] = (),
    ) -> int:
        return self.reply(peer, username, password, device=device, headers=headers).status_code

    def spend(self, peer: str | None, prefix: str, headers: Sequence[tuple[str, str]] = ()) -> None:
        spent = [self.status(peer, shard_name(prefix, group), headers=headers) for group in range(24, 28)]
        assert spent == [401] * 4


@contextmanager
def started(
    database: Path, clock: TestClock, *, address_limit: bool | None = True, trusted_proxy: str | None = None,
) -> Iterator[Hub]:
    app = create_app(
        database=database, fixture="dual", origin=ORIGIN, clock=clock, schedule=False,
        announce=lambda _line: None, address_limit=address_limit, trusted_proxy=trusted_proxy,
    )
    with TestClient(app, base_url=ORIGIN) as server:
        yield Hub(server, database, clock)


@pytest.fixture(autouse=True)
def unset_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (LIMIT_SETTING, PROXY_SETTING):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch, full_password_cost: None) -> list[str]:
    calls: list[str] = []

    def verifier(_password: str) -> str:
        salt, tag = (b64encode(token_bytes(size)).decode("ascii").rstrip("=") for size in (16, 32))
        return f"$argon2id$v=19$m=65536,t=3,p=1${salt}${tag}"

    def check(verifier: str, password: str) -> bool:
        calls.append(verifier)
        return password == RIGHT

    monkeypatch.setattr(store, "hash_password", verifier)
    monkeypatch.setattr(store, "password_matches", check)
    return calls


def table(database: Path, name: str) -> Rows:
    with closing(connect(database)) as conn:
        return [tuple(row) for row in conn.execute(f"SELECT * FROM {name} ORDER BY 1")]


def snapshot(database: Path) -> dict[str, Rows]:
    return {name: table(database, name) for name in ("login_attempts", "audit_events", "sessions", "accounts")}


def address_rows(database: Path) -> Rows:
    return [row for row in table(database, "login_attempts") if str(row[0]).startswith("address:")]


def group_count(database: Path, group: int) -> int:
    counts = {row[0]: row[2] for row in table(database, "login_attempts")}
    count = counts.get(f"name:{group}", 0)
    assert isinstance(count, int)
    return count


def test_limit_is_off_by_default(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    with started(database, clock, address_limit=None) as hub:
        seen = [(hub.status(FIRST, shard_name("off", group)), address_rows(database)) for group in range(10)]
    assert seen == [(401, [])] * 10
    assert len(checks) == 10


def test_address_limit_setting(tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = "PORTSNPLUGS_ADDRESS_LIMIT must be 0 or 1"
    seen: dict[str | None, object] = {}
    for index, value in enumerate((None, "", "0", "1", "2", "true", "on", " 1", "01")):
        if value is not None:
            monkeypatch.setenv(LIMIT_SETTING, value)
        database = fresh_site(tmp_path / str(index))
        try:
            with started(database, TestClock(), address_limit=None) as hub:
                statuses = [hub.status(FIRST, shard_name("setting", group)) for group in range(5)]
                seen[value] = (statuses, len(address_rows(database)))
        except ValueError as exc:
            seen[value] = str(exc)
    off, on = ([401] * 5, 0), ([401] * 4 + [429], 4)
    assert seen == {
        None: off, "": off, "0": off, "1": on, "2": refusal, "true": refusal, "on": refusal, " 1": refusal,
        "01": refusal,
    }


@pytest.mark.parametrize("site", ["fixture", "live"])
@pytest.mark.parametrize("limit", ["on", "off"])
def test_startup_clears_address_rows_only_when_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: str, limit: str,
) -> None:
    clock = TestClock()
    now = second_of(clock)
    live_site: Path | None = None
    if site == "live":
        database, live_site = live_seeded(tmp_path)
    else:
        database = fresh_site(tmp_path)
    subject = account_id(database, provision(database).username)
    with closing(connect(database)) as conn:
        conn.execute(
            "INSERT INTO sessions VALUES (?, ?, 1, ?, ?)",
            (token_hex(32), subject, token_hex(32), stamp(clock() + timedelta(hours=1))),
        )
    kept: list[tuple[str, int, int]] = [
        ("name:3", now, 4), (f"known:{subject}", now, 2), (f"password-change:{subject}", now, 5),
        ("unknown", now, 1), ("addresses:0", now, 1), ("Address:0:198.51.100.10", now, 1),
    ]
    slots = [(f"address:{slot}:{FIRST}", now, 1) for slot in range(4)] + [("address:0:unidentified", now + 500, 1)]
    seed_attempts(database, kept + slots)

    before: list[dict[str, Rows]] = []
    prepare = store.Store.prepare

    def observed(self: store.Store) -> None:
        before.append(snapshot(database))
        prepare(self)

    monkeypatch.setattr(store.Store, "prepare", observed)
    app = create_app(
        database=database, fixture=None if live_site is not None else "dual", site=live_site, origin=ORIGIN,
        clock=clock, schedule=False, announce=lambda _line: None, address_limit=limit == "on",
    )
    with TestClient(app, base_url=ORIGIN):
        after = snapshot(database)
    [entry] = before
    assert (len(entry["login_attempts"]), len(entry["sessions"]), len(entry["accounts"])) == (11, 1, 1)
    assert entry["audit_events"]
    expected = entry if limit == "on" else {**entry, "login_attempts": sorted(kept)}
    assert after == expected


def test_turning_the_limit_off_and_on_keeps_the_group_limit(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    shared = shard_name("toggle", 3)
    with started(database, clock) as hub:
        assert [hub.status(FIRST, shared) for _ in range(5)] == [401] * 4 + [429]
        assert len(address_rows(database)) == 4
    with started(database, clock, address_limit=False) as hub:
        assert (address_rows(database), group_count(database, 3)) == ([], 4)
    clock.advance(30)
    with started(database, clock) as hub:
        again = [hub.status(FIRST, shard_name("toggle", group)) for group in range(5, 10)]
        assert again == [401] * 4 + [429]
        assert [hub.status(SECOND, shared) for _ in range(2)] == [401, 429]


def test_failed_cleanup_stops_startup_and_the_next_start_retries(tmp_path: Path) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    seed_attempts(database, [(f"address:0:{FIRST}", second_of(clock), 1), ("name:3", second_of(clock), 2)])
    before = snapshot(database)
    with closing(connect(database)) as conn:
        conn.execute(
            "CREATE TRIGGER keep_attempts BEFORE DELETE ON login_attempts"
            " BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="injected cleanup failure"):
        with started(database, clock, address_limit=False):
            pass
    assert snapshot(database) == before
    with closing(connect(database)) as conn:
        conn.execute("DROP TRIGGER keep_attempts")
    with started(database, clock, address_limit=False):
        assert table(database, "login_attempts") == [("name:3", second_of(clock), 2)]


def test_forwarded_value_is_unused_while_off(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    variants = {
        "absent": forwarded(), "valid": forwarded(FIRST), "junk": forwarded("junk"), "empty": forwarded(""),
        "list": forwarded(f"{FIRST}, {SECOND}"), "scoped": forwarded(SCOPED),
    }
    with started(database, clock, address_limit=False, trusted_proxy=PROXY) as hub:

        def replies(index: int, headers: Sequence[tuple[str, str]]) -> dict[str, object]:
            browser = hub.browser(PROXY)
            csrf = browser.get("/auth/bootstrap", headers=headers).json()["csrf_token"]
            body = {"username": shard_name("off-proxy", index), "password": WRONG}
            good = {"Origin": ORIGIN, "X-CSRF-Token": csrf}
            sent = {
                "sign-in": browser.post("/auth/login", headers=[*good.items(), *headers], json=body),
                "session": browser.get("/auth/session", headers=headers),
                "ready": browser.get("/readyz", headers=headers),
                "host": browser.get("/readyz", headers=[("Host", "elsewhere.test"), *headers]),
                "origin": browser.post(
                    "/auth/login", json=body,
                    headers=[("Origin", "https://elsewhere.test"), ("X-CSRF-Token", csrf), *headers],
                ),
                "csrf": browser.post(
                    "/auth/login", headers=[("Origin", ORIGIN), ("X-CSRF-Token", "0" * 8), *headers], json=body,
                ),
            }
            return {name: envelope(response) for name, response in sent.items()}

        seen = {name: replies(index, headers) for index, (name, headers) in enumerate(variants.items())}
        control = {name: reply[0] for name, reply in seen["absent"].items() if isinstance(reply, tuple)}
        assert control == {"sign-in": 401, "session": 401, "ready": 200, "host": 400, "origin": 403, "csrf": 403}
        assert seen == dict.fromkeys(variants, seen["absent"])
        assert len(checks) == len(variants)

        before = snapshot(database)
        refused = {
            "repeated": hub.reply(PROXY, "absent", headers=forwarded(FIRST, SECOND)),
            "untrusted": hub.reply(SECOND, "absent", headers=forwarded(FIRST)),
            **{
                name: hub.reply(PROXY, "absent", headers=[*forwarded(FIRST), (name, FIRST)])
                for name in ("Forwarded", "X-Real-IP", "X-Forwarded-Proto", "X-Forwarded-Host")
            },
        }
        assert {name: (reply.status_code, reply.content) for name, reply in refused.items()} == {
            **dict.fromkeys(refused, (400, REFUSED)), "repeated": (400, REPEATED),
        }
        assert snapshot(database) == before
        assert address_rows(database) == []
    with pytest.raises(ValueError, match="^PORTSNPLUGS_TRUSTED_PROXY must be one IP address$"):
        create_app(database=database, fixture="dual", origin=ORIGIN, address_limit=False, trusted_proxy="junk")


def test_second_address_uses_the_fifth_check(
    tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(LIMIT_SETTING, "1")
    database = fresh_site(tmp_path)
    clock = TestClock()
    owner = provision(database, username=shard_name("owner", 3))
    absent = shard_name("absent", 3)
    app = create_app(database=database, fixture="dual", origin=ORIGIN, clock=clock, schedule=False)
    with TestClient(app, base_url=ORIGIN) as server:
        hub = Hub(server, database, clock)
        assert [hub.status(FIRST, absent) for _ in range(4)] == [401] * 4
        before = snapshot(database)
        fifth = hub.reply(FIRST, absent)
        assert (fifth.status_code, fifth.content) == (429, THROTTLED)
        assert (snapshot(database), len(checks)) == (before, 4)
        assert hub.status(SECOND, owner.username, RIGHT) == 200
    assert (group_count(database, 3), len(checks)) == (5, 5)


def test_group_refusal_does_not_charge_the_address(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    name = shard_name("prior", 3)
    with started(database, clock) as hub:
        assert hub.status(SECOND, name) == 401
        assert [hub.status(FIRST, name) for _ in range(4)] == [401] * 4
        charged = address_rows(database)
        assert len(charged) == 5
        assert outcomes(database, "unknown") == ["rejected"] * 5
        first = hub.reply(SECOND, name)
        assert (first.status_code, first.content) == (429, THROTTLED)
        assert address_rows(database) == charged
        assert outcomes(database, "unknown") == ["rejected"] * 5 + ["throttled"]
        before = snapshot(database)
        assert hub.status(SECOND, name) == 429
        assert snapshot(database) == before
    assert (group_count(database, 3), len(checks)) == (6, 5)


def test_address_charge_lasts_a_full_minute(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path / "fraction")
    clock = TestClock()
    start = clock.now
    with started(database, clock) as hub:

        def at(seconds: float, group: int) -> int:
            clock.now = start + timedelta(seconds=seconds)
            return hub.status(FIRST, shard_name("rolling", group))

        assert [at(second, group) for group, second in enumerate((0.75, 10, 20, 30))] == [401] * 4
        observed = {second: at(second, 9) for second in (59.9, 60, 60.749999, 60.75)}
        assert observed == dict.fromkeys(observed, 429)
        assert [at(61, 9), at(61, 9)] == [401, 429]

    database = fresh_site(tmp_path / "whole")
    clock = TestClock()
    with started(database, clock) as hub:
        hub.spend(FIRST, "whole")
        clock.now += timedelta(seconds=59.999)
        assert hub.status(FIRST, shard_name("whole", 9)) == 429
        clock.now += timedelta(seconds=0.001)
        assert hub.status(FIRST, shard_name("whole", 9)) == 401


@pytest.mark.parametrize(("back", "status"), [(60, 429), (30, 429), (130, 401)])
def test_clock_moved_back(tmp_path: Path, checks: list[str], back: int, status: int) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    clock.now += timedelta(seconds=0.75)
    with started(database, clock) as hub:
        hub.spend(FIRST, "clock")
        before = snapshot(database)
        clock.now -= timedelta(seconds=back)
        response = hub.reply(FIRST, shard_name("clock", 9))
        assert (response.status_code, response.content) == (status, THROTTLED if status == 429 else NOT_SIGNED_IN)
        if status == 429:
            assert (snapshot(database), len(checks)) == (before, 4)
        else:
            assert (len(address_rows(database)), len(checks)) == (1, 5)


def test_future_group_window_ends_with_the_clock_correction(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    start = clock.now
    owner = provision(database, username=shard_name("owner", 3)).username
    names = (owner, shard_name("absent", 4))

    def replies() -> list[list[tuple[int, bytes, list[tuple[str, str]]]]]:
        return [[envelope(hub.reply(FIRST, name)) for _ in range(6)] for name in names]

    with started(database, clock, address_limit=False) as hub:
        clock.now = start + timedelta(days=1)
        ahead = replies()
        assert [reply[0] for reply in ahead[0]] == [401] * 5 + [429]
        clock.now = start
        existing, absent = replies()
        assert [reply[0] for reply in existing] == [401] * 5 + [429]
        assert existing == absent == ahead[0] == ahead[1]
        assert (group_count(database, 3), group_count(database, 4), len(checks)) == (6, 6, 20)


@pytest.mark.parametrize(("back", "status"), [(1, 429), (30, 429), (60, 429), (61, 401)])
def test_group_window_after_a_small_clock_correction(
    tmp_path: Path, checks: list[str], back: int, status: int,
) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    clock.now += timedelta(seconds=0.75)
    opened = clock.now
    name = shard_name("small", 3)
    with started(database, clock, address_limit=False) as hub:
        assert [hub.status(FIRST, name) for _ in range(6)] == [401] * 5 + [429]
        before = snapshot(database)
        clock.now = opened - timedelta(seconds=back)
        assert hub.status(FIRST, name) == status
        if status == 429:
            assert (snapshot(database), len(checks)) == (before, 5)
            clock.now = opened + timedelta(seconds=59)
            assert hub.status(FIRST, name) == 429
            clock.now = opened + timedelta(seconds=60)
            assert [hub.status(FIRST, name) for _ in range(6)] == [401] * 5 + [429]


@pytest.mark.parametrize(("address_limit", "allowance"), [(False, 5), (True, 4)])
@pytest.mark.parametrize(
    ("corrections", "fresh_sets"),
    [((15, 15, 15, 15), 0), ((30, 31), 1), ((60, 1), 1), ((60, 60), 1), ((40, 40, 40, 40), 2)],
)
def test_small_clock_corrections_add_up(
    tmp_path: Path, checks: list[str], corrections: tuple[int, ...], fresh_sets: int, address_limit: bool,
    allowance: int,
) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    clock.now += timedelta(seconds=0.75)
    groups = iter(range(NAME_GROUPS))
    statuses: list[int] = []
    with started(database, clock, address_limit=address_limit) as hub:
        for back in (0, *corrections):
            clock.now -= timedelta(seconds=back)
            for _ in range(allowance + 1):
                name = shard_name("total", next(groups) if address_limit else 3)
                statuses.append(hub.status(FIRST, name))
    accepted = allowance * (1 + fresh_sets)
    assert (statuses.count(401), statuses.count(429)) == (accepted, len(statuses) - accepted)
    assert len(checks) == accepted


def test_future_remembered_browser_window_ends_with_the_clock_correction(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    start = clock.now
    owner = provision(database).username
    with started(database, clock, address_limit=False) as hub:
        device = hub.reply(FIRST, owner, RIGHT).cookies[DEVICE_COOKIE_NAME]
        clock.now = start + timedelta(days=1)
        assert [hub.status(FIRST, owner, device=device) for _ in range(6)] == [401] * 5 + [429]
        clock.now = start
        assert hub.status(FIRST, owner, RIGHT, device=device) == 200
        counts = {row[0]: row[2] for row in table(database, "login_attempts")}
        assert counts[f"known:{account_id(database, owner)}"] == 1


def test_future_password_check_window_ends_with_the_clock_correction(tmp_path: Path) -> None:
    database = fresh_site(tmp_path)
    now = TestClock().now
    with closing(connect(database)) as conn, transaction(conn, write=True):
        ahead = [store.reserve_password_check(conn, "synthetic", now + timedelta(days=1)) for _ in range(6)]
        assert ahead == [True] * 5 + [False]
        assert [store.reserve_password_check(conn, "synthetic", now) for _ in range(6)] == ahead


@pytest.mark.parametrize("fault", ["insert", "commit"])
def test_reservation_fault_undoes_every_write(
    tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch, fault: str,
) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()

    def ages() -> list[int]:
        return sorted(int(str(row[1])) - second_of(clock) for row in address_rows(database))

    with started(database, clock) as hub:
        for group, wait in enumerate((0, 30, 10, 10)):
            clock.advance(wait)
            assert hub.status(FIRST, shard_name("fault", group)) == 401
        clock.advance(10)
        assert ages() == [-60, -30, -20, -10]
        before, count = snapshot(database), len(checks)
        seen: list[Rows] = []

        def look(conn: sqlite3.Connection) -> None:
            seen.append([tuple(row) for row in conn.execute("SELECT * FROM login_attempts ORDER BY bucket")])

        def failing_insert(conn: sqlite3.Connection, slot: str, _now: datetime) -> None:
            look(conn)
            conn.execute("INSERT INTO login_attempts VALUES (?, 0, 99)", (slot,))

        @contextmanager
        def failing_commit(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
            with transaction(conn, write=write):
                yield
                look(conn)
                raise sqlite3.OperationalError("injected commit failure")

        name = shard_name("fault", 9)
        with monkeypatch.context() as patch:
            if fault == "insert":
                patch.setattr(store, "charge_address", failing_insert)
            else:
                patch.setattr(store, "transaction", failing_commit)
            failed = hub.reply(FIRST, name)
        assert (failed.status_code, failed.content) == (503, UNAVAILABLE)
        now = second_of(clock)
        [written] = seen
        charged = sorted(int(str(row[1])) - now for row in written if str(row[0]).startswith("address:"))
        assert charged == ([-30, -20, -10] if fault == "insert" else [-30, -20, -10, 0])
        assert ("name:9", now, 1) in written
        assert snapshot(database) == before
        assert len(checks) == count

        assert hub.status(FIRST, name) == 401
        assert (len(checks) - count, group_count(database, 9), ages()) == (1, 1, [-30, -20, -10, 0])


def test_fault_after_the_check_keeps_both_charges(
    tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()

    def failing_audit(*_: object) -> None:
        raise sqlite3.OperationalError("injected audit failure")

    with started(database, clock) as hub:
        with monkeypatch.context() as patch:
            patch.setattr(audit_write, "append", failing_audit)
            assert hub.status(FIRST, shard_name("late", 9)) == 503
    assert len(checks) == 1
    assert table(database, "login_attempts") == [
        (f"address:0:{FIRST}", second_of(clock), 1), ("name:9", second_of(clock), 1),
    ]


def test_two_requests_race_for_the_last_slot(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    barrier = threading.Barrier(2)
    with started(database, TestClock()) as hub:
        assert [hub.status(FIRST, shard_name("race", group)) for group in range(3)] == [401] * 3

        def attempt(group: int) -> int:
            browser = hub.browser(FIRST)
            csrf = browser.get("/auth/bootstrap").json()["csrf_token"]
            barrier.wait(20)
            return int(browser.post(
                "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
                json={"username": shard_name("race", group), "password": WRONG},
            ).status_code)

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(attempt, (10, 11))) == [401, 429]
    assert (len(address_rows(database)), len(checks)) == (4, 4)


def test_address_rows_stay_bounded(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    start = clock.now
    addresses = iter([f"{network}.{host}" for network in ("192.0.2", "198.51.100") for host in range(1, 255)])
    names = [shard_name("bound", group) for group in range(NAME_GROUPS)]
    seen = []
    ledger = store.Store(database, clock, fixture_open(database, "dual").verify)
    ledger.address_limit = True
    ledger.prepare()
    for second, each in ((0.125, 1), (59.75, 4), (60, 5), (119.9, 0), (120, 5)):
        clock.now = start + timedelta(seconds=second)
        replies = [ledger.login(name, WRONG, None, None, next(addresses)) for name in names for _ in range(each)]
        assert replies == [store.LoginResult()] * (each * NAME_GROUPS)
        seen.append(len(address_rows(database)))
    assert len(checks) == 15 * NAME_GROUPS
    assert seen == [32, 160, 320, 320, 160]


def test_charges_survive_restart_and_restore(
    tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    if sys.platform != "linux":
        monkeypatch.setattr(recovery, "require_local_directory", lambda _descriptor: None)
    clock = TestClock()

    def restored(source: Path, target: str) -> Path:
        for folder in (tmp_path / f"{target}-backup", tmp_path / target):
            folder.mkdir(mode=0o700)
        site = fixture_open(source, "dual").settings.site_id
        artifact = recovery.backup(source, tmp_path / f"{target}-backup", site, "demo:dual")
        database = tmp_path / target / "inventory.db"
        recovery.restore(database, artifact, site, "demo:dual", "fixture-operator", clock())
        return database

    earlier = fresh_site(tmp_path / "earlier")
    with started(earlier, clock, address_limit=False) as hub:
        assert [hub.status(FIRST, shard_name("earlier", 3)) for _ in range(5)] == [401] * 5
    with started(restored(earlier, "from-earlier"), clock) as hub:
        assert table(hub.database, "login_attempts") == [("name:3", second_of(clock), 5)]
        assert [hub.status(SECOND, shard_name("earlier", group)) for group in (3, 4)] == [429, 401]

    source = fresh_site(tmp_path / "source")
    with started(source, clock) as hub:
        hub.spend(FIRST, "restart")
        charged = address_rows(source)
    kept, cleared = restored(source, "kept"), restored(source, "cleared")
    clock.advance(59)
    for database in (source, kept):
        with started(database, clock) as hub:
            assert address_rows(database) == charged
            assert hub.status(FIRST, shard_name("restart", 9)) == 429
            assert hub.status(SECOND, shard_name("restart", 9)) == 401
    assert address_rows(cleared) == charged
    with started(cleared, clock, address_limit=False):
        assert address_rows(cleared) == []
        assert [group_count(cleared, group) for group in range(24, 28)] == [1] * 4
    clock.advance(1)
    with started(kept, clock) as hub:
        assert hub.status(FIRST, shard_name("restart", 10)) == 401


def test_address_and_group_refusals_look_the_same(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    names = {kind: shard_name(kind, 12) for kind in ("active", "absent", "disabled", "pending")}
    for kind in ("active", "disabled", "pending"):
        provision(database, username=names[kind])
    store.change_account(database, names["disabled"], "disable", "fixture-operator", clock())
    set_account(database, names["pending"], "recovery_pending = 1")
    wrong_device = f"{second_of(clock) + 3600}.{'0' * 64}"
    cases = [(kind, device) for kind in names for device in (None, wrong_device)]
    with started(database, clock) as hub:
        device = hub.reply(SECOND, names["active"], RIGHT).cookies[DEVICE_COOKIE_NAME]
        hub.spend(FIRST, "parity")
        before, count = snapshot(database), len(checks)
        by_address = {case: envelope(hub.reply(FIRST, names[case[0]], RIGHT, device=case[1])) for case in cases}
        assert by_address[cases[0]][:2] == (429, THROTTLED)
        assert by_address == dict.fromkeys(cases, by_address[cases[0]])
        assert (snapshot(database), len(checks)) == (before, count)

        assert [hub.status(SECOND, names["absent"]) for _ in range(3)] == [401] * 3
        assert [hub.status(THIRD, names["absent"]) for _ in range(2)] == [401, 429]
        by_group = {case: envelope(hub.reply(THIRD, names[case[0]], RIGHT, device=case[1])) for case in cases}
        assert by_group == by_address

        count = len(checks)
        assert hub.status(FIRST, names["active"], RIGHT, device=device) == 200
        assert len(checks) == count + 1


def test_remembered_browser_skips_the_address_limit(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    owner = provision(database, username=shard_name("remembered", 3)).username
    with started(database, TestClock()) as hub:
        device = hub.reply(FIRST, owner, RIGHT).cookies[DEVICE_COOKIE_NAME]
        assert [hub.status(FIRST, shard_name("other", 3)) for _ in range(4)] == [401] * 3 + [429]
        assert [hub.status(SECOND, shard_name("other", 3)) for _ in range(2)] == [401, 429]
        charged = address_rows(database)
        assert len(charged) == 5
        assert hub.status(FIRST, owner, RIGHT, device=device) == 200
        assert hub.status(THIRD, owner, RIGHT, device=device) == 200
        assert address_rows(database) == charged


def test_missing_generation_charges_nothing(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    for active, _, disabled, pending in GENERATION_NAMES.values():
        for name in (active, disabled, pending):
            provision(database, username=name)
        store.change_account(database, disabled, "disable", "fixture-operator", clock())
        set_account(database, pending, "recovery_pending = 1")
    now = second_of(clock)
    seed_attempts(database, [("name:21", now, 5), ("name:22", now, 6)])
    attempts = [
        (f"198.51.100.{group}{index}", name)
        for group, names in GENERATION_NAMES.items() for index, name in enumerate(names)
    ]
    with closing(connect(database)) as conn:
        [saved] = [tuple(row) for row in conn.execute("SELECT * FROM auth_restore_state")]
        conn.execute("DELETE FROM auth_restore_state")
    before = snapshot(database)
    with started(database, clock) as hub:
        missing = [hub.reply(peer, name) for peer, name in attempts]
        assert [(reply.status_code, reply.content) for reply in missing] == [(503, UNAVAILABLE)] * 12
        assert (snapshot(database), checks) == (before, [])
        with closing(connect(database)) as conn:
            conn.execute(f"INSERT INTO auth_restore_state VALUES ({', '.join('?' * len(saved))})", saved)
        assert [hub.status(peer, name) for peer, name in attempts] == [401] * 4 + [429] * 8
    assert len(checks) == 4
    assert [group_count(database, group) for group in (20, 21, 22)] == [4, 6, 6]
    assert address_rows(database) == [(f"address:0:198.51.100.20{index}", now, 1) for index in range(4)]
    with closing(connect(database)) as conn:
        throttled = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE json_extract(after_json, '$.outcome') = 'throttled'",
        ).fetchone()[0]
    assert throttled == 1


def test_each_account_state_selects_its_verifier(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    kinds = ("active", "disabled", "pending", "malformed", "salt", "tag", "off-profile")
    names = {kind: shard_name(kind, 20 + index) for index, kind in enumerate((*kinds, "absent"))}
    for kind in kinds:
        provision(database, username=names[kind])
    store.change_account(database, names["disabled"], "disable", "fixture-operator", clock())
    set_account(database, names["pending"], "recovery_pending = 1")
    good = stored_verifier(database, names["off-profile"])
    for kind, verifier in {
        "malformed": "not-an-argon2-verifier", "off-profile": good.replace("t=3", "t=2"),
        "salt": corrupt(good, "salt"), "tag": corrupt(good, "tag"),
    }.items():
        set_account(database, names[kind], "credential_hash = ?", verifier)
    stored = {stored_verifier(database, names[kind]): kind for kind in kinds}
    assert len(stored) == len(kinds)
    seen: dict[str, tuple[int, list[str]]] = {}
    with started(database, clock) as hub:
        for index, (kind, name) in enumerate(names.items()):
            checks.clear()
            status = hub.status(f"198.51.100.{index + 1}", name)
            seen[kind] = (status, [stored.get(verifier, "dummy") for verifier in checks])
    assert seen == {**dict.fromkeys(names, (401, ["dummy"])), "active": (401, ["active"])}
    assert len(address_rows(database)) == 8


def test_disabled_account_cookie_uses_the_ordinary_allowance(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    clock = TestClock()
    owner = provision(database, username=shard_name("former", 3)).username
    with started(database, clock) as hub:
        device = hub.reply(SECOND, owner, RIGHT).cookies[DEVICE_COOKIE_NAME]
        store.change_account(database, owner, "disable", "fixture-operator", clock())
        clock.advance(store.WINDOW_SECONDS)
        checks.clear()
        statuses = [hub.status(FIRST, owner, RIGHT) for _ in range(4)] + [hub.status(SECOND, owner, RIGHT)]
        assert statuses == [401] * 5
        refused = hub.reply(SECOND, owner, RIGHT, device=device)
        assert (refused.status_code, refused.content) == (429, THROTTLED)
    assert (group_count(database, 3), len(checks), len(address_rows(database))) == (6, 5, 5)


def test_untrusted_forwarding_header_is_refused(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    with started(database, TestClock()) as hub:
        before = snapshot(database)
        for peer in (PROXY, None, "not-an-address", SCOPED):
            unset = hub.reply(peer, shard_name("untrusted", 1), headers=forwarded(FIRST))
            assert (unset.status_code, unset.content) == (400, REFUSED)
        assert (snapshot(database), checks) == (before, [])
    with started(database, TestClock(), trusted_proxy=PROXY) as hub:
        before = snapshot(database)
        other = hub.reply(SECOND, shard_name("untrusted", 1), headers=forwarded(FIRST))
        assert (other.status_code, other.content) == (400, REFUSED)
        assert (snapshot(database), checks) == (before, [])


def test_trusted_proxy_separates_clients(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    owner = provision(database).username
    with started(database, TestClock(), trusted_proxy=PROXY) as hub:
        signed = hub.reply(PROXY, owner, RIGHT, headers=forwarded(SECOND))
        device = signed.cookies[DEVICE_COOKIE_NAME]
        hub.spend(PROXY, "client", forwarded(FIRST))
        assert hub.status(PROXY, shard_name("client", 9), headers=forwarded(FIRST)) == 429
        assert hub.status(PROXY, shard_name("client", 9), headers=forwarded(SECOND)) == 401

        before, count = snapshot(database), len(checks)
        fields = {
            "missing": forwarded(), "empty": forwarded(""), "list": forwarded(f"{THIRD}, {SECOND}"),
            "port": forwarded(f"{THIRD}:80"), "junk": forwarded("junk"), "scoped": forwarded(SCOPED),
            "scoped list": forwarded(f"{SCOPED}, 192.0.2.2"),
        }
        seen = {
            (name, kind): (reply.status_code, reply.content)
            for name, field in fields.items() for kind, cookie in (("new", None), ("remembered", device))
            for reply in [hub.reply(PROXY, owner, RIGHT, device=cookie, headers=field)]
        }
        assert seen == dict.fromkeys(seen, (400, UNUSABLE))
        repeated = hub.reply(PROXY, owner, RIGHT, headers=forwarded(THIRD, THIRD))
        assert (repeated.status_code, repeated.content) == (400, REPEATED)
        assert (snapshot(database), len(checks)) == (before, count)


def test_mapped_and_native_ipv4_share_slots(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    values = (f"::ffff:{FIRST}", FIRST, "::ffff:c633:640a", FIRST, f"::ffff:{FIRST}")
    with started(database, TestClock(), trusted_proxy=PROXY) as hub:
        statuses = [
            hub.status(PROXY, shard_name("mapped", group), headers=forwarded(value))
            for group, value in enumerate(values)
        ]
        assert statuses == [401] * 4 + [429]


def test_ipv6_clients_are_grouped_by_prefix(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    neighbors = [f"2001:db8:0:1::{host}" for host in range(1, 6)]
    with started(database, TestClock(), trusted_proxy="2001:db8::5") as hub:
        statuses = [
            hub.status("2001:db8::5", shard_name("prefix", group), headers=forwarded(value))
            for group, value in enumerate([*neighbors, "2001:db8:0:2::1"])
        ]
        assert statuses == [401] * 4 + [429, 401]


def test_proxy_trust_compares_the_full_address(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    with started(database, TestClock(), trusted_proxy="2001:db8::5") as hub:
        assert hub.status("2001:db8:0:0::5", shard_name("exact", 1), headers=forwarded(FIRST)) == 401
        neighbor = hub.reply("2001:db8::6", shard_name("exact", 2), headers=forwarded(FIRST))
        assert (neighbor.status_code, neighbor.content) == (400, REFUSED)


@pytest.mark.parametrize("value", [
    "*", "192.0.2.0/24", "proxy.example", "192.0.2.1:443", "192.0.2.1,192.0.2.2", "[2001:db8::1]", SCOPED,
])
def test_invalid_proxy_setting_stops_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(LIMIT_SETTING, "1")
    monkeypatch.setenv(PROXY_SETTING, value)
    with pytest.raises(ValueError, match="^PORTSNPLUGS_TRUSTED_PROXY must be one IP address$") as raised:
        create_app(database=tmp_path / "inventory.db", fixture="dual", origin=ORIGIN)
    assert raised.value.__suppress_context__


def test_mapped_proxy_setting_trusts_its_ipv4_peer(
    tmp_path: Path, checks: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(LIMIT_SETTING, "1")
    monkeypatch.setenv(PROXY_SETTING, f"::ffff:{PROXY}")
    database = fresh_site(tmp_path)
    with started(database, TestClock(), address_limit=None) as hub:
        for group, peer in enumerate((PROXY, f"::ffff:{PROXY}")):
            assert hub.status(peer, shard_name("bare", group), headers=forwarded(FIRST)) == 401
        assert [row[0] for row in address_rows(database)] == [f"address:{slot}:{FIRST}" for slot in range(2)]


def test_unidentified_peers_share_one_allowance(tmp_path: Path, checks: list[str]) -> None:
    database = fresh_site(tmp_path)
    peers = (None, "not-an-address", SCOPED, None)
    with started(database, TestClock(), trusted_proxy="2001:db8::1") as hub:
        shared = [hub.status(peer, shard_name("unidentified", group)) for group, peer in enumerate(peers)]
        assert shared == [401] * 4
        assert hub.status(SCOPED, shard_name("unidentified", 9)) == 429
        before = snapshot(database)
        refused = [hub.reply(peer, shard_name("unidentified", 9), headers=forwarded(FIRST)) for peer in peers]
        assert [(reply.status_code, reply.content) for reply in refused] == [(400, REFUSED)] * 4
        assert snapshot(database) == before
        assert hub.status(SECOND, shard_name("unidentified", 9)) == 401


def test_forwarded_address_stays_in_the_ledger(
    tmp_path: Path, checks: list[str], caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    database = seeded(tmp_path)
    clock = TestClock()
    owner = provision(database, username=shard_name("private-owner", 4)).username
    spent = shard_name("private", 3)
    seed_attempts(database, [(name_bucket(spent), second_of(clock), store.ACCOUNT_LIMIT)])
    assert name_group(spent) == 3
    replies = []
    with started(database, clock, trusted_proxy=PROXY) as hub:
        for name, password in ((shard_name("private", 5), WRONG), (owner, RIGHT), (spent, WRONG), (spent, WRONG)):
            replies.append(hub.reply(PROXY, name, password, headers=forwarded(FIRST)))
        assert [reply.status_code for reply in replies] == [401, 200, 429, 429]
        assert outcomes(database, "unknown") == ["rejected", "throttled"]
        hub.spend(PROXY, "private-other", forwarded(SECOND))
        replies.append(hub.reply(PROXY, spent, headers=forwarded(SECOND)))
        assert replies[-1].status_code == 429
    output = tmp_path / "export.json"
    export_seed(database, output, "fixture-operator", clock(), fixture_open(database, "dual").verify, for_web=True)
    logging.getLogger("hub").warning("log capture control")

    def holds(text: str) -> bool:
        return FIRST in text or SECOND in text

    with closing(connect(database)) as conn:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")]
    assert {"audit_events", "login_attempts", "sessions"} <= set(tables)
    assert [name for name in tables if holds(repr(table(database, name)))] == ["login_attempts"]
    assert len(address_rows(database)) == 6
    captured = capfd.readouterr()
    logged = caplog.text + captured.out + captured.err
    assert "log capture control" in logged
    assert not holds(logged)
    assert output.read_text().startswith("{")
    assert not holds(output.read_text())
    assert not [reply for reply in replies if holds(reply.text + repr(reply.headers.multi_items()))]
