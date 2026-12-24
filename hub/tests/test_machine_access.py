import asyncio
import json
import logging
import re
import sqlite3
import subprocess
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from threading import Event, Lock
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient

from deploy.tests.machine_pty import run_pty
from hub.api import read
from hub.app import create_app
from hub.auth import machine
from hub.db import connect
from hub.demo import FixtureVolume
from hub.live import LiveVolume, load_site
from hub.models import utc_now
from hub.readers import store as reader_store
from hub.readers.device import Found, Target
from hub.readers.fixture import settings_for
from hub.readers.refresh import Clock
from hub.readers.sentry import st4OutletID, st4OutletState, st4UnitProductSN
from hub.tests.bmc import IDENTITY as BMC_IDENTITY
from hub.tests.bmc import create as create_bmc
from hub.tests.bmc import leaves, peer_at
from hub.tests.readers import READERS, ReaderCase, create, dump, enable, query, reader_site
from hub.tests.sentry import add_pdu, poll
from hub.tests.sim import switch_table
from hub.tests.sim.redfish import Peer
from hub.tests.sim.snmp import FIXTURES, Simulator, load_walk
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    TestClock,
    cli_argv,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_refresh import Driver
from hub.tests.test_switch_reader import add_switch

__all__ = ["leaves", "peer_at"]

PREFIX = machine.MACHINE_PREFIX
PATHS = ("/networking", "/power", "/nodes", "/nodes/{node_id}", "/sources")
_TOKEN_LINE = re.compile(rb"Machine credential: ([0-9a-f]{32}\.[0-9a-f]{64})")


def issue(database: Path, verify: machine.VerifySite, clock: Clock) -> str:
    terminal = StringIO()
    machine.issue_or_rotate(database, verify, "test operator", clock(), 30, terminal, label="test client")
    return terminal.getvalue().removeprefix("Machine credential: ").strip()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def client_for(database: Path, clock: Clock = utc_now) -> TestClient:
    return TestClient(
        create_app(database=database, fixture="dual", origin=ORIGIN, machine_enabled=True, schedule=False, clock=clock),
        base_url=ORIGIN,
    )


def fixture_volume() -> FixtureVolume:
    return FixtureVolume(settings_for("dual"), "demo:dual")


def secure_response(response: httpx.Response) -> None:
    assert response.headers.get("Cache-Control") == "no-store", "Machine response lacks no-store"
    assert "set-cookie" not in response.headers and "location" not in response.headers
    assert not any(name.startswith("access-control-") for name in response.headers)


def test_machine_authority(
    readers: ReaderCase, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    database = readers.database
    foreign_db, foreign_site = reader_site(tmp_path / "foreign")
    volume = LiveVolume(load_site(readers.site))
    foreign_volume = LiveVolume(load_site(foreign_site))
    token, second = (issue(database, volume.verify, readers.clock) for _ in range(2))
    foreign = issue(foreign_db, foreign_volume.verify, readers.clock)
    unscoped = issue(database, volume.verify, readers.clock)
    with closing(connect(database)) as conn:
        conn.execute("UPDATE machine_credentials SET scopes = '' WHERE id = ?", (unscoped.partition(".")[0],))
    editor, viewer = readers.editor, provision(database)
    lookup_calls, snapshots = [], []
    authorize = machine.authorize
    snapshot_init = read.Snapshot.__init__

    def lookup(*args: Any) -> tuple[str, str] | None:
        lookup_calls.append(1)
        return authorize(*args)

    def snapshot(self: read.Snapshot, *args: Any) -> None:
        snapshots.append(1)
        snapshot_init(self, *args)

    caplog.set_level(logging.INFO, logger=machine.MACHINE_LOGGER)
    simulator = readers.nut()
    read_nut = reader_store.READERS["nut"]
    reader_calls = 0

    async def observe_reader(target: Target, identity: str | None) -> Found:
        nonlocal reader_calls
        reader_calls += 1
        return await read_nut(target, identity)

    monkeypatch.setitem(reader_store.READERS, "nut", observe_reader)
    with live_client(readers) as client:
        security = readers.signed_in(client)
        source = create(client, security, simulator)
        enable(client, security, source["id"], 1)
        node = client.post(
            f"{INVENTORY}/assets", headers=write_headers(client, security),
            json={"kind": "node", "name": "Synthetic machine auth node"},
        )
        assert node.status_code == 201
        client.cookies.clear()
        calls_before_poll = reader_calls
        before_poll = simulator.peer_count()
        poll(readers)
        after_poll = simulator.peer_count()
        assert reader_calls == calls_before_poll + 1, "The control poll did not invoke the NUT reader"
        assert after_poll == before_poll + 1, "The control poll did not reach the NUT reader"
        assert simulator.finished(after_poll)[-1] == [f"LIST VAR {simulator.ups}", "LOGOUT"]
        monkeypatch.setattr(machine, "authorize", lookup)
        monkeypatch.setattr(read.Snapshot, "__init__", snapshot)
        assert isinstance(client.app, FastAPI)
        routes = {
            (method, route.path)
            for route in iter_route_contexts(client.app.routes)
            if route.path and route.path.startswith(PREFIX)
            for method in route.methods or ()
        }
        assert routes == {("GET", PREFIX + path) for path in PATHS}
        nodes = client.get(PREFIX + "/nodes", headers=bearer(token)).json()["nodes"]
        assert [asset["id"] for asset in nodes] == [node.json()["id"]]
        for template in PATHS:
            path = PREFIX + template.replace("{node_id}", nodes[0]["id"])
            response = client.get(path, headers=bearer(token))
            assert response.status_code == 200
            secure_response(response)
            snapshots.clear()
            for headers in ({}, bearer(f"{token[:32]}.{64 * '0'}"), bearer(foreign), bearer(token + ", Bearer other")):
                response = client.get(path, headers=headers)
                assert response.status_code == 401, "Invalid bearer accepted"
                assert response.headers["WWW-Authenticate"] == "Bearer"
            calls_before_request = reader_calls
            response = client.get(path, headers=bearer(unscoped))
            assert response.status_code == 403, "Unscoped credential entered the machine API"
            assert response.json() == {"detail": "Machine access denied"}
            assert reader_calls == calls_before_request, "Unscoped machine GET invoked the NUT reader"
            assert not snapshots, "An unscoped machine GET entered projection"
            lookup_calls.clear()
            duplicate = client.get(path, headers=[*bearer(token).items(), *bearer(token).items()])
            assert duplicate.status_code == 400, "Duplicate Authorization did not fail at the header guard"
            assert duplicate.json() == {"detail": "Duplicate security header"}
            assert not lookup_calls, "Duplicate Authorization reached credential lookup"
            for header in ("Forwarded", "X-Forwarded-Host", "X-Real-IP", "Host"):
                response = client.get(path, headers={**bearer(token), header: "wrong.test"})
                assert response.status_code == 400
                secure_response(response)
            assert not snapshots, "A refused request entered projection"
        assert client.get("/api/v1/nodes", headers=bearer(token)).status_code == 401
        for account in (viewer, editor):
            security = login(client, account)
            assert client.get("/api/v1/nodes").status_code == 200
            for template in PATHS:
                path = PREFIX + template.replace("{node_id}", nodes[0]["id"])
                assert client.get(path).status_code == 401
                assert client.get(path, headers=bearer(token)).status_code == 401, (
                    "Machine read accepted a browser cookie"
                )
            assert client.post("/auth/logout", headers={"Origin": ORIGIN}).status_code == 403
            assert client.post("/auth/logout", headers=security).status_code == 204
            client.cookies.clear()
        caplog.clear()
        for credential in (token, second):
            response = client.get(PREFIX + "/sources?private-query-marker", headers=bearer(credential))
            assert response.status_code == 200
        assert [r.getMessage() for r in caplog.records if r.name == machine.MACHINE_LOGGER] == [
            f"client_id={value.partition('.')[0]} route={PREFIX}/sources status=200" for value in (token, second)
        ], "Authorized access log lost client attribution"


def run_credential(
    database: Path, directory: Path, *args: str, expected: int = 0,
) -> str:
    stdout, stderr = directory / "cli-out", directory / "cli-err"
    try:
        rc, tty = run_pty(cli_argv(database, "machine-credentials", *args), stdout=stdout, stderr=stderr)
        out, err = stdout.read_bytes(), stderr.read_bytes()
    finally:
        stdout.unlink(missing_ok=True)
        stderr.unlink(missing_ok=True)
    assert rc == expected
    if expected:
        if _TOKEN_LINE.search(tty + out + err):
            pytest.fail("A refused credential command delivered a token")
        return ""
    match = _TOKEN_LINE.fullmatch(tty.strip())
    if match is None:
        if _TOKEN_LINE.search(out + err):
            pytest.fail("Credential appeared in command output instead of the controlling terminal")
        pytest.fail("Credential is missing from the controlling terminal")
    if match[1] in out + err:
        pytest.fail("Credential appeared in an output file")
    return match[1].decode()


def test_machine_lifecycle(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    operation = ("--operator", "machine test operator")
    rc, _ = run_pty(cli_argv(database, "machine-credentials", "issue", "too long", *operation, "--expires-days", "31"))
    assert not query(database, "SELECT id FROM machine_credentials"), "Refused issue changed credential state"
    assert not query(database, "SELECT id FROM audit_events WHERE action LIKE 'machine_credential.%'")
    assert rc == 1
    refused = subprocess.run(
        cli_argv(database, "machine-credentials", "issue", "no terminal", *operation),
        start_new_session=True, capture_output=True, text=True, check=False, timeout=30,
    )
    assert not query(database, "SELECT id FROM machine_credentials"), "Refused issue changed credential state"
    assert not query(database, "SELECT id FROM audit_events WHERE action LIKE 'machine_credential.%'")
    assert refused.returncode == 1 and refused.stderr == "Command refused: a terminal is required\n"

    with closing(connect(database)) as conn:
        conn.execute(
            "CREATE TRIGGER refuse_issue BEFORE INSERT ON audit_events WHEN NEW.action = 'machine_credential.issue' "
            "BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END",
        )
    run_credential(database, tmp_path, "issue", "rollback", *operation, expected=1)
    assert not query(database, "SELECT id FROM machine_credentials"), "Failed audit left a usable verifier"
    with closing(connect(database)) as conn:
        conn.execute("DROP TRIGGER refuse_issue")

    first = run_credential(database, tmp_path, "issue", "test client", *operation, "--expires-days", "2")
    client_id = first.partition(".")[0]
    issued, = query(database, "SELECT issued_at, expires_at FROM machine_credentials WHERE id = ?", client_id)
    clock = TestClock()
    clock.now = datetime.fromisoformat(issued["issued_at"])
    with client_for(database, clock) as client:
        path = PREFIX + "/nodes"
        assert client.get(path, headers=bearer(first)).status_code == 200
        clock.now = datetime.fromisoformat(issued["expires_at"])
        assert client.get(path, headers=bearer(first)).status_code == 401, "Expired credential was authorized"

    second = run_credential(database, tmp_path, "rotate", client_id, *operation)
    assert second.partition(".")[0] == client_id
    if second == first:
        pytest.fail("Rotation reused the old credential")
    with client_for(database) as client:
        assert client.get(path, headers=bearer(first)).status_code == 401, "Old verifier still worked after rotation"
        assert client.get(path, headers=bearer(second)).status_code == 200
        for command in (("list",), ("revoke", client_id, *operation)):
            result = subprocess.run(
                cli_argv(database, "machine-credentials", *command), capture_output=True, text=True,
                check=False, timeout=30,
            )
            assert result.returncode == 0
            if second in result.stdout + result.stderr:
                pytest.fail("Public credential command exposed the secret")
            if command == ("list",):
                assert client_id in result.stdout
        assert client.get(path, headers=bearer(second)).status_code == 401, "Revoked credential was authorized"
    with client_for(database) as client:
        assert client.get(path, headers=bearer(second)).status_code == 401
        login(client, editor)
        events = [
            event for event in client.get("/api/v1/audit").json()["events"]
            if event.get("subject", {}).get("id") == client_id or event["action"] == "unavailable"
        ]
        assert [event["action"] for event in events] == [
            "machine_credential.revoke", "machine_credential.rotate", "machine_credential.issue",
        ], "Credential audit lifecycle events are missing"
        for event in events:
            assert event["actor"]["kind"] == "host" and event["actor"]["label"] == "machine test operator"
            assert event["subject"] == {"kind": "machine_credential", "id": client_id}
            assert event["after"] == {"scopes": ["inventory:read"]}, "Audit event omitted credential scopes"
            assert datetime.fromisoformat(event["occurred_at"]).utcoffset() == timedelta(0)
        for credential in (first, second):
            if credential.partition(".")[2] in str(events):
                pytest.fail("Credential audit exposed the secret")


class IssuedAhead:
    def __init__(self, directory: Path, ahead: timedelta) -> None:
        self.database, self.clock = seeded(directory), TestClock()
        provision(self.database, "editor")
        self.verify = fixture_volume().verify
        self.true_time = self.clock.now
        self.clock.now += ahead
        self.token = issue(self.database, self.verify, self.clock)
        self.client_id = self.token.partition(".")[0]
        self.row = self.stored()
        self.issued, self.expires = (datetime.fromisoformat(self.row[name]) for name in ("issued_at", "expires_at"))
        assert self.issued == self.clock.now and self.expires == self.issued + timedelta(days=30)

    def stored(self) -> dict[str, Any]:
        row, = query(self.database, "SELECT * FROM machine_credentials WHERE id = ?", self.client_id)
        return dict(row)

    def status(self, client: TestClient, token: str) -> int:
        code: int = client.get(PREFIX + "/nodes", headers=bearer(token)).status_code
        return code


@pytest.mark.parametrize("ahead", [
    timedelta(microseconds=1), timedelta(seconds=30), timedelta(hours=1), timedelta(days=7), timedelta(days=365),
], ids=["1us", "30s", "1h", "7d", "365d"])
def test_machine_credential_works_after_clock_is_set_back(tmp_path: Path, ahead: timedelta) -> None:
    case = IssuedAhead(tmp_path, ahead)
    with client_for(case.database, case.clock) as client:
        assert case.status(client, case.token) == 200
        case.clock.now = case.true_time
        assert case.status(client, case.token) == 200, "A backward correction refused a valid credential"
        assert case.status(client, f"{case.client_id}.{64 * '0'}") == 401, "A wrong secret worked before the issue time"
        case.clock.now = case.expires - timedelta(microseconds=1)
        assert case.status(client, case.token) == 200
        case.clock.now = case.expires
        assert case.status(client, case.token) == 401, "The credential outlived its stored end"
    assert case.stored() == case.row, "Using the credential changed its row"


def test_machine_credential_works_through_several_small_corrections(tmp_path: Path) -> None:
    case = IssuedAhead(tmp_path, timedelta())
    with client_for(case.database, case.clock) as client:
        for count in range(1, 21):
            case.clock.now -= timedelta(seconds=30)
            assert case.status(client, case.token) == 200, f"Correction {count} refused a valid credential"
        assert case.issued - case.clock.now == timedelta(minutes=10)


@pytest.mark.parametrize("action", ["rotate", "revoke"])
def test_machine_credential_can_be_ended_before_its_issue_time(tmp_path: Path, action: str) -> None:
    case = IssuedAhead(tmp_path, timedelta(days=7))
    listed = "SELECT action FROM audit_events WHERE subject_id = ? ORDER BY id"
    with client_for(case.database, case.clock) as client:
        case.clock.now = now = case.true_time
        assert case.status(client, case.token) == 200
        entry, = machine.list_credentials(case.database, case.verify)
        assert datetime.fromisoformat(entry["issued_at"]) > now, "The list hides an issue time in the future"
        if action == "revoke":
            machine.revoke(case.database, case.verify, case.client_id, "test operator", now)
            for moment in (now - timedelta(days=3650), now, case.issued, case.expires - timedelta(microseconds=1)):
                case.clock.now = moment
                assert case.status(client, case.token) == 401, "A revoked credential worked"
        else:
            terminal = StringIO()
            machine.issue_or_rotate(
                case.database, case.verify, "test operator", now, 14, terminal, client_id=case.client_id,
            )
            rotated = terminal.getvalue().removeprefix("Machine credential: ").strip()
            for moment in (now, case.issued):
                case.clock.now = moment
                assert case.status(client, case.token) == 401, "The old secret worked after rotation"
                assert case.status(client, rotated) == 200
            case.clock.now = now + timedelta(days=14)
            assert case.status(client, rotated) == 401, "Rotation kept the late end"
    assert [row["action"] for row in query(case.database, listed, case.client_id)] == [
        "machine_credential.issue", f"machine_credential.{action}",
    ]


def live_client(readers: ReaderCase) -> TestClient:
    return TestClient(
        create_app(
            database=readers.database, site=readers.site, origin=ORIGIN, clock=readers.clock,
            machine_enabled=True, schedule=False, egress=lambda _address: True,
        ),
        base_url=ORIGIN,
    )


def test_machine_projection_connection_and_errors(
    readers: ReaderCase, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    sim = readers.nut()
    token = issue(readers.database, LiveVolume(load_site(readers.site)).verify, readers.clock)
    path = PREFIX + "/power"
    with live_client(readers) as client:
        security = readers.signed_in(client)
        source = create(client, security, sim)
        enable(client, security, source["id"], 1)
        client.cookies.clear()
        calls_before_poll = len(sim.lines)
        poll(readers)
        assert len(sim.lines) > calls_before_poll, "The control poll did not reach the reader"
        sim_count = len(sim.lines)
        entries = dump(readers.database)
        init = read.Snapshot.__init__
        writes_refused: list[bool] = []

        def inspect_connection(
            self: read.Snapshot, conn: sqlite3.Connection, catalog: read.Catalog,
            now: datetime, site: sqlite3.Row,
        ) -> None:
            assert conn.in_transaction
            conn.execute("SAVEPOINT machine_write_probe")
            try:
                conn.execute("UPDATE site SET name = 'unexpected write'")
            except sqlite3.OperationalError as exc:
                assert "readonly" in str(exc)
                writes_refused.append(True)
            else:
                writes_refused.append(False)
            finally:
                conn.execute("ROLLBACK TO machine_write_probe")
                conn.execute("RELEASE machine_write_probe")
            init(self, conn, catalog, now, site)

        monkeypatch.setattr(read.Snapshot, "__init__", inspect_connection)
        response = client.get(path, headers=bearer(token))
        assert response.status_code == 200
        assert writes_refused == [True], "Projection connection accepted a write"
        assert response.json()["ups"][0]["charge"]["value"] is not None
        secure_response(response)
        assert len(sim.lines) == sim_count and dump(readers.database) == entries

        readers.clock.advance(121)
        stale = client.get(path, headers=bearer(token)).json()["ups"][0]
        assert stale["observation"]["quality"] == "stale" and stale["observation"]["reason_code"] == "expired"
        assert stale["charge"] == response.json()["ups"][0]["charge"]
        with closing(connect(readers.database)) as conn:
            conn.execute(
                "UPDATE observations SET failure = 'identity_mismatch', identity_mismatch = 1 WHERE source_id = ?",
                (source["id"],),
            )
        mismatch = client.get(path, headers=bearer(token)).json()["ups"][0]
        assert mismatch["observation"]["quality"] == mismatch["observation"]["identity"] == "mismatch"
        assert mismatch["observation"]["collected_at"] == stale["observation"]["collected_at"]
        assert mismatch["charge"] == stale["charge"]
        with closing(connect(readers.database)) as conn:
            conn.execute("UPDATE observations SET generation = generation + 1 WHERE source_id = ?", (source["id"],))
        assert client.get(path, headers=bearer(token)).json()["ups"][0]["charge"]["value"] is None, (
            "Obsolete generation supplied a reading"
        )
        marker = "synthetic-malformed-sample"
        with closing(connect(readers.database)) as conn:
            conn.execute(
                "UPDATE observations SET generation = generation - 1, sample_json = ? WHERE source_id = ?",
                (marker, source["id"]),
            )
        caplog.set_level(logging.INFO, logger=machine.MACHINE_LOGGER)
        response = client.get(path, headers=bearer(token))
        assert response.status_code == 500 and response.json() == {"detail": "Internal server error"}
        secure_response(response)
        assert marker not in caplog.text
        assert [r.getMessage() for r in caplog.records if r.name == machine.MACHINE_LOGGER] == [
            f"client_id={token.partition('.')[0]} route={path} status=500",
        ], "Machine projection failure did not log its final status"


def test_machine_projection_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    provision(database)
    token = issue(database, fixture_volume().verify, utc_now)
    entered = Event()
    release = [Event(), Event()]
    lock = Lock()
    calls = 0
    init = read.Snapshot.__init__

    def hold(self: read.Snapshot, *args: Any) -> None:
        nonlocal calls
        with lock:
            index = calls
            calls += 1
            if calls == 2:
                entered.set()
        if index < 2:
            assert release[index].wait(20), "Projection barrier was not released"
        init(self, *args)

    monkeypatch.setattr(read.Snapshot, "__init__", hold)
    with client_for(database) as client, ThreadPoolExecutor(max_workers=2) as pool:
        def get() -> int:
            response: httpx.Response = client.get(PREFIX + "/nodes", headers=bearer(token))
            return response.status_code

        one, two = (pool.submit(get) for _ in range(2))
        try:
            assert entered.wait(20), "Two projections did not reach the barrier"
            assert get() == 429, "Third request was allowed to enter projection"
            assert calls == 2
            release[0].set()
            # Either worker may hold slot zero. Use the first completed projection as the release event.
            completed, _ = wait((one, two), timeout=20, return_when=FIRST_COMPLETED)
            assert len(completed) == 1 and next(iter(completed)).result() == 200
            assert get() == 200
        finally:
            for event in release:
                event.set()
        assert one.result(timeout=20) == two.result(timeout=20) == 200


ASSET_KEYS = {"id", "kind", "name"}
SOURCE_KEYS = {
    "id", "asset_id", "kind", "capability", "mode", "identity", "quality", "sample_at",
    "collected_at", "last_attempt_at", "failure", "reason_code",
}
NODE_KEYS = {"asset", "observation", "cpu", "memory", "bmc", "interfaces", "psus", "switches", "pdus"}


def test_machine_lag_membership(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    token = issue(database, fixture_volume().verify, utc_now)
    with client_for(database) as client:
        security = login(client, editor)
        relinked = client.patch(
            INVENTORY + "/links/network-compute", headers=write_headers(client, security),
            json={
                "kind": "ethernet", "confirmed": True, "evidence_note": "Synthetic LAG member",
                "a": {"asset_id": "fabric", "component_id": "p1"},
                "b": {"asset_id": "compute", "component_id": "eth0"},
            },
        )
        assert relinked.status_code == 200
        client.cookies.clear()
        networking = client.get(PREFIX + "/networking", headers=bearer(token))
        linked_node = client.get(PREFIX + "/nodes/compute", headers=bearer(token))
    assert networking.status_code == linked_node.status_code == 200
    network_switch, = networking.json()["switches"]
    linked_switch, = linked_node.json()["node"]["switches"]
    assert network_switch["asset"]["id"] == linked_switch["asset"]["id"] == "fabric"
    assert [port["id"] for port in linked_switch["ports"]] == ["p1"]
    expected = [{"id": "lag1", "label": "lag1", "member_ids": ["p1", "p2"]}]
    assert network_switch["lags"] == expected, "Networking lost the stored LAG membership"
    assert linked_switch["lags"] == expected, "Linked node lost the stored LAG membership"


def test_machine_cached_node_metrics(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    provision(database)
    driver = Driver(database)
    token = issue(database, fixture_volume().verify, driver.clock)
    asyncio.run(driver.tick())
    assert driver.calls["source-metrics"] == 1
    with client_for(database, driver.clock) as client:
        response = client.get(PREFIX + "/nodes/compute", headers=bearer(token))
    assert response.status_code == 200
    secure_response(response)
    detail = response.json()
    assert set(detail) == {"site", "node"}
    assert set(detail["site"]) == {"id", "name", "revision"}
    node = detail["node"]
    assert set(node) == NODE_KEYS
    assert set(node["asset"]) == ASSET_KEYS and node["asset"]["id"] == "compute"
    assert node["cpu"] == {"value": 24, "unit": "%"}, "Verified cached node CPU was lost"
    assert node["memory"] == {"value": 8589934592, "unit": "bytes"}, "Verified cached node memory was lost"
    assert node["bmc"] is None
    assert node["observation"] == {
        "id": "source-metrics", "asset_id": "compute", "kind": "metrics", "capability": "fixture",
        "mode": "synthetic", "identity": "verified", "quality": "fresh",
        "sample_at": "2026-12-05T12:00:00Z", "collected_at": "2026-12-05T12:00:01Z",
        "last_attempt_at": "2026-12-05T12:00:01Z", "failure": None, "reason_code": None,
    }
    check_switches(node["switches"])
    check_pdus(node["pdus"])
    for part in node["interfaces"] + node["psus"]:
        assert set(part) == {"id", "label", "link"}
        check_link(part["link"])


def test_machine_cached_node_bmc(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    token = issue(readers.database, LiveVolume(load_site(readers.site)).verify, readers.clock)
    with live_client(readers) as client:
        security = readers.signed_in(client)
        source = create_bmc(client, security, peer)
        enable(client, security, source["id"], 1, BMC_IDENTITY)
        client.cookies.clear()
        before_poll = peer.connections
        poll(readers)
        after_poll = peer.connections
        assert after_poll > before_poll, "The control poll did not reach the Redfish reader"
        response = client.get(f"{PREFIX}/nodes/{source['asset_id']}", headers=bearer(token))
        assert peer.connections == after_poll, "The cached BMC projection contacted the Redfish reader"
    assert response.status_code == 200
    secure_response(response)
    detail = response.json()
    assert set(detail) == {"site", "node"}
    assert set(detail["site"]) == {"id", "name", "revision"}
    node = detail["node"]
    assert set(node) == NODE_KEYS
    assert set(node["asset"]) == ASSET_KEYS and node["asset"]["id"] == source["asset_id"]
    bmc = node["bmc"]
    assert set(bmc) == {"observation", "power", "health"}
    assert bmc["power"] == {"value": "on", "unit": None}, "Verified cached BMC power was lost"
    assert bmc["health"] == {"value": "ok", "unit": None}, "Verified cached BMC health was lost"
    assert bmc["observation"] == {
        "id": source["id"], "asset_id": source["asset_id"], "kind": "bmc", "capability": "reader",
        "mode": "live", "identity": "verified", "quality": "fresh",
        "sample_at": None, "collected_at": "2026-12-05T12:00:01Z",
        "last_attempt_at": "2026-12-05T12:00:01Z", "failure": None, "reason_code": None,
    }


def check_link(link: dict[str, Any] | None) -> None:
    if link is not None:
        assert set(link) == {"id", "kind", "a", "b", "verified_at", "revision", "imported"}
        for endpoint in (link["a"], link["b"]):
            assert set(endpoint) == {"asset", "component_id"}
            assert set(endpoint["asset"]) == ASSET_KEYS


def check_switches(switches: list[dict[str, Any]]) -> None:
    for switch in switches:
        assert set(switch) == {"asset", "observation", "ports", "lags"}
        assert set(switch["asset"]) == ASSET_KEYS and set(switch["observation"]) == SOURCE_KEYS
        for port in switch["ports"]:
            assert set(port) == {"id", "speed", "vlans", "link"}, "Port disclosed fields outside the machine contract"
            assert set(port["speed"]) == set(port["vlans"]) == {"value", "unit"}
            check_link(port["link"])
        for lag in switch["lags"]:
            assert set(lag) == {"id", "label", "member_ids"}


def check_pdus(pdus: list[dict[str, Any]]) -> None:
    for pdu in pdus:
        assert set(pdu) == {"asset", "observation", "banks"}
        assert set(pdu["asset"]) == ASSET_KEYS and set(pdu["observation"]) == SOURCE_KEYS
        for bank in pdu["banks"]:
            assert set(bank) == {"id", "label", "outlets"}
            for outlet in bank["outlets"]:
                assert set(outlet) == {"id", "energized", "link"}
                assert set(outlet["energized"]) == {"value", "unit"}
                check_link(outlet["link"])


def test_machine_disclosure(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    port_label = "Serial 127.0.0.17 port"
    outlet_label = "Serial 127.0.0.18 outlet"
    pdu_identity = "SYNTH-MACHINE-PDU-IDENTITY"
    switch_identity = switch_table.IDENTITY
    switch_walk = switch_table.switch_walk()
    switch_walk[(*switch_table.IF_NAME, 100)] = port_label
    switch_sim = snmp_server(switch_walk)
    pdu_walk = load_walk(FIXTURES / "sentry-both.walk")
    pdu_walk[(*st4UnitProductSN, 1)] = pdu_identity
    pdu_walk[(*st4OutletID, 1, 1, 2)] = outlet_label
    pdu_walk[(*st4OutletState, 1, 1, 2)] = 1
    pdu_sim = snmp_server(pdu_walk)
    token = issue(readers.database, LiveVolume(load_site(readers.site)).verify, readers.clock)

    with live_client(readers) as client:
        security = readers.signed_in(client)
        sw, pdu = add_switch(client, security, switch_sim), add_pdu(client, security, pdu_sim)
        for source, identity in ((sw, switch_identity), (pdu, pdu_identity)):
            path = f"{READERS}/{source['id']}/discover"
            discovery = client.post(path, headers=security)
            assert discovery.status_code == 200 and identity in discovery.text
            enable(client, security, source["id"], 1, identity)
            binding, = query(readers.database, "SELECT object_id FROM source_bindings WHERE id = ?", source["id"])
            assert binding["object_id"] == identity

        def write(method: str, path: str, **body: Any) -> dict[str, Any]:
            response = client.request(method, INVENTORY + path, json=body, headers=write_headers(client, security))
            assert response.status_code in (200, 201), response.text
            result: dict[str, Any] = response.json()
            return result

        node = write("POST", "/assets", kind="node", name="Machine node")["id"]
        unused = write("POST", "/assets", kind="node", name="Retired node")["id"]
        write("PATCH", f"/assets/{unused}", retire=True)
        endpoints = {}
        for source, label, kind, link_kind in (
            (sw, port_label, "interface", "ethernet"), (pdu, outlet_label, "psu", "power_feed"),
        ):
            asset = source["asset_id"]
            part, = query(readers.database, "SELECT id, device_key FROM components WHERE asset_id = ? AND label = ?",
                          asset, label)
            assert part["device_key"] == label and part["id"] != label
            linked = write("POST", f"/assets/{node}/components", kind=kind, label=f"Linked {kind}")["id"]
            unlinked = write("POST", f"/assets/{node}/components", kind=kind, label=f"Unlinked {kind}")["id"]
            link = write(
                "POST", "/links", kind=link_kind, confirmed=True, evidence_note="Synthetic cable",
                a={"asset_id": asset, "component_id": part["id"]}, b={"asset_id": node, "component_id": linked},
            )
            endpoints[kind] = (part["id"], linked, unlinked, link["id"])
        before_poll = [len(sim.all_requests) for sim in (switch_sim, pdu_sim)]
        poll(readers)
        after_poll = [len(sim.all_requests) for sim in (switch_sim, pdu_sim)]
        assert all(after > before for before, after in zip(before_poll, after_poll, strict=True))
        client.cookies.clear()
        payloads = []
        for template in PATHS:
            response = client.get(PREFIX + template.replace("{node_id}", node), headers=bearer(token))
            assert response.status_code == 200
            secure_response(response)
            payloads.append(response.json())
        assert [len(sim.all_requests) for sim in (switch_sim, pdu_sim)] == after_poll
        for missing in (unused, "foreign-node"):
            assert client.get(PREFIX + f"/nodes/{missing}", headers=bearer(token)).status_code == 404

    networking, power, nodes, detail, sources = payloads
    for payload, keys in zip(payloads, ("switches", "pdus ups", "nodes", "node", "sources"), strict=True):
        assert set(payload) == {"site", *keys.split()}
        assert set(payload["site"]) == {"id", "name", "revision"}
    assert power["ups"] == []
    assert nodes["nodes"] == [{"id": node, "name": "Machine node", "kind": "node"}]
    public = detail["node"]
    assert set(public) == {
        "asset", "observation", "cpu", "memory", "bmc", "interfaces", "psus", "switches", "pdus",
    }
    assert public["asset"] == nodes["nodes"][0]
    assert set(public["cpu"]) == set(public["memory"]) == {"value", "unit"}
    assert public["observation"] is public["bmc"] is None
    check_switches(networking["switches"])
    check_switches(public["switches"])
    check_pdus(power["pdus"])
    check_pdus(public["pdus"])
    assert all(set(state) == SOURCE_KEYS for state in sources["sources"])
    for payload in payloads:
        body = json.dumps(payload)
        assert port_label not in body, "Disclosed stored port label"
        assert outlet_label not in body, "Disclosed stored outlet label"
        assert switch_identity not in body and pdu_identity not in body, "Disclosed stored binding identity"
        assert switch_table.MAC_M not in body, "Disclosed learned MAC"
    for group in (networking["switches"], public["switches"]):
        switch, = group
        port_id, node_id, _, link_id = endpoints["interface"]
        port, = [p for p in switch["ports"] if p["id"] == port_id]
        assert port["speed"] == {"value": 10000, "unit": "Mbps"}
        assert port["vlans"]["value"] == [10]
        assert (port["link"]["a"]["component_id"], port["link"]["b"]["component_id"]) == (port_id, node_id)
        assert port["link"]["id"] == link_id
    for group in (power["pdus"], public["pdus"]):
        pdu_view, = group
        outlet_id, node_id, _, link_id = endpoints["psu"]
        outlet, = [o for bank in pdu_view["banks"] for o in bank["outlets"] if o["id"] == outlet_id]
        assert outlet["energized"] == {"value": True, "unit": None}
        assert (outlet["link"]["a"]["component_id"], outlet["link"]["b"]["component_id"]) == (outlet_id, node_id)
        assert outlet["link"]["id"] == link_id
    for kind, parts in (("interface", public["interfaces"]), ("psu", public["psus"])):
        _, linked, unlinked, link_id = endpoints[kind]
        assert all(set(part) == {"id", "label", "link"} for part in parts)
        assert {part["id"]: None if not part["link"] else part["link"]["id"] for part in parts} == {
            linked: link_id, unlinked: None,
        }
        for part in parts:
            check_link(part["link"])
    assert {state["id"] for state in sources["sources"]} == {sw["id"], pdu["id"]}
    for state in sources["sources"]:
        assert set(state) == SOURCE_KEYS
        assert state["identity"] == "verified" and state["quality"] == "fresh"
