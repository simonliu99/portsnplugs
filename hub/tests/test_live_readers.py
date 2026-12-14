import asyncio
import errno
import ipaddress
import json
import os
import pty
import re
import select
import signal
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from contextlib import closing, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from queue import Queue
from threading import Thread
from time import monotonic
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from hub import app as app_module
from hub import cli
from hub import live as readers
from hub.audit import write as audit
from hub.db import connect, transaction
from hub.inventory.seed import export_seed
from hub.models import stamp
from hub.readers.device import Found, Target
from hub.readers.refresh import Refresh
from hub.tests.readers import READERS, ReaderCase, Simulators, body, create, enable, reader_site
from hub.tests.support import (
    INVENTORY,
    LIVE_FIXTURES,
    ORIGIN,
    Account,
    TestClock,
    cli_argv,
    live_cli_argv,
    live_client,
    live_seeded,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_backup import RECIPIENT
from hub.tests.test_backup import staged_files as staged_files
from hub.tests.test_export import portable_rows

SW1, SW2 = "source-sw-1", "source-sw-2"
SERIAL1, SERIAL2 = "SYNTH-0001", "SYNTH-0002"
OPERATOR = "live-operator"
PROVENANCE = "Invented switch capture"
PORT = {"id": "p3", "speed_mbps": 1000, "vlans": [20], "macs": ["02:00:00:00:00:01"]}
BINDINGS = """
    SELECT id, asset_id, object_id, generation, suspended, restore_inhibited, manifest_digest
    FROM source_bindings ORDER BY id
"""
OBSERVATIONS = "SELECT * FROM observations ORDER BY source_id"
LINKS = "SELECT * FROM links ORDER BY id"
AUDIT = "SELECT * FROM audit_events ORDER BY id"


def rows(database: Path, query: str, *parameters: object) -> list[sqlite3.Row]:
    with closing(connect(database)) as conn:
        return conn.execute(query, parameters).fetchall()


def execute(database: Path, query: str, *parameters: object) -> None:
    with closing(connect(database)) as conn:
        conn.execute(query, parameters)


def audit_delta(database: Path, before: list[sqlite3.Row]) -> list[sqlite3.Row]:
    after = rows(database, AUDIT)
    assert after[:len(before)] == before
    return after[len(before):]


def detail(event: sqlite3.Row) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(event["after_json"])
    return parsed


def assert_refused_event(event: sqlite3.Row, action: str, code: str) -> None:
    assert (event["action"], event["actor_kind"], event["actor_label"]) == (action, "host", OPERATOR)
    after = detail(event)
    assert (after["outcome"], after["code"]) == ("refused", code)


def invoke(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected: int = 0,
) -> str:
    monkeypatch.setattr(sys, "argv", argv[2:])
    capsys.readouterr()
    status: object = 0
    try:
        cli.main()
    except SystemExit as error:
        status = error.code
    output = capsys.readouterr()
    assert status == expected, output.err
    return output.out if expected == 0 else output.err


@dataclass
class LiveCase:
    database: Path
    site: Path
    clock: TestClock
    monkeypatch: pytest.MonkeyPatch
    capsys: pytest.CaptureFixture[str]

    def run(self, *arguments: str, expected: int = 0) -> str:
        return invoke(
            self.monkeypatch, self.capsys, live_cli_argv(self.database, self.site, *arguments), expected,
        )

    def commission(self, source_id: str = SW1, *, refusal: str | None = None) -> None:
        self.reader("commission", source_id, refusal=refusal)

    def import_snapshot(self, path: Path, source_id: str = SW1, *, refusal: str | None = None) -> None:
        self.reader("import-snapshot", source_id, "--file", str(path), refusal=refusal)

    def reader(self, action: str, source: str, *arguments: str, refusal: str | None = None) -> None:
        output = self.run("readers", action, source, *arguments, "--operator", OPERATOR,
                          expected=0 if refusal is None else 1)
        if refusal is not None:
            assert output.strip() == f"Refused: {refusal}"

    def client(self) -> TestClient:
        return live_client(self.database, self.clock, site=self.site)

    def capture(self, name: str, captured_at: datetime | None, source_id: str = SW1, **changes: object) -> Path:
        path = self.site.with_name(name + ".json")
        path.write_text(json.dumps({
            "format": "portsnplugs.switch-snapshot/1",
            "source_id": source_id,
            "identity": SERIAL1 if source_id == SW1 else SERIAL2,
            "captured_at": stamp(captured_at) if captured_at is not None else None,
            "provenance": PROVENANCE,
            "ports": [PORT],
            **changes,
        }))
        return path


@pytest.fixture
def live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> LiveCase:
    database, site = live_seeded(tmp_path)
    clock = TestClock()
    monkeypatch.setattr(cli, "utc_now", clock)
    monkeypatch.delenv("PORTSNPLUGS_FIXTURE", raising=False)
    return LiveCase(database, site, clock, monkeypatch, capsys)


def site_document(site: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(site.read_bytes())
    return document


def change_source(site: Path, source_id: str = SW1, **changes: object) -> None:
    document = site_document(site)
    entry = next(source for source in document["sources"] if source["id"] == source_id)
    entry.update(changes)
    site.write_text(json.dumps(document))


def digest(site: Path, source_id: str = SW1) -> str:
    document = site_document(site)
    entry = next(source for source in document["sources"] if source["id"] == source_id)
    canonical = json.dumps({"site_id": document["site_id"], "source": entry},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(canonical.encode()).hexdigest()


def api(client: TestClient, path: str) -> dict[str, Any]:
    response = client.get("/api/v1/" + path)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    body: dict[str, Any] = response.json()
    assert isinstance(body, dict)
    return body


def switch(client: TestClient, asset_id: str = "sw-1") -> dict[str, Any]:
    result: dict[str, Any] = next(item for item in api(client, "networking")["switches"]
                                  if item["asset"]["id"] == asset_id)
    return result


def port(client: TestClient) -> dict[str, Any]:
    result: dict[str, Any] = next(item for item in switch(client)["ports"] if item["id"] == "p3")
    return result


def assert_previous_capture_hidden(client: TestClient) -> None:
    result = switch(client)
    assert result["observation"] is None or result["observation"]["sample_at"] is None
    sampled_port = next(item for item in result["ports"] if item["id"] == "p3")
    assert sampled_port["speed"]["value"] is None


def assert_seeded_inventory(database: Path) -> None:
    assert rows(database, BINDINGS) == rows(database, OBSERVATIONS) == []
    assert [tuple(row) for row in rows(database, "SELECT id, kind FROM assets ORDER BY id")] == [
        ("host-1", "node"), ("sw-1", "switch"), ("sw-2", "switch"),
    ]
    assert [tuple(row) for row in rows(database, "SELECT asset_id, id, kind FROM components ORDER BY 1, 2")] == [
        ("host-1", "eth0", "interface"),
        *((asset_id, part_id, "port") for asset_id in ("sw-1", "sw-2") for part_id in ("p1", "p2", "p3")),
    ]
    link, = rows(database, LINKS)
    assert link["id"] == "cable-net-1"
    assert {(link["a_asset"], link["a_component"]), (link["b_asset"], link["b_component"])} == {
        ("sw-1", "p3"), ("host-1", "eth0"),
    }
    assert link["verification_source"] and link["verified_at"] and link["ended_at"] is None


def test_live_profile_cli_and_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    site, database = tmp_path / "site.json", tmp_path / "inventory.db"
    site.write_bytes((LIVE_FIXTURES / site.name).read_bytes())
    site.chmod(0o644)
    argv = live_cli_argv(database, site)
    assert "not allowed with argument" in invoke(monkeypatch, capsys, [*argv, "--fixture", "dual", "init"], 2)
    assert not database.exists()
    clock = TestClock()
    monkeypatch.setattr(cli, "utc_now", clock)
    invoke(monkeypatch, capsys, [*argv, "init"])
    invoke(monkeypatch, capsys, [*argv, "seed", "--file", str(LIVE_FIXTURES / "seed.yaml"), "--operator", OPERATOR])
    assert tuple(rows(database, "SELECT id, name, profile FROM site")[0]) == (
        "example-live", site_document(site)["name"], "live:example-live",
    )
    assert_seeded_inventory(database)

    account = provision(database)
    monkeypatch.setenv("PORTSNPLUGS_SITE", str(site))
    monkeypatch.setenv("PORTSNPLUGS_FIXTURE", "dual")
    with pytest.raises(ValueError, match=r"(?i)(fixture.*site|site.*fixture)"):
        with TestClient(app_module.create_app(database=database, origin=ORIGIN, clock=clock), base_url=ORIGIN):
            pytest.fail("App started with concurrent site and fixture selections")
    monkeypatch.delenv("PORTSNPLUGS_FIXTURE")
    with TestClient(app_module.create_app(database=database, origin=ORIGIN, clock=clock), base_url=ORIGIN) as client:
        login(client, account)
        assert api(client, "sources")["sources"] == []
        node = api(client, "nodes/host-1")["node"]
        assert port(client)["link"] == node["switches"][0]["ports"][0]["link"]
        assert port(client)["link"]["id"] == "cable-net-1"

    demo = seeded(tmp_path / "demo")
    assert "site or profile" in invoke(monkeypatch, capsys, cli_argv(database, "accounts", "disable",
                                                                   account.username, "--operator", OPERATOR), 1)
    assert "site or profile" in invoke(
        monkeypatch, capsys, live_cli_argv(demo, site, "accounts", "disable", account.username, "--operator", OPERATOR),
        1,
    )


@pytest.mark.parametrize(
    "problem", ["permissions", "symlink", "oversize", "duplicate-key", "adapter", "identity", "reader-prefix"],
)
def test_live_profile_loader(live: LiveCase, problem: str) -> None:
    site = live.site
    if problem == "permissions":
        site.chmod(0o664)
    elif problem == "symlink":
        target = site.with_name("target-site.json")
        site.rename(target)
        site.symlink_to(target)
    elif problem == "oversize":
        site.write_bytes(site.read_bytes().ljust(64 * 1024 + 1))
    elif problem == "duplicate-key":
        raw = site.read_text().lstrip()
        site.write_text('{"site_id":"example-live",' + raw[1:])
    elif problem == "adapter":
        change_source(site, adapter="snmp")
    elif problem == "reader-prefix":
        change_source(site, SW2, id="rs-000000000001")
    else:
        change_source(site, SW2, identity=SERIAL1)
    # Use a fresh database so an existing file cannot mask a permissive loader.
    database = site.with_name("fresh.db")
    invoke(live.monkeypatch, live.capsys, live_cli_argv(database, site, "init"), 1)
    assert not database.exists()


def test_live_export_does_not_reconcile(live: LiveCase) -> None:
    live.commission()
    live.import_snapshot(live.capture("c1", live.clock()))
    change_source(live.site, ports=["p1", "p3"])
    database = live.database
    binding, = rows(database, BINDINGS)
    assert binding["suspended"] == 0 and binding["manifest_digest"] != digest(live.site)
    observed, = rows(database, OBSERVATIONS)
    before = rows(database, AUDIT)
    output = live.site.with_name("exported.yaml")
    live.run("export", "--operator", OPERATOR, "--file", str(output))
    assert rows(database, BINDINGS) == [binding]
    assert rows(database, OBSERVATIONS) == [observed]
    exported, = audit_delta(database, before)
    assert (exported["action"], exported["actor_kind"], exported["actor_label"]) == ("export", "host", OPERATOR)
    before.append(exported)

    data = yaml.safe_load(output.read_bytes())
    assert (data["schema_version"], data["site_id"], data["sources"]) == (1, "example-live", [])
    target = live.site.parent / "rebuilt" / "inventory.db"
    argv = live_cli_argv(target, live.site)
    invoke(live.monkeypatch, live.capsys, [*argv, "init"])
    invoke(live.monkeypatch, live.capsys, [*argv, "seed", "--operator", OPERATOR, "--file", str(output)])
    assert_seeded_inventory(target)
    with closing(connect(database)) as source, closing(connect(target)) as rebuilt:
        assert portable_rows(rebuilt) == portable_rows(source)

    checked: list[tuple[bool, bool]] = []

    def watch_export(
        database: Path, path: Path, operator: str, now: datetime,
        verify_site: Callable[[sqlite3.Connection], sqlite3.Row],
        *,
        for_web: bool = False,
    ) -> None:
        def watch_verifier(conn: sqlite3.Connection) -> sqlite3.Row:
            checked.append((conn.in_transaction, for_web))
            return verify_site(conn)

        export_seed(database, path, operator, now, watch_verifier, for_web=for_web)

    live.monkeypatch.setattr(cli, "export_seed", watch_export)
    document = site_document(live.site)
    wrong_site = live.site.with_name("other-site.json")
    wrong_site.write_text(json.dumps({**document, "site_id": "example-other"}))
    wrong_site.chmod(0o644)
    unpublished = live.site.with_name("unpublished.yaml")
    for options in ((), ("--for-web",)):
        invoke(
            live.monkeypatch, live.capsys,
            live_cli_argv(database, wrong_site, "export", "--operator", OPERATOR, "--file", str(unpublished), *options),
            1,
        )
        assert not unpublished.exists()
    assert checked == [(True, False), (True, True)]
    assert audit_delta(database, before) == []


def expected_binding(site: Path, generation: int = 1, suspended: int = 0) -> tuple[object, ...]:
    return (SW1, "sw-1", SERIAL1, generation, suspended, 0, digest(site))


def test_live_commission_generations(live: LiveCase) -> None:
    database = live.database
    live.commission()
    assert [tuple(row) for row in rows(database, BINDINGS)] == [expected_binding(live.site)]
    with pytest.raises(sqlite3.IntegrityError, match="source binding association is immutable"):
        execute(database, "UPDATE source_bindings SET object_id = ? WHERE id = ?", SERIAL2, SW1)

    change_source(live.site, ports=["p1", "p3"])
    with live.client():
        row, = rows(database, BINDINGS)
        assert (row["generation"], row["suspended"]) == (2, 1)
    live.commission()
    assert [tuple(row) for row in rows(database, BINDINGS)] == [expected_binding(live.site, 3)]

    execute(database, "UPDATE source_bindings SET restore_inhibited = 1 WHERE id = ?", SW1)
    live.commission()
    binding = rows(database, BINDINGS)
    assert [tuple(row) for row in binding] == [expected_binding(live.site, 4)]
    before = rows(database, AUDIT)
    live.commission(refusal="already_active")
    assert rows(database, BINDINGS) == binding
    refused, = audit_delta(database, before)
    assert_refused_event(refused, "readers.commission", "already_active")


@pytest.mark.parametrize(("reason", "code"), [
    ("absent-asset", "asset_unavailable"),
    ("retired-asset", "asset_unavailable"),
    ("non-switch", "asset_unavailable"),
    ("unknown-port", "port_unavailable"),
    ("retired-port", "port_unavailable"),
    ("non-port", "port_unavailable"),
])
def test_live_commission_inventory_refusal(live: LiveCase, reason: str, code: str) -> None:
    database = live.database
    retired = stamp(live.clock())
    if reason == "absent-asset":
        change_source(live.site, asset_id="sw-9")
    elif reason == "retired-asset":
        execute(database, "UPDATE assets SET retired_at = ? WHERE id = 'sw-1'", retired)
    elif reason == "non-switch":
        change_source(live.site, asset_id="host-1", ports=["eth0"])
    elif reason == "unknown-port":
        change_source(live.site, ports=["p1", "p9"])
    elif reason == "retired-port":
        execute(database, "UPDATE components SET retired_at = ? WHERE asset_id = 'sw-1' AND id = 'p2'", retired)
    else:
        execute(database, "INSERT INTO components (asset_id, id, kind, label) VALUES ('sw-1','p9','lag','LAG')")
        change_source(live.site, ports=["p1", "p9"])
    assert rows(database, BINDINGS) == []
    before = rows(database, AUDIT)
    live.commission(refusal=code)
    assert rows(database, BINDINGS) == []
    refused, = audit_delta(database, before)
    assert_refused_event(refused, "readers.commission", code)
    if reason == "absent-asset":
        assert detail(refused)["asset_id"] is None
        assert rows(database, "SELECT * FROM audit_event_assets WHERE event_id = ?", refused["id"]) == []


@pytest.mark.parametrize("code", ["drift_suspended", "port_unavailable", "association_changed"])
def test_live_drift_refusal(live: LiveCase, code: str) -> None:
    database = live.database
    for source in (SW1, SW2):
        live.commission(source)
        live.import_snapshot(live.capture(f"c1-{source}", live.clock(), source), source)
    account = provision(database)
    with live.client() as client:
        login(client, account)
        for asset_id in ("sw-1", "sw-2"):
            assert switch(client, asset_id)["observation"]["quality"] == "fresh"
    original = live.site.read_bytes()
    drifted = expected_binding(live.site, 2, 1)
    _, second_binding = rows(database, BINDINGS)
    observations = rows(database, OBSERVATIONS)
    assert [(row["source_id"], row["generation"]) for row in observations] == [(SW1, 1), (SW2, 1)]
    before = rows(database, AUDIT)

    if code == "association_changed":
        change_source(live.site, identity="SYNTH-0009")
    else:
        change_source(live.site, ports=["p1", "p3" if code == "drift_suspended" else "p9"])
    output = live.run("readers", "commission", SW1, "--operator", OPERATOR, expected=1)
    first, second = rows(database, BINDINGS)
    assert tuple(first) == drifted
    assert second == second_binding
    assert rows(database, OBSERVATIONS) == observations
    drift, refused = audit_delta(database, before)
    assert (drift["action"], drift["actor_kind"], drift["actor_label"], detail(drift)["source_ids"]) == (
        "readers.drift", "host", OPERATOR, [SW1],
    )
    assert output.strip() == f"Refused: {code}"
    assert_refused_event(refused, "readers.commission", code)

    if code == "drift_suspended":
        live.commission()
        first, second = rows(database, BINDINGS)
        assert tuple(first) == expected_binding(live.site, 3)
        assert second == second_binding
        assert rows(database, OBSERVATIONS) == observations
    else:
        live.site.write_bytes(original)
    with live.client() as client:
        login(client, account)
        assert switch(client, "sw-2")["observation"]["quality"] == "fresh"
        if code == "drift_suspended":
            assert_previous_capture_hidden(client)
            live.clock.advance(1)
            live.import_snapshot(live.capture("c2", live.clock()))
            assert switch(client)["observation"]["quality"] == "fresh"
        else:
            assert switch(client)["observation"] is None


@pytest.mark.parametrize("operation", ["commission", "import"])
def test_live_audit_failure_rolls_back(live: LiveCase, operation: str) -> None:
    live.commission(SW2)
    if operation == "import":
        live.commission()
    change_source(live.site, SW2, ports=["p1", "p3"])
    database = live.database
    bindings = rows(database, BINDINGS)
    observations = rows(database, OBSERVATIONS)
    events = rows(database, AUDIT)
    links = rows(database, "SELECT * FROM audit_event_assets ORDER BY 1, 2")
    hits: list[str] = []
    append = audit.append
    c1 = live.capture("c1", live.clock())

    def fail_accepted(conn: sqlite3.Connection, actor: audit.Actor, now: datetime, event: audit.Event) -> None:
        if isinstance(event, (audit.CommissionEvent, audit.SnapshotEvent)) and event.outcome == "accepted":
            assert event.source_id == SW1
            assert conn.in_transaction
            binding1, binding2 = conn.execute(BINDINGS).fetchall()
            assert binding2["id"] == SW2 and (binding2["generation"], binding2["suspended"]) == (2, 1)
            assert tuple(binding1) == expected_binding(live.site)
            if operation == "import":
                assert isinstance(event, audit.SnapshotEvent)
                observed, = conn.execute(OBSERVATIONS).fetchall()
                assert (observed["source_id"], observed["generation"], observed["sample_at"]) == (
                    SW1, 1, stamp(live.clock()),
                )
            else:
                assert isinstance(event, audit.CommissionEvent)
            hits.append(operation)
            raise sqlite3.IntegrityError("Injected accepted audit write failure")
        append(conn, actor, now, event)

    live.monkeypatch.setattr(audit, "append", fail_accepted)
    arguments = ("commission", SW1) if operation == "commission" else ("import-snapshot", SW1, "--file", str(c1))
    assert live.run("readers", *arguments, "--operator", OPERATOR, expected=1).startswith("Command refused:")
    assert hits == [operation]
    assert rows(database, BINDINGS) == bindings
    assert rows(database, OBSERVATIONS) == observations
    assert rows(database, AUDIT) == events
    assert rows(database, "SELECT * FROM audit_event_assets ORDER BY 1, 2") == links


def test_live_import_acceptance(live: LiveCase) -> None:
    live.commission()
    before_links = rows(live.database, LINKS)
    undated = live.capture("undated", None)
    live.import_snapshot(undated)
    first, = rows(live.database, OBSERVATIONS)
    assert first["source_id"] == SW1 and first["sample_at"] is None
    live.clock.advance(1)
    captured = live.clock() - timedelta(seconds=100)
    path = live.capture("dated", captured)
    live.import_snapshot(path)
    observed, = rows(live.database, OBSERVATIONS)
    now = stamp(live.clock())
    assert dict(observed) == {
        "source_id": SW1, "generation": 1, "last_attempt_at": now, "clock_high_water_at": now,
        "collected_at": now, "sample_at": stamp(captured),
        "sample_json": json.dumps({"sample": {"kind": "switch", "ports": [PORT]}, "provenance": PROVENANCE}),
        "failure": None, "identity_mismatch": 0, "time_uncertain": 0, "consecutive_failures": 0,
    }
    assert rows(live.database, LINKS) == before_links


@pytest.mark.parametrize(("variant", "code"), [
    ("unknown_source", "unknown_source"),
    ("not_commissioned", "not_commissioned"),
    ("drift_suspended", "drift_suspended"),
    ("suspended", "ineligible"),
    ("inhibited", "ineligible"),
    ("retired_asset", "ineligible"),
    ("too_large", "too_large"),
    ("bad_format", "invalid_snapshot"),
    ("duplicate_key", "invalid_snapshot"),
    ("duplicate_port", "invalid_snapshot"),
    ("source_mismatch", "source_mismatch"),
    ("identity_mismatch", "identity_mismatch"),
    ("unmapped_port", "unmapped_port"),
    ("clock_behind", "clock_behind"),
    ("future_capture", "future_capture"),
    ("not_newer", "not_newer"),
    ("undated_replacement", "undated_replacement"),
])
def test_live_import_refusals(live: LiveCase, variant: str, code: str) -> None:
    c1 = live.capture("c1", live.clock())
    source_id = "source-absent" if variant == "unknown_source" else SW1
    if variant != "not_commissioned":
        live.commission()
        live.import_snapshot(c1)
        assert len(rows(live.database, OBSERVATIONS)) == 1
    database = live.database
    live.clock.advance(1)
    captured = live.clock()
    changes: dict[str, object] = {}
    if variant == "drift_suspended":
        change_source(live.site, ports=["p1", "p3"])
    elif variant == "suspended":
        execute(database, "UPDATE source_bindings SET suspended = 1 WHERE id = ?", SW1)
    elif variant == "inhibited":
        execute(database, "UPDATE source_bindings SET restore_inhibited = 1 WHERE id = ?", SW1)
    elif variant == "retired_asset":
        execute(database, "UPDATE assets SET retired_at = ? WHERE id = 'sw-1'", stamp(captured))
    elif variant == "bad_format":
        changes["format"] = "portsnplugs.switch-snapshot/2"
    elif variant == "duplicate_port":
        changes["ports"] = [PORT, PORT]
    elif variant == "identity_mismatch":
        changes["identity"] = SERIAL2
    elif variant == "unmapped_port":
        changes["ports"] = [{**PORT, "id": "p9"}]
    elif variant == "clock_behind":
        live.clock.advance(-2)
    elif variant == "future_capture":
        tolerance = site_document(live.site)["sources"][0]["future_tolerance_seconds"]
        captured = live.clock() + timedelta(seconds=tolerance + 1)

    path = live.capture("c2", None if variant == "undated_replacement" else captured,
                        SW2 if variant == "source_mismatch" else SW1, **changes)
    if variant == "too_large":
        path.write_bytes(path.read_bytes().ljust(1024 * 1024 + 1))
    elif variant == "duplicate_key":
        path.write_text(f'{{"source_id":"{SW1}",' + path.read_text()[1:])
    elif variant == "not_newer":
        path = c1

    observations = rows(database, OBSERVATIONS)
    links = rows(database, LINKS)
    before = rows(database, AUDIT)
    live.import_snapshot(path, source_id, refusal=code)
    assert rows(database, OBSERVATIONS) == observations
    assert rows(database, LINKS) == links
    actions = audit_delta(database, before)
    assert [item["action"] for item in actions] == (
        ["readers.drift", "readers.import"] if variant == "drift_suspended" else ["readers.import"]
    )
    assert_refused_event(actions[-1], "readers.import", code)


def insert_guard_rows(live: LiveCase, asset_id: str, object_id: str) -> None:
    now = stamp(live.clock())
    sample = json.dumps({"sample": {"kind": "switch", "ports": [PORT]}, "provenance": PROVENANCE})
    with closing(connect(live.database)) as conn, transaction(conn, write=True):
        conn.execute(
            """
            INSERT INTO source_bindings
                (id, asset_id, object_id, generation, suspended, restore_inhibited, manifest_digest)
            VALUES (?, ?, ?, 1, 0, 0, ?)
            """,
            (SW1, asset_id, object_id, digest(live.site)),
        )
        conn.execute(
            """
            INSERT INTO observations
                (source_id, generation, last_attempt_at, clock_high_water_at, collected_at, sample_at,
                 sample_json, failure, identity_mismatch, time_uncertain, consecutive_failures)
            VALUES (?, 1, ?, ?, ?, ?, ?, NULL, 0, 0, 0)
            """,
            (SW1, now, now, now, now, sample),
        )


@pytest.mark.parametrize("timestamp", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_live_import_unrepresentable_capture_time(live: LiveCase, timestamp: str) -> None:
    live.commission()
    live.commission(SW2)
    database = live.database
    first, second = rows(database, BINDINGS)
    change_source(live.site, SW2, ports=["p1", "p3"])
    path = live.capture("utc-boundary", None)
    document = json.loads(path.read_bytes())
    document["captured_at"] = timestamp
    path.write_text(json.dumps(document))

    observed = rows(database, OBSERVATIONS)
    links = rows(database, LINKS)
    before = rows(database, AUDIT)
    try:
        live.import_snapshot(path, refusal="invalid_snapshot")
    except OverflowError:
        pytest.fail("CLI raised OverflowError instead of returning Refused: invalid_snapshot")

    assert rows(database, OBSERVATIONS) == observed == []
    assert rows(database, LINKS) == links
    assert [tuple(row) for row in rows(database, BINDINGS)] == [
        tuple(first), (SW2, "sw-2", SERIAL2, 2, 1, 0, second["manifest_digest"]),
    ]
    drift, refusal = audit_delta(database, before)
    assert (drift["action"], drift["actor_kind"], drift["actor_label"], detail(drift)["source_ids"]) == (
        "readers.drift", "host", OPERATOR, [SW2],
    )
    assert_refused_event(refusal, "readers.import", "invalid_snapshot")

    document["captured_at"] = live.clock().astimezone(timezone(timedelta(hours=-8))).isoformat()
    path.write_text(json.dumps(document))
    live.import_snapshot(path)
    accepted, = rows(database, OBSERVATIONS)
    assert accepted["sample_at"] == stamp(live.clock())


def test_live_import_guard(live: LiveCase) -> None:
    with live.client():
        insert_guard_rows(live, "sw-1", SERIAL2)
        database = live.database
        observed, = rows(database, OBSERVATIONS)
        before = rows(database, AUDIT)
        live.import_snapshot(live.capture("valid", live.clock()), refusal="drift_suspended")
        assert rows(database, OBSERVATIONS) == [observed]
        assert [tuple(row) for row in rows(database, BINDINGS)] == [
            (SW1, "sw-1", SERIAL2, 2, 1, 0, digest(live.site)),
        ]
        drift, refused = audit_delta(database, before)
        assert drift["action"] == "readers.drift" and detail(drift)["source_ids"] == [SW1]
        assert_refused_event(refused, "readers.import", "drift_suspended")


def test_live_read_age_and_lineage(live: LiveCase) -> None:
    live.commission()
    live.commission(SW2)
    account = provision(live.database, "editor")
    with live.client() as client:
        login(client, account)
        link = port(client)["link"]
        assert link["id"] == "cable-net-1"
        collected = live.clock()
        c1_time = collected - timedelta(seconds=100)
        c1 = live.capture("c1", c1_time)
        live.import_snapshot(c1)
        result = switch(client)["observation"]
        assert (result["mode"], result["capability"], result["identity"], result["quality"]) == (
            "captured_snapshot", "snapshot", "attested", "fresh",
        )
        assert datetime.fromisoformat(result["sample_at"]) == c1_time
        assert datetime.fromisoformat(result["collected_at"]) == collected
        assert result["provenance"] == PROVENANCE
        sample = port(client)
        assert sample["speed"] == {"value": 1000, "unit": "Mbps", "reason": None}
        assert sample["vlans"]["value"] == PORT["vlans"]
        assert sample["macs"]["value"] == PORT["macs"]
        assert sample["link"] == link
        freshness = site_document(live.site)["sources"][0]["freshness_seconds"]
        live.clock.now = c1_time + timedelta(seconds=freshness + 1)
        assert collected + timedelta(seconds=freshness) > live.clock()
        client.cookies.clear()
        login(client, account)
        assert switch(client)["observation"]["quality"] == "stale"

        c2_time = live.clock()
        c2 = live.capture("c2", c2_time)
        live.import_snapshot(c2)
        new = switch(client)["observation"]
        assert new["quality"] == "fresh"
        assert datetime.fromisoformat(new["sample_at"]) == c2_time
        assert port(client)["link"] == link
        recorded, = rows(live.database, OBSERVATIONS)
        assert recorded["generation"] == 1
        body = api(client, "audit?limit=100")
        assert body["next_cursor"] is None
        accepted = sorted(
            (event for event in body["events"] if event["action"] == "readers.import"),
            key=lambda event: event["id"],
        )
        assert [
            (item["after"]["outcome"], item["after"]["generation"],
             datetime.fromisoformat(item["after"]["captured_at"]), item["after"]["file_sha256"])
            for item in accepted
        ] == [("accepted", 1, time, sha256(path.read_bytes()).hexdigest())
              for time, path in ((c1_time, c1), (c2_time, c2))]

        live.import_snapshot(live.capture("undated", None, SW2), SW2)
        undated = switch(client, "sw-2")["observation"]
        assert (undated["quality"], undated["reason"], undated["sample_at"]) == (
            "unknown", "Snapshot capture time is unknown", None,
        )


@pytest.mark.parametrize("guard", ["identity", "asset", "ports", "digest"])
def test_live_read_guard(live: LiveCase, guard: str) -> None:
    database = live.database
    account = provision(database)
    with live.client() as client:
        login(client, account)
        if guard == "identity":
            insert_guard_rows(live, "sw-1", SERIAL2)
        elif guard == "asset":
            insert_guard_rows(live, "sw-2", SERIAL1)
        else:
            live.commission()
            live.import_snapshot(live.capture("valid", live.clock()))
            assert switch(client)["observation"]["quality"] == "fresh"
            if guard == "ports":
                execute(database, "UPDATE components SET retired_at = ? WHERE asset_id = 'sw-1' AND id = 'p2'",
                        stamp(live.clock()))
            else:
                execute(database, "UPDATE source_bindings SET manifest_digest = ? WHERE id = ?", "0" * 64, SW1)
        binding, = rows(database, BINDINGS)
        observation, = rows(database, OBSERVATIONS)
        assert binding["generation"] == observation["generation"] == 1
        assert binding["suspended"] == binding["restore_inhibited"] == 0
        assert switch(client)["observation"] is None
        if guard == "asset":
            assert switch(client, "sw-2")["observation"] is None


@pytest.mark.parametrize("retired", ["port", "switch"])
def test_live_retirement(live: LiveCase, retired: str) -> None:
    database = live.database
    live.commission()
    path = live.capture("c1", live.clock())
    live.import_snapshot(path)
    editor = provision(database, "editor")
    with live.client() as client:
        actor = login(client, editor)
        assert switch(client)["observation"]["quality"] == "fresh"
        suffix = "/components/p2" if retired == "port" else ""
        response = client.patch(f"{INVENTORY}/assets/sw-1{suffix}", json={"retire": True},
                                headers=write_headers(client, actor))
        assert response.status_code == 200, response.text
        binding, = rows(database, BINDINGS)
        assert binding["generation"] == 2
        if retired == "port":
            assert switch(client)["observation"] is None
            live.import_snapshot(path, refusal="ineligible")
        else:
            assert binding["suspended"] == 1


def test_live_transition(live: LiveCase) -> None:
    database = live.database
    account = provision(database)
    observed_path = live.capture("c1", live.clock())
    original = live.site.read_bytes()
    initial_digest = digest(live.site)
    with live.client() as client:
        login(client, account)
        live.commission()
        live.import_snapshot(observed_path)
        assert switch(client)["observation"]["quality"] == "fresh"
    before = rows(database, AUDIT)
    change_source(live.site, ports=["p1", "p3"])
    with live.client():
        assert [tuple(row) for row in rows(database, BINDINGS)] == [
            (SW1, "sw-1", SERIAL1, 2, 1, 0, initial_digest),
        ]
        drift, = audit_delta(database, before)
        assert (drift["action"], drift["actor_kind"], drift["actor_label"], detail(drift)["source_ids"]) == (
            "readers.drift", "host", "hub-startup", [SW1],
        )

    live.site.write_bytes(original)
    with live.client() as client:
        login(client, account)
        row, = rows(database, BINDINGS)
        assert (row["generation"], row["suspended"]) == (2, 1)
        assert switch(client)["observation"] is None
        live.commission()
        assert [tuple(row) for row in rows(database, BINDINGS)] == [expected_binding(live.site, 3)]
        assert_previous_capture_hidden(client)
        live.import_snapshot(observed_path, refusal="not_newer")


def test_live_transition_locks_before_site_load(live: LiveCase) -> None:
    load_real = readers.load_site
    connections: list[tuple[sqlite3.Connection, list[str]]] = []
    loads: list[Path] = []

    def watch_connect(database: Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
        connection = connect(database, check_same_thread=check_same_thread)
        trace: list[str] = []
        connection.set_trace_callback(trace.append)
        connections.append((connection, trace))
        return connection

    def watch_load(path: Path) -> readers.LiveSite:
        opened: list[tuple[bool, list[str]]] = []
        for connection, trace in connections:
            try:
                in_transaction = connection.in_transaction
            except sqlite3.ProgrammingError:
                continue
            opened.append((in_transaction, trace))
        assert len(opened) == 1, "Site load requires exactly one open reader connection"
        in_transaction, trace = opened[0]
        assert in_transaction, "Site loaded before the reader write transaction"
        assert "BEGIN IMMEDIATE" in [" ".join(statement.upper().split()) for statement in trace]
        loads.append(path)
        return load_real(path)

    live.monkeypatch.setattr(readers, "connect", watch_connect)
    live.monkeypatch.setattr(readers, "load_site", watch_load)
    live.commission()
    assert loads and all(path == live.site for path in loads)
    loads.clear()
    live.import_snapshot(live.capture("c1", live.clock()))
    assert loads and all(path == live.site for path in loads)


def tty_reenable(argv: list[str], username: str) -> str:
    child, terminal = pty.fork()
    if child == 0:
        try:
            os.execv(argv[0], argv)
        finally:
            os._exit(127)

    statuses: Queue[int] = Queue()

    def wait_for_child() -> None:
        statuses.put(os.waitpid(child, 0)[1])

    waiter = Thread(target=wait_for_child, daemon=True)
    waiter.start()
    output = bytearray()
    confirmed = False
    deadline = monotonic() + 30
    try:
        while True:
            remaining = deadline - monotonic()
            assert remaining > 0 and select.select([terminal], [], [], remaining)[0], "Recovery TTY timed out"
            try:
                chunk = os.read(terminal, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output.extend(chunk)
            if not confirmed and b"Type the exact role to confirm:" in output:
                assert username.encode() in output and b"role editor" in output
                os.write(terminal, b"editor\n")
                confirmed = True
        waiter.join(timeout=max(0, deadline - monotonic()))
        assert not waiter.is_alive(), "Recovery CLI did not exit"
        assert os.waitstatus_to_exitcode(statuses.get_nowait()) == 0, "Recovery CLI failed"
        matches: list[bytes] = re.findall(rb"(?:^|\n)New password: ([A-Za-z0-9_-]+)\r?(?:\n|$)", output)
        assert confirmed and len(matches) == 1, "Recovery CLI must emit one new password"
        return matches[0].decode("ascii")
    finally:
        os.close(terminal)
        if waiter.is_alive():
            with suppress(ProcessLookupError):
                os.kill(child, signal.SIGKILL)
            waiter.join(timeout=5)
            assert not waiter.is_alive(), "Recovery CLI could not be reaped"


@pytest.mark.usefixtures("staged_files")
def test_live_restore(live: LiveCase, tmp_path: Path) -> None:
    live.commission()
    original = live.capture("c1", live.clock())
    live.import_snapshot(original)
    editor = provision(live.database, "editor")
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    live.run("backup", "--staging-dir", str(staging), "--recipient", RECIPIENT)
    artifact, = [path for path in staging.iterdir() if path.suffix == ".age"]
    target = tmp_path / "restored" / live.database.name
    target.parent.mkdir(mode=0o700)
    identity = tmp_path / "synthetic-identity"
    invoke(live.monkeypatch, live.capsys, live_cli_argv(target, live.site, "restore",
           "--artifact", str(artifact), "--identity", str(identity), "--operator", OPERATOR))
    restored = LiveCase(target, live.site, live.clock, live.monkeypatch, live.capsys)
    reset = live_cli_argv(target, live.site, "accounts", "reset", editor.username, "--operator", OPERATOR)
    pending = subprocess.run(reset, input="synthetic-pending-password\n", capture_output=True, text=True, timeout=30,
                             check=False)
    assert pending.returncode == 1 and "login re-enable" in pending.stderr
    password = tty_reenable(
        live_cli_argv(target, live.site, "login", "re-enable", editor.username, "--operator", OPERATOR),
        editor.username,
    )
    with restored.client() as client:
        login(client, Account(editor.username, password))
        binding, = rows(target, BINDINGS)
        assert (binding["generation"], binding["restore_inhibited"]) == (1, 1)
        assert switch(client)["observation"] is None
        assert api(client, "sources")["sources"] == []
        restored.import_snapshot(original, refusal="ineligible")
        next_password = "synthetic-password-after-reenable"
        assert next_password != password
        changed = subprocess.run(reset, input=next_password + "\n", capture_output=True, text=True, timeout=30,
                                 check=False)
        assert changed.returncode == 0, changed.stderr
    restored.commission()
    assert [tuple(row) for row in rows(target, BINDINGS)] == [expected_binding(live.site, 2)]
    restored.import_snapshot(original, refusal="not_newer")
    restored.clock.advance(1)
    captured = restored.clock()
    restored.import_snapshot(restored.capture("c3", captured))
    with restored.client() as client:
        login(client, Account(editor.username, next_password))
        observation = switch(client)["observation"]
        assert observation["quality"] == "fresh" and datetime.fromisoformat(observation["sample_at"]) == captured


def test_live_starts_without_refresh(live: LiveCase) -> None:
    """A live site schedules only enabled reader sources; with none, it dispatches no read."""
    reads: list[Target] = []

    async def forbid_read(target: Target, identity: str | None) -> Found:
        reads.append(target)
        pytest.fail("A live site with no enabled reader source dispatched a read")

    started: list[Refresh] = []

    class Recorded(Refresh):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            started.append(self)

    live.monkeypatch.setattr(app_module, "Refresh", Recorded)
    app = app_module.create_app(
        database=live.database, site=live.site, origin=ORIGIN, clock=live.clock, schedule=True,
        readers={"nut": forbid_read}, announce=lambda _line: None,
    )
    with TestClient(app, base_url=ORIGIN) as client:
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json() == {"status": "ready"}
    refresh, = started
    assert refresh.plan.sources() == []

    async def ticks() -> None:
        for _ in range(3):
            live.clock.advance(30)
            refresh.tick()
            assert refresh.pending == {}

    asyncio.run(ticks())
    assert reads == []


def test_site_file_wins_over_reader_source(tmp_path: Path, nut_servers: Simulators) -> None:
    database, site = reader_site(tmp_path / "site")
    case = ReaderCase(database, site, TestClock(), provision(database, "editor"), nut_servers)
    simulator = nut_servers()
    with case.app() as client:
        security = case.signed_in(client)
        enabled = create(client, security, simulator, name="Enabled UPS")
        enable(client, security, enabled["id"], 1)
        disabled = create(client, security, simulator, name="Disabled UPS")
        hand = client.post(INVENTORY + "/assets", headers=write_headers(client, security),
                           json={"kind": "ups", "name": "Hand UPS"}).json()["id"]
    assert case.scheduled() == [enabled["id"]]

    def entry(source_id: str, asset_id: str) -> dict[str, Any]:
        return {"id": source_id, "adapter": "switch-snapshot", "asset_id": asset_id, "identity": source_id.upper(),
                "ports": ["p1"], "freshness_seconds": 86400, "future_tolerance_seconds": 300}

    document = site_document(site)
    document["sources"] = [
        entry("source-enabled", enabled["asset_id"]), entry("source-disabled", disabled["asset_id"]),
        entry("source-hand", hand),
    ]
    site.write_text(json.dumps(document))
    with case.app() as client:
        security = case.signed_in(client)
        binding, = rows(database, BINDINGS)
        assert (binding["id"], binding["generation"], binding["suspended"]) == (enabled["id"], 2, 1)
        drift, = [event for event in rows(database, AUDIT) if event["action"] == "readers.drift"]
        assert detail(drift) == {"source_ids": [enabled["id"]], "assets": [enabled["asset_id"]]}
        for source in (enabled, disabled):
            refused = enable(client, security, source["id"], 1, identity=None if source is enabled else "SYNTH-UPS-0001",
                             expected=409)
            assert refused["detail"] == "site_file_asset"
        attached = client.post(READERS, headers=security, json=body(simulator, name=None, asset_id=hand))
        assert (attached.status_code, attached.json()["detail"]) == (409, "site_file_asset")
    assert case.scheduled() == []


def test_live_audit_details(live: LiveCase) -> None:
    editor = provision(live.database, "editor")
    live.commission()
    captured = live.clock()
    path = live.capture("c1", captured)
    live.import_snapshot(path)
    original_digest = digest(live.site)
    change_source(live.site, ports=["p1", "p3"])
    with live.client() as client:
        login(client, editor)
        body = api(client, "audit?limit=100")
        assert body["next_cursor"] is None
        commissioned, imported, drift = sorted(
            (event for event in body["events"] if event["action"].startswith("readers.")),
            key=lambda event: event["id"],
        )
    assert [event["action"] for event in (commissioned, imported, drift)] == [
        "readers.commission", "readers.import", "readers.drift",
    ]
    for event, actor in ((commissioned, OPERATOR), (imported, OPERATOR), (drift, "hub-startup")):
        assert (event["actor"]["kind"], event["actor"]["label"], event["subject"]["kind"]) == ("host", actor, "readers")
    expected = {"source_id": SW1, "asset_id": "sw-1", "outcome": "accepted", "code": None, "generation": 1}
    assert commissioned["after"] == {**expected, "digest": original_digest}
    snapshot_details = dict(imported["after"])
    assert datetime.fromisoformat(snapshot_details.pop("captured_at")) == captured
    assert snapshot_details == {**expected, "file_sha256": sha256(path.read_bytes()).hexdigest()}
    assert drift["after"] == {"source_ids": [SW1], "assets": ["sw-1"]}

    generated = (LIVE_FIXTURES.parents[1] / "web" / "src" / "api.generated.ts").read_text()
    action = re.search(r"(?m)^\s*action: ([^;\n]+);", generated)
    assert action is not None
    for name in ("readers.commission", "readers.import", "readers.drift"):
        assert f'"{name}"' in action[1]
    assert re.search(r'(?m)^\s*capability: [^;\n]*"snapshot"', generated)
    assert re.search(r'(?m)^\s*identity: [^;\n]*"attested"', generated)


def is_ip_literal(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def test_live_public_data() -> None:
    files = sorted(LIVE_FIXTURES.iterdir())
    assert {path.name for path in files} >= {"site.json", "seed.yaml", "README.md"}
    readme = (LIVE_FIXTURES / "README.md").read_text()
    assert re.search(r"\binvented\b", readme, re.IGNORECASE)
    for path in files:
        assert re.search(rf"(?<![\w.-]){re.escape(path.name)}(?![\w.-])", readme)
        raw = path.read_text()
        if path.suffix in {".json", ".yaml"}:
            parsed = yaml.safe_load(raw)
            assert parsed["site_id"] == "example-live"
            identities = [entry["identity"] for entry in parsed.get("sources", [])]
            if path.name == "site.json":
                assert len(identities) == 2
            assert all(re.fullmatch(r"SYNTH-[0-9]{4}", identity) for identity in identities)
        for mac in re.findall(r"(?i)(?<![a-f0-9:])(?:[a-f0-9]{2}:){5}[a-f0-9]{2}(?![a-f0-9:])", raw):
            assert mac.startswith("02:"), f"Non-synthetic MAC in {path.name}"
        candidates = re.findall(r"(?<![0-9A-Za-z:])[0-9A-Fa-f:.]+(?![0-9A-Za-z:])", raw)
        assert not any(is_ip_literal(candidate.rstrip(".")) for candidate in candidates), f"IP literal in {path.name}"
