import asyncio
import copy
import json
import sqlite3
import subprocess
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from typing import Any

import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub.api import inventory
from hub.auth.store import change_account
from hub.db import connect, initialize
from hub.demo import fixture_initialize
from hub.readers.fixture import demo_seed
from hub.tests.support import (
    CAPTURED,
    INVENTORY,
    ORIGIN,
    TestClock,
    cli_argv,
    fixture_client,
    live_cli_argv,
    live_client,
    live_seeded,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_export import edit, portable_rows
from hub.tests.test_inventory_http import endpoint
from hub.tests.test_site_settings import AUDIT, DRAFT, IMPORT, SITE, import_fixture, snapshot

MEDIA = "application/octet-stream"
MAX_BYTES = 1_048_576
INVALID = {"detail": "Invalid web inventory export"}
TABLES = (
    "site", "assets", "components", "lag_members", "links", "reader_sources", "source_bindings", "observations",
    "accounts", "sessions", "audit_events", "audit_event_assets",
)



from contextlib import contextmanager
from time import monotonic_ns
import sys
import os as _os

def _event(**values):
    with (Path.cwd().parent / "metrics.jsonl").open("a") as output:
        print(json.dumps(dict(node=_os.environ["PYTEST_CURRENT_TEST"].removesuffix(" (call)"), **values)),file=output)

@contextmanager
def _measure(kind):
    start=monotonic_ns()
    yield
    elapsed=monotonic_ns()-start
    _event(kind=kind,ns=elapsed)

def _copy(pristine):
    with _measure("deepcopy"):
        return copy.deepcopy(pristine)

def upload(client: TestClient, headers: dict[str, str], raw: bytes, media: str = MEDIA) -> httpx.Response:
    response: httpx.Response = client.post(IMPORT, headers={**headers, "Content-Type": media}, content=raw)
    caller=sys._getframe(1)
    name=caller.f_code.co_name
    loc=caller.f_locals
    label=None
    if name=="test_web_format_rejects_invalid_input":
        label="wrong media" if media!=MEDIA else ("addresses" if response.status_code==201 else loc["case"])
    if name=="test_web_import_rejects_other_identity":
        label="identity success" if response.status_code==201 else next(iter(loc["fields"]))
    if name=="test_web_import_atomicities":
        label=loc["table"]+(" retry" if response.status_code==201 else " fault")
    if label is not None:
        assert response.request.content==raw and response.request.headers["content-type"]==media
        _event(kind="body",label=label,media=media,sha=sha256(raw).hexdigest(),status=response.status_code)
    return response


def web_fixture() -> dict[str, Any]:
    start=monotonic_ns()
    raw=demo_seed("dual")
    payload: dict[str, Any] = yaml.safe_load(raw)
    del payload["sources"]
    payload.update(schema_version=2, profile="demo:dual", site_name="Synthetic source")
    for link in payload["links"]:
        link["evidence_note"] = None
    elapsed=monotonic_ns()-start
    _event(kind="fixture",reads=1,parses=1,ns=elapsed,sha=sha256(raw).hexdigest())
    return payload


def encode(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode()


async def streamed_upload(
    client: TestClient, headers: dict[str, str], chunks: tuple[bytes, ...],
    before_first: Callable[[], None] | None = None,
) -> tuple[httpx.Response, list[int]]:
    received: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        for index, chunk in enumerate(chunks):
            received.append(len(chunk))
            if index == 0 and before_first is not None:
                await asyncio.to_thread(before_first)
            yield chunk

    assert isinstance(client.app, FastAPI)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=client.app), base_url=ORIGIN,
                                 cookies=client.cookies) as sender:
        request = sender.build_request("POST", IMPORT, headers={**headers, "Content-Type": MEDIA}, content=body())
        assert "content-length" not in request.headers
        response = await sender.send(request)
    return response, received


def test_web_import_checks_editor_before_receiving(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor, viewer = provision(database, "editor"), provision(database)
    provision(database, "editor")
    with fixture_client(database) as admin, fixture_client(database) as reader, fixture_client(database) as anon:
        signed = write_headers(admin, login(admin, editor))
        # A viewer cannot read the snapshot, so it carries the editor's current ETag.
        viewing = {**login(reader, viewer), "If-Match": signed["If-Match"]}
        raw = import_fixture()
        chunks = raw.ljust(MAX_BYTES, b" "), b" "
        for client, headers, expected in (
            (anon, signed, 401), (reader, viewing, 403), (admin, {**signed, "X-CSRF-Token": "wrong"}, 403),
        ):
            response, received = asyncio.run(streamed_upload(client, headers, chunks))
            assert received == []
            assert response.status_code == expected, response.text
        response, received = asyncio.run(streamed_upload(admin, signed, chunks))
        assert response.status_code == 413, response.text
        assert received == [MAX_BYTES, 1]

        def demote() -> None:
            change_account(database, editor.username, "role", "fixture-operator", CAPTURED, role="viewer")

        before = snapshot(database, "site", "assets", "links")
        response, received = asyncio.run(streamed_upload(admin, signed, (raw[:10], raw[10:]), demote))
        assert received == [10, len(raw) - 10]
        assert response.status_code == 401, response.text
        assert snapshot(database, "site", "assets", "links") == before


def test_web_format_rejects_invalid_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    observed: set[str] = set()

    def record_insert(action: int, table: str | None, *_: object) -> int:
        if action == sqlite3.SQLITE_INSERT and table is not None:
            observed.add(table)
        return sqlite3.SQLITE_OK

    def observed_connection(path: Path) -> sqlite3.Connection:
        conn = connect(path)
        conn.set_authorizer(record_insert)
        return conn

    monkeypatch.setattr(inventory, "connect", observed_connection)
    bad_files = {
        "encoding": b"\xff", "malformed": b'{"bad":', "trailing": import_fixture() + b"{}",
        "duplicate keys": import_fixture().replace(b'"kind": "ups"', b'"kind": "node", "kind": "ups"'),
        "nonfinite": import_fixture().replace(b'"Fixture UPS"', b"NaN"),
        "recursive": b"[" * 2000 + b"]" * 2000,
    }
    pristine = web_fixture()
    for case, fields in (
        ("version", {"schema_version": 1}), ("noninteger version", {"schema_version": 2.0}),
        ("empty", {"assets": [], "links": []}), ("configuration", {"sources": []}), ("credential", {"accounts": []}),
    ):
        bad_files[case] = encode({**pristine, **fields})

    for case in (
        "duplicate asset", "duplicate component", "duplicate member", "shared member", "missing port",
        "wrong-kind port", "missing bank", "wrong-kind bank", "missing endpoint", "wrong endpoint kind",
        "duplicate links", "shared endpoint", "same asset link", "nested credential", "embedded password",
    ):
        data = _copy(pristine)
        switch, pdu = data["assets"][:2]
        link = data["links"][0]
        match case:
            case "duplicate asset":
                ups = next(asset for asset in data["assets"] if asset["kind"] == "ups")
                data["assets"].append(ups)
            case "duplicate component":
                switch["ports"].append(switch["ports"][0])
            case "duplicate member":
                switch["lags"][0]["members"].append("p1")
            case "shared member":
                switch["lags"].append({"id": "lag2", "members": ["p1"]})
            case "missing port" | "wrong-kind port":
                switch["lags"][0]["members"].append("lag1" if case == "wrong-kind port" else "absent")
            case "missing bank" | "wrong-kind bank":
                pdu["outlets"][0]["bank"] = "o2" if case == "wrong-kind bank" else "absent"
            case "missing endpoint" | "wrong endpoint kind":
                link["endpoints"][0] = "fabric/lag1" if case == "wrong endpoint kind" else "fabric/absent"
            case "duplicate links":
                data["links"][1]["id"] = link["id"]
            case "shared endpoint":
                data["links"].append({**link, "id": "shared"})
            case "same asset link":
                # The public schema cannot give one asset both endpoint kinds. The shared endpoint
                # validator also enforces distinct assets for prevalidated graphs.
                link["endpoints"] = ["fabric/p3", "fabric/p1"]
            case "nested credential":
                switch["ports"][0]["credential"] = "synthetic-rejected-marker"
            case "embedded password":
                pdu["management_address"] = "https://user:synthetic-rejected-marker@pdu-1.example.test"
        bad_files[case] = encode(data)

    with fixture_client(database) as client:
        headers = write_headers(client, login(client, editor))
        before = snapshot(database, *TABLES)
        for case, raw in bad_files.items():
            response = upload(client, headers, raw)
            assert response.status_code == 422 and response.json() == INVALID, case
            assert not observed, (case, observed)
            assert snapshot(database, *TABLES) == before, case
        assert upload(client, headers, encode(pristine), "application/json").status_code == 415
        data = _copy(pristine)
        addresses = ("pdu-1.example.test:8443", "https://pdu-1.example.test/ui", "BMC 192.0.2.5")
        for asset, address in zip(data["assets"], addresses):
            asset["management_address"] = address
        response = upload(client, headers, encode(data))
        assert response.status_code == 201, response.text
        assert observed == {"assets", "components", "lag_members", "links", "audit_events", "audit_event_assets"}
        assert {asset["management_address"] for asset in client.get(INVENTORY).json()["assets"]} == {None, *addresses}


def test_web_import_rejects_other_identity(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client:
        headers = write_headers(client, login(client, editor))
        before = snapshot(database, *TABLES)
        payload = web_fixture()
        for fields in ({"site_id": "unrelated"}, {"profile": "live:demo-dual"}):
            response = upload(client, headers, encode({**payload, **fields}))
            assert response.status_code == 409
            assert response.json() == {"detail": "Export site ID or profile does not match this site"}
            assert snapshot(database, *TABLES) == before
        assert upload(client, headers, encode(payload)).status_code == 201
        assert client.get(SITE).json()["name"] == "Dual Feed Demo"


@pytest.mark.parametrize("size", [16_385, MAX_BYTES])
def test_web_import_size_and_row_limits(tmp_path: Path, size: int) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client:
        headers = write_headers(client, login(client, editor))
        neighbor = b'{"kind":"ups","name":"Neighbor"}'.ljust(16_385, b" ")
        response = client.post(INVENTORY + "/assets", headers={**headers, "Content-Type": "application/json"}, content=neighbor)
        assert response.status_code == 413, response.text
        assert client.get(SITE).json()["import_available"] is True
        response = upload(client, headers, import_fixture().ljust(size, b" "))
        assert response.status_code == 201, response.text


def test_web_import_counts_each_relation_in_row_limit(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    data = web_fixture()
    switch = data["assets"][0]
    ports = [{"id": f"port-{number}"} for number in range(4987)]
    switch["ports"].extend(ports)
    switch["lags"][0]["members"].extend(port["id"] for port in ports)
    data["assets"].append({"id": "ups", "kind": "ups", "name": "Synthetic UPS"})
    over = encode({**data, "assets": [*data["assets"], {"id": "spare", "kind": "ups", "name": "Spare UPS"}]})
    assert len(over) < MAX_BYTES
    with fixture_client(database) as client, closing(connect(database)) as conn:
        headers = write_headers(client, login(client, editor))
        response = upload(client, headers, over)
        assert response.status_code == 422 and response.json() == INVALID
        assert client.get(SITE).json()["import_available"] is True
        response = upload(client, headers, encode(data))
        assert response.status_code == 201, response.text
        assert conn.execute("SELECT count(*) FROM assets").fetchone()[0] == 7
        assert conn.execute("SELECT count(*) FROM components").fetchone()[0] == 5001
        assert conn.execute("SELECT count(*) FROM lag_members").fetchone()[0] == 4989
        assert conn.execute("SELECT count(*) FROM links").fetchone()[0] == 3


@pytest.mark.parametrize("table", ["audit_events", "audit_event_assets"])
def test_web_import_atomicities(tmp_path: Path, table: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    payload = web_fixture()
    raw = encode(payload)
    with fixture_client(database) as client, closing(connect(database)) as conn:
        headers = write_headers(client, login(client, editor))
        before = snapshot(database, *TABLES)
        conn.execute(f"""
            CREATE TRIGGER refuse_audit BEFORE INSERT ON {table}
            WHEN (SELECT count(*) FROM links) = 3 AND (SELECT inventory_populated FROM site) = 1
            BEGIN SELECT RAISE(ABORT, 'Synthetic association or event fault'); END
        """)
        response = upload(client, headers, raw)
        assert response.status_code == 503 and response.json() == {"detail": "Inventory change could not be committed"}
        assert snapshot(database, *TABLES) == before
        conn.execute("DROP TRIGGER refuse_audit")
        response = upload(client, headers, raw)
        assert response.status_code == 201 and response.headers["etag"] == '"inventory-1"'
        assert tuple(conn.execute("SELECT revision, inventory_populated, seed_sha256 FROM site").fetchone()) == (
            1, 1, sha256(raw).hexdigest(),
        )
        after = snapshot(database, *TABLES)
        assert [len(after[relation]) for relation in ("assets", "components", "lag_members", "links")] == [6, 14, 2, 3]
        assert len(after["audit_events"]) == len(before["audit_events"]) + 1
        assert {row[1] for row in after["audit_event_assets"]} == {asset["id"] for asset in payload["assets"]}
        for name in ("accounts", "sessions", "reader_sources", "source_bindings", "observations"):
            assert after[name] == before[name]


def test_web_import_serializes_initial_population(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    raw = import_fixture()
    with fixture_client(database) as left, fixture_client(database) as right:
        auth_left = login(left, editor)
        auth_right = login(right, editor)
        assert left.patch(SITE, headers=write_headers(left, auth_left), json=DRAFT).status_code == 200
        assert left.get(SITE).json()["import_available"] is True
        assert left.get(SITE).json()["revision"] == 1
        start = Barrier(2, timeout=20)

        def submit(client: TestClient, headers: dict[str, str]) -> int:
            start.wait()
            return upload(client, headers, raw).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = [pool.submit(submit, client, write_headers(client, auth))
                        for client, auth in ((left, auth_left), (right, auth_right))]
            assert sorted(request.result(timeout=20) for request in requests) == [201, 412]
        assert left.get(SITE).json()["import_available"] is False
        assert upload(left, write_headers(left, auth_left), raw).status_code == 409
        assert [event["action"] for event in left.get(AUDIT).json()["events"]].count("inventory.import") == 1


@pytest.mark.parametrize("occupied", ["marker", "retired asset"])
def test_web_import_availability_respects_both_population_guards(tmp_path: Path, occupied: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client, closing(connect(database)) as conn:
        headers = write_headers(client, login(client, editor))
        if occupied == "marker":
            conn.execute("UPDATE site SET inventory_populated = 1")
        else:
            conn.execute("INSERT INTO assets (id, name, kind, retired_at) VALUES ('retired', 'Retired', 'ups', ?)",
                         (CAPTURED.isoformat(),))
        before = snapshot(database, *TABLES)
        assert client.get(SITE).json()["import_available"] is False
        assert upload(client, headers, import_fixture()).status_code == 409
        assert snapshot(database, *TABLES) == before


@pytest.mark.parametrize("profile", ["demo", "live"])
def test_export_web_import_reexport_preserves_inventory_evidence(tmp_path: Path, profile: str) -> None:
    config: Path | None = None
    if profile == "live":
        source, config = live_seeded(tmp_path / "source")
    else:
        source = seeded(tmp_path / "source")

    def client_for(database: Path) -> TestClient:
        return live_client(database, TestClock(), site=config) if config else fixture_client(database)

    def export(database: Path, path: Path) -> bytes:
        args = ("export", "--for-web", "--file", str(path), "--operator", "fixture-operator")
        command = live_cli_argv(database, config, *args) if config else cli_argv(database, *args)
        result = subprocess.run(command, capture_output=True, timeout=30)
        assert result.returncode == 0, result.stderr
        return path.read_bytes()

    source_editor = provision(source, "editor")
    if profile == "live":
        with client_for(source) as client:
            auth = login(client, source_editor)
            node = edit(client, auth, "POST", "/assets", {"kind": "node", "name": "Synthetic node"})
            port = edit(client, auth, "POST", f"/assets/{node}/components", {"kind": "interface", "label": "eth0"})
            manual = edit(client, auth, "POST", "/links", {
                "kind": "ethernet", "a": endpoint("sw-1", "p1"), "b": endpoint(node, port),
                "evidence_note": "Verified at both synthetic endpoints", "confirmed": True,
            })
        with closing(connect(source)) as conn:
            assert tuple(conn.execute("SELECT verifier_kind, evidence_note FROM links WHERE id = ?", (manual,)).fetchone()) == (
                "account", "Verified at both synthetic endpoints",
            )

    with closing(connect(source)) as conn:
        expected = portable_rows(conn)
        assert all(expected[table] for table in ("assets", "components", "links"))
        if profile == "demo":
            assert expected["members"] and {link[1] for link in expected["links"]} == {"ethernet", "power_feed"}
        site_id, name, volume_profile = conn.execute("SELECT id, name, profile FROM site").fetchone()
        notes = dict(conn.execute("SELECT id, evidence_note FROM links WHERE ended_at IS NULL").fetchall())
        assert any(note is None for note in notes.values())
        assert any(note is not None for note in notes.values()) is (profile == "live")

    for leg in (1, 2):
        raw = export(source, tmp_path / f"export-{leg}.json")
        data = json.loads(raw)
        assert set(data) == {"schema_version", "site_id", "profile", "site_name", "inventory_revision", "assets", "links"}
        assert (data["schema_version"], data["site_id"], data["profile"], data["site_name"]) == (2, site_id, volume_profile, name)
        assert {link["id"]: link["evidence_note"] for link in data["links"]} == notes
        assert all(set(link) == {"id", "kind", "endpoints", "verification", "evidence_note"} for link in data["links"])
        target = tmp_path / f"target-{leg}" / "inventory.db"
        initialize(target, site_id, name, volume_profile)
        editor = provision(target, "editor")
        draft = {**DRAFT, "name": f"Destination {leg}"}
        with client_for(target) as client, closing(connect(target)) as conn:
            auth = login(client, editor)
            assert client.patch(SITE, headers=write_headers(client, auth), json=draft).status_code == 200
            local = snapshot(target, "accounts", "sessions", "reader_sources", "source_bindings", "observations")
            assert local["accounts"] and local["sessions"]
            assert not local["reader_sources"] and not local["source_bindings"] and not local["observations"]
            response = upload(client, write_headers(client, auth), raw)
            assert response.status_code == 201, response.text
            observed = portable_rows(conn)
            assert observed == {**expected, "site": [(site_id, draft["name"])]}
            assert client.get(SITE).json() == {"id": site_id, **draft, "revision": 2, "import_available": False}
            assert snapshot(target, *local) == local
            proof = conn.execute("SELECT DISTINCT verifier_kind, verifier_id, revision FROM links").fetchall()
            assert [tuple(row) for row in proof] == [("imported", None, 2)]
            assert {link["id"]: link["evidence_note"] for link in client.get(INVENTORY).json()["links"]} == notes
            nodes = [asset[0] for asset in observed["assets"] if asset[1] == "node"]
            if profile == "demo":
                node = client.get("/api/v1/nodes/compute").json()["node"]
            else:
                node = client.get("/api/v1/nodes/host-1").json()["node"]
            assert node["switches"][0]["ports"][0]["link"]["imported"] is True
            for asset_id in nodes:
                audit = client.get(AUDIT, params={"asset_id": asset_id}).json()["events"]
                assert len(audit) == 1 and audit[0]["action"] == "inventory.import"
                assert audit[0]["actor"] == {
                    "kind": "account", "id": conn.execute("SELECT id FROM accounts").fetchone()[0],
                    "label": editor.username,
                }
                assert audit[0]["subject"] == {"kind": "site", "id": site_id} and audit[0]["revision"] == 2
                assert audit[0]["after"] == {
                    "seed_sha256": sha256(raw).hexdigest(), "inventory_revision": data["inventory_revision"],
                    "source_site_name": name,
                }
        source, name = target, draft["name"]
