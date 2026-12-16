import select
import sqlite3
import subprocess
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Event

import pytest
from fastapi import FastAPI

from hub.api import inventory
from hub.auth.http import ReadAccess
from hub.db import connect, transaction
from hub.demo import fixture_initialize
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    cli,
    cli_argv,
    fixture_client,
    login,
    mounted_api,
    provision,
    seeded,
    write_headers,
)


def endpoint(asset_id: str, component_id: str) -> dict[str, str]:
    return {"asset_id": asset_id, "component_id": component_id}


def feed(a: dict[str, str], b: dict[str, str]) -> dict[str, object]:
    return {
        "kind": "power_feed", "a": a, "b": b, "confirmed": True,
        "evidence_note": "Verified against both fixture endpoint labels",
    }


def test_mounted_inventory_write_matrix(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    editor, viewer = provision(database, "editor"), provision(database)
    with fixture_client(database) as admin, fixture_client(database) as reader, fixture_client(database) as anon:
        write = login(admin, editor)
        view = login(reader, viewer)
        denied = reader.get(INVENTORY)
        assert (denied.status_code, denied.json()) == (403, {"detail": "Editor access required"})
        assert "etag" not in denied.headers
        spare = admin.post(
            INVENTORY + "/assets/compute/components", headers={**write, "If-Match": '"inventory-1"'},
            json={"kind": "psu", "label": "Spare inlet"},
        )
        assert spare.status_code == 201
        spare_id = spare.json()["id"]
        cases = [
            ("POST", "/assets", "/assets", {"kind": "ups", "name": "Other UPS"}, 201),
            ("PATCH", "/assets/{asset_id}", "/assets/compute", {"name": "Renamed node"}, 200),
            ("POST", "/assets/{asset_id}/components", "/assets/fabric/components", {"kind": "port", "label": "New port"}, 201),
            ("PATCH", "/assets/{asset_id}/components/{component_id}", "/assets/compute/components/ps1", {"label": "Renamed inlet"}, 200),
            ("POST", "/links", "/links", feed(endpoint("strip-a", "o2"), endpoint("compute", spare_id)), 201),
            ("PATCH", "/links/{link_id}", "/links/power-compute-b", feed(endpoint("strip-b", "o2"), endpoint("compute", "ps2")), 200),
        ]
        assert isinstance(admin.app, FastAPI)
        assert {
            route for route in mounted_api(admin.app, {"POST", "PUT", "PATCH", "DELETE"})
            if route[1].startswith(INVENTORY + "/") or route[1] == "/api/v1/site"
        } == {
            (method, INVENTORY + pattern) for method, pattern, *_ in cases
        } | {("PATCH", "/api/v1/site"), ("POST", INVENTORY + "/import")}
        for method, _, suffix, body, success in cases:
            path = INVENTORY + suffix
            current = admin.get(INVENTORY)
            assert current.status_code == 200
            tag = current.headers["etag"]
            headers = {**write, "If-Match": tag}
            assert anon.request(method, path, headers=headers, json=body).status_code == 401
            for rejection, expected, detail in (
                ({**view, "If-Match": tag}, 403, "Editor access required"),
                ({**headers, "Origin": "https://invalid.test"}, 403, "Invalid Origin"),
                ({**headers, "X-CSRF-Token": "invalid"}, 403, "Invalid CSRF token"),
                ({**headers, "If-Match": '"inventory-0"'}, 412, "Inventory revision changed"),
                (write, 428, "If-Match is required"),
            ):
                client = reader if detail == "Editor access required" else admin
                response = client.request(method, path, headers=rejection, json=body)
                assert response.status_code == expected, path
                assert response.json()["detail"] == detail, path
            assert admin.get(INVENTORY).json() == current.json()
            changed = admin.request(method, path, headers=headers, json=body)
            assert changed.status_code == success, changed.text
            assert changed.json()["revision"] == current.json()["revision"] + 1
            assert changed.headers["etag"] == f'"inventory-{changed.json()["revision"]}"'

    with closing(connect(database)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE revision IS NOT NULL").fetchone()[0] == 8


_ISSUE = {"type": "invalid_request", "loc": ["body"], "msg": "Invalid request"}
_MARKER = "private-validation-canary"
_LONG_VALUE = _MARKER + "x" * 1000
_FEED = feed(endpoint("strip-b", "o2"), endpoint("compute", "ps2"))


def inventory_counts(database: Path) -> tuple[int, int, int]:
    with closing(connect(database)) as conn:
        return (
            int(conn.execute("SELECT revision FROM site").fetchone()[0]),
            int(conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]),
            int(conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]),
        )


@pytest.mark.parametrize(("method", "suffix", "body", "fields", "corrected"), [
    pytest.param("POST", "/assets", {"kind": "node", "name": _LONG_VALUE, "management_address": _LONG_VALUE},
                 ["name", "management_address"], {"kind": "node", "name": "Synthetic validation node"},
                 id="create-asset"),
    pytest.param("PATCH", "/assets/compute", {"name": _LONG_VALUE, "management_address": [_MARKER]},
                 ["name", "management_address"], {"name": "Synthetic validation name"}, id="change-asset"),
    pytest.param("POST", "/assets/strip-a/components", {"kind": "outlet", "label": _LONG_VALUE, "bank_id": [_MARKER]},
                 ["label", "bank_id"], {"kind": "outlet", "label": "Synthetic outlet", "bank_id": "b1"},
                 id="create-component"),
    pytest.param("PATCH", "/assets/strip-a/components/o2", {"label": _LONG_VALUE, "bank_id": [_MARKER]},
                 ["label", "bank_id"], {"label": "Synthetic outlet label"}, id="change-component"),
    pytest.param("POST", "/links",
                 {"kind": _MARKER, "a": {"asset_id": [_MARKER], "component_id": [_MARKER]},
                  "b": [_MARKER], "evidence_note": _LONG_VALUE, "confirmed": False},
                 ["kind", "a", "b", "evidence_note", "confirmed"],
                 feed(endpoint("strip-a", "o2"), endpoint("inventory-only", "ps1")), id="create-link"),
    pytest.param("PATCH", "/links/power-compute-b",
                 {**_FEED, "a": {"asset_id": "strip-b", "component_id": [_MARKER]},
                  "b": {"asset_id": [_MARKER], "component_id": "ps2"}},
                 ["a", "b"], _FEED, id="change-link"),
])
def test_inventory_validation_maps_safe_fields_without_input(
    tmp_path: Path, method: str, suffix: str, body: dict[str, object], fields: list[str],
    corrected: dict[str, object],
) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    with fixture_client(database) as editor:
        headers = write_headers(editor, login(editor, account))
        previous = editor.get(INVENTORY).json()
        counts = inventory_counts(database)
        refused = editor.request(method, INVENTORY + suffix, headers=headers, json=body)
        assert _MARKER.encode() in refused.request.content
        assert refused.status_code == 422
        assert refused.json() == {"detail": [{**_ISSUE, "field": field} for field in fields]}
        assert _MARKER.encode() not in refused.content
        assert refused.headers["cache-control"] == "no-store"
        assert editor.get(INVENTORY).json() == previous
        assert inventory_counts(database) == counts
        changed = editor.request(method, INVENTORY + suffix, headers=headers, json=corrected)
        assert changed.status_code == (201 if method == "POST" else 200), changed.text
        assert changed.json()["revision"] == previous["revision"] + 1


def test_inventory_validation_maps_fields_before_auth_without_writes(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    editing, viewing = provision(database, "editor"), provision(database)
    with fixture_client(database) as editor, fixture_client(database) as viewer, fixture_client(database) as anon:
        tag = write_headers(editor, login(editor, editing))["If-Match"]
        viewer_headers = {**login(viewer, viewing), "If-Match": tag}
        counts = inventory_counts(database)
        for caller, headers, denial in ((anon, {"Origin": ORIGIN}, 401), (viewer, viewer_headers, 403)):
            path = INVENTORY + "/assets"
            refused = caller.post(path, headers=headers, json={"kind": "node", "name": _LONG_VALUE})
            assert _MARKER.encode() in refused.request.content
            assert refused.status_code == 422
            assert refused.json() == {"detail": [{**_ISSUE, "field": "name"}]}
            assert _MARKER.encode() not in refused.content
            assert inventory_counts(database) == counts
            valid = caller.post(path, headers=headers, json={"kind": "node", "name": "Synthetic"})
            assert valid.status_code == denial
            assert inventory_counts(database) == counts


@pytest.mark.parametrize(("method", "path", "body"), [
    pytest.param("POST", INVENTORY + "/assets", '{"name":"' + _MARKER, id="malformed-json"),
    pytest.param("PATCH", INVENTORY + "/assets/compute", {}, id="empty-update"),
    pytest.param("PATCH", INVENTORY + "/assets/compute", {_MARKER: _MARKER}, id="unknown-key"),
    pytest.param("PATCH", INVENTORY + "/assets/COMPUTE", {"name": [_MARKER]}, id="invalid-path"),
    pytest.param("PATCH", INVENTORY + "/assets/compute", {"retire": False, "name": [_MARKER]}, id="retire-asset"),
    pytest.param("PATCH", INVENTORY + "/assets/strip-a/components/o2",
                 {"retire": False, "label": [_MARKER]}, id="retire-component"),
    pytest.param("PATCH", INVENTORY + "/links/power-compute-b", {"end": False, "a": [_MARKER]}, id="end-link"),
    pytest.param("PATCH", INVENTORY + "/assets/compute", {"name": None}, id="alternate-branch-extra"),
    pytest.param("POST", "/auth/login", {"username": "probe", "password": ["login-" + _MARKER]}, id="login-body"),
    pytest.param("POST", "/api/v1/reader-sources", {"name": ["reader-" + _MARKER]}, id="reader-source-body"),
    pytest.param("PATCH", "/api/v1/site", {"name": ["site-" + _MARKER]}, id="site-settings-body"),
])
def test_inventory_validation_uses_generic_feedback_without_a_safe_field(
    tmp_path: Path, method: str, path: str, body: dict[str, object] | str,
) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    with fixture_client(database) as editor:
        headers = write_headers(editor, login(editor, account))
        if isinstance(body, str):
            refused = editor.request(method, path, headers={**headers, "Content-Type": "application/json"}, content=body)
        else:
            refused = editor.request(method, path, headers=headers, json=body)
        assert refused.status_code == 422
        assert refused.json() == {"detail": [_ISSUE]}
        assert _MARKER.encode() not in refused.content


def test_inventory_validation_preserves_import_and_domain_refusals(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    fixture_initialize(empty, "dual")
    account = provision(empty, "editor")
    with fixture_client(empty) as editor:
        headers = write_headers(editor, login(editor, account))
        imported = editor.post(
            INVENTORY + "/import", headers={**headers, "Content-Type": "application/octet-stream"},
            content='{"name":"' + _MARKER,
        )
        assert imported.status_code == 422
        assert imported.json() == {"detail": "Invalid web inventory export"}
        assert _MARKER.encode() not in imported.content
        assert editor.get(INVENTORY).json()["assets"] == []

    database = seeded(tmp_path)
    account = provision(database, "editor")
    with fixture_client(database) as editor:
        headers = write_headers(editor, login(editor, account))
        previous = editor.get(INVENTORY).json()
        counts = inventory_counts(database)
        incompatible = {**_FEED, "a": endpoint("fabric", "p1")}
        refused = editor.patch(INVENTORY + "/links/power-compute-b", headers=headers, json=incompatible)
        assert refused.status_code == 422
        assert refused.json() == {"detail": "Link endpoints are incompatible"}
        assert editor.get(INVENTORY).json() == previous
        assert inventory_counts(database) == counts


def test_inventory_validation_contract_advertises_each_typed_edit(tmp_path: Path) -> None:
    app = fixture_client(tmp_path / "schema.db").app
    assert isinstance(app, FastAPI)
    schema = app.openapi()
    edit_paths = {
        ("post", "/assets"), ("patch", "/assets/{asset_id}"),
        ("post", "/assets/{asset_id}/components"), ("patch", "/assets/{asset_id}/components/{component_id}"),
        ("post", "/links"), ("patch", "/links/{link_id}"),
    }
    routes = {
        (method, path.removeprefix(INVENTORY))
        for path, operations in schema["paths"].items() if path.startswith(INVENTORY)
        for method, operation in operations.items()
        if operation["responses"].get("422", {}).get("content", {}).get("application/json", {}).get(
            "schema",
        ) == {"$ref": "#/components/schemas/InventoryValidationError"}
    }
    assert routes == edit_paths
    models = schema["components"]["schemas"]
    assert models["InventoryValidationError"]["properties"]["detail"]["anyOf"] == [
        {"items": {"$ref": "#/components/schemas/InventoryFieldIssue"}, "type": "array"},
        {"items": {"$ref": "#/components/schemas/InventoryValidationIssue"}, "type": "array"},
        {"type": "string"},
    ]


def test_read_snapshot_survives_worker_thread_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    project = inventory.snapshot
    called = Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        def read_in_worker(access: ReadAccess) -> inventory.InventorySnapshot:
            called.set()
            return pool.submit(project, access).result(timeout=20)

        monkeypatch.setattr(inventory, "snapshot", read_in_worker)
        with fixture_client(database) as client:
            login(client, editor)
            result = client.get(INVENTORY)
            assert called.is_set()
            assert result.status_code == 200, result.text
            assert result.json()["revision"] == 1
            assert result.headers["etag"] == '"inventory-1"'


@pytest.mark.parametrize("when", ["before", "after"])
def test_real_cli_demotion_at_writer_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str,
) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    provision(database, "editor")
    entered, proceed = Event(), Event()

    @contextmanager
    def pause(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
        assert write
        if when == "before":
            entered.set()
            assert proceed.wait(25)
        with transaction(conn, write=write):
            if when == "after":
                entered.set()
                assert proceed.wait(25)
            yield

    monkeypatch.setattr(inventory, "transaction", pause)
    with fixture_client(database) as client, ThreadPoolExecutor() as pool:
        headers = {**login(client, account), "If-Match": '"inventory-1"'}
        edit = pool.submit(
            client.post, INVENTORY + "/assets", headers=headers,
            json={"kind": "ups", "name": "Before demotion"},
        )
        arguments = ("accounts", "role", account.username, "--role", "viewer", "--operator", "host-test")
        try:
            assert entered.wait(25)
            if when == "before":
                demotion = cli(database, *arguments)
                assert demotion.returncode == 0, demotion.stderr
            else:
                # Print from the CLI process immediately before its first real SQLite BEGIN IMMEDIATE.
                hook = (
                    "import runpy, sys; from contextlib import contextmanager; import hub.db as db\n"
                    "real = db.transaction\n"
                    "@contextmanager\n"
                    "def traced(conn, *, write=False):\n"
                    "    if write: print('writer requested', flush=True)\n"
                    "    with real(conn, write=write): yield\n"
                    "db.transaction = traced\n"
                    "sys.argv = ['hub.cli', *sys.argv[1:]]\n"
                    "runpy.run_module('hub.cli', run_name='__main__')"
                )
                argv = cli_argv(database, *arguments)
                with subprocess.Popen(
                    [argv[0], "-c", hook, *argv[3:]], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ) as child:
                    try:
                        output = child.stdout
                        assert output is not None
                        ready, _, _ = select.select([output], [], [], 20)
                        assert ready and output.readline() == "writer requested\n"
                    finally:
                        proceed.set()
                        try:
                            _, stderr = child.communicate(timeout=25)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.communicate()
                            raise
                    assert child.returncode == 0, stderr
        finally:
            proceed.set()
        response = edit.result(timeout=25)
        assert response.status_code == (401 if when == "before" else 201), response.text
        assert client.get("/api/v1/inventory").status_code == 401
    with closing(connect(database)) as conn:
        audit = [row[0] for row in conn.execute("SELECT action FROM audit_events ORDER BY id")]
        assert audit[-2:] == (
            ["login.success", "account.role"] if when == "before" else ["asset.create", "account.role"]
        )
        assert conn.execute("SELECT revision FROM site").fetchone()[0] == (1 if when == "before" else 2)
