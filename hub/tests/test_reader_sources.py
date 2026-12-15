"""Reader source configuration through the editor API."""

import ast
import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI

from hub.audit import write as audit
from hub.db import connect, transaction
from hub.inventory.seed import export_seed
from hub.live import LiveVolume, load_site
from hub.readers.sentry import st4OutletID, st4OutletState, st4UnitProductSN
from hub.tests.readers import (
    READERS,
    ReaderCase,
    body,
    create,
    dump,
    enable,
    query,
)
from hub.tests.sentry import COLLIDING_SERIAL, add_pdu, community_echo_walk, outlets, poll
from hub.tests.sim.nut import DEFAULT_SERIAL
from hub.tests.sim.snmp import COMMUNITY, Simulator, load_walk
from hub.tests.sim.snmp import FIXTURES as SNMP_FIXTURES
from hub.tests.support import (
    INVENTORY,
    fixture_client,
    login,
    mounted_api,
    provision,
    seeded,
    write_headers,
)

ROUTES = {
    ("GET", READERS), ("POST", READERS), ("PATCH", READERS + "/{source_id}"),
    ("POST", READERS + "/{source_id}/discover"), ("POST", READERS + "/{source_id}/enable"),
    ("POST", READERS + "/{source_id}/disable"), ("DELETE", READERS + "/{source_id}"),
}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


def mounted_reader_routes(app: object) -> set[tuple[str, str]]:
    assert isinstance(app, FastAPI)
    return {route for route in mounted_api(app, METHODS) if route[1].startswith(READERS)}


def audit_events(client: Any) -> list[dict[str, Any]]:
    response = client.get("/api/v1/audit?limit=100")
    assert response.status_code == 200, response.text
    events: list[dict[str, Any]] = [
        event for event in response.json()["events"] if not event["action"].startswith(("account.", "login."))
    ]
    return sorted(events, key=lambda event: event["id"])


def test_editor_lifecycle_is_audited(readers: ReaderCase) -> None:
    simulator = readers.nut()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, simulator)
        source_id, asset_id = source["id"], source["asset_id"]
        discovered = client.post(f"{READERS}/{source_id}/discover", headers=security)
        assert discovered.status_code == 200, discovered.text
        changed = client.patch(
            f"{READERS}/{source_id}", headers={**security, "If-Match": '"reader-1"'},
            json={"interval_seconds": 45, "freshness_seconds": 90},
        )
        assert changed.status_code == 200, changed.text
        assert changed.headers["etag"] == '"reader-2"'
        enable(client, security, source_id, 2)
        assert client.post(f"{READERS}/{source_id}/disable", headers=security).status_code == 200
        assert client.delete(f"{READERS}/{source_id}", headers=security).status_code == 204
        events = audit_events(client)
    assert [event["action"] for event in events] == [
        "asset.create", "reader_source.create", "reader_source.update", "reader_source.enable",
        "reader_source.disable", "reader_source.delete",
    ]
    for event in events:
        assert (event["actor"]["kind"], event["actor"]["label"]) == ("account", readers.editor.username)
    assert events[0]["subject"] == {"kind": "asset", "id": asset_id} and events[0]["revision"] == 1
    for event in events[1:]:
        assert event["subject"] == {"kind": "readers", "id": source_id}
        assert event["revision"] is None and event["after"]["adapter"] == "nut"
    created, updated, enabled, disabled, deleted = (event["after"] for event in events[1:])
    assert (created["generation"], created["changed"]) == (None, [])
    assert (updated["changed"], updated["target_changed"], updated["generation"]) == (
        ["freshness_seconds", "interval_seconds"], False, None,
    )
    assert (enabled["generation"], enabled["identity_pinned"], enabled["missing"]) == (1, True, 0)
    assert disabled["generation"] == 2 and deleted["generation"] is None
    with closing(connect(readers.database)) as conn:
        filtered = [row["action"] for row in conn.execute(
            "SELECT e.action FROM audit_events e JOIN audit_event_assets a ON a.event_id = e.id"
            " WHERE a.asset_id = ? ORDER BY e.id", (asset_id,),
        )]
    assert filtered == [event["action"] for event in events]
    assert DEFAULT_SERIAL not in str(events) and "127.0.0.1" not in str(events)


def test_mounted_reader_route_matrix(readers: ReaderCase) -> None:
    simulator = readers.nut()
    viewer = provision(readers.database)
    with readers.app() as admin, readers.app() as reader, readers.app() as anon:
        assert mounted_reader_routes(admin.app) == ROUTES
        write = readers.signed_in(admin)
        view = login(reader, viewer)
        source_id = create(admin, write, simulator)["id"]
        payloads: dict[tuple[str, str], Any] = {
            ("POST", READERS): body(simulator, name="Second UPS"),
            ("PATCH", READERS + "/{source_id}"): {"interval_seconds": 40},
        }
        for method, pattern in sorted(ROUTES):
            path = pattern.replace("{source_id}", source_id)
            payload = payloads.get((method, pattern))
            current = {**write, "If-Match": '"reader-1"'}
            response = anon.request(method, path, headers=current, json=payload)
            assert response.status_code == 401, (method, path)
            response = reader.request(method, path, headers={**view, "If-Match": '"reader-1"'}, json=payload)
            assert response.status_code == 403, (method, path, response.text)
            assert response.json()["detail"] == "Editor access required", (method, path)
            if method == "GET":
                continue
            for rejection, detail in (
                ({**current, "Origin": "https://invalid.test"}, "Invalid Origin"),
                ({**current, "X-CSRF-Token": "invalid"}, "Invalid CSRF token"),
            ):
                response = admin.request(method, path, headers=rejection, json=payload)
                assert (response.status_code, response.json()["detail"]) == (403, detail), (method, path)
            if pattern.endswith(("{source_id}", "/enable")) and method != "DELETE":
                response = admin.request(method, path, headers={**write, "If-Match": '"reader-0"'}, json=payload)
                assert (response.status_code, response.json()["detail"]) == (412, "Reader source changed"), path
                response = admin.request(method, path, headers=write, json=payload)
                assert response.status_code == 428, path
        assert len(query(readers.database, "SELECT * FROM reader_sources")) == 1
        assert simulator.peer_count() == 0


def test_duplicate_identity_refused(readers: ReaderCase) -> None:
    first, second = readers.nut(), readers.nut()
    with readers.app() as client:
        security = readers.signed_in(client)
        bound = create(client, security, first, name="First UPS")
        enable(client, security, bound["id"], 1)
        other = create(client, security, second, name="Second UPS")
        before = dump(readers.database)
        refused = client.post(
            f"{READERS}/{other['id']}/enable", headers={**security, "If-Match": '"reader-1"'},
            json={"identity": DEFAULT_SERIAL},
        )
        assert refused.status_code == 409, refused.text
        assert refused.json()["detail"] == "identity_in_use", refused.text
        assert dump(readers.database) == before
        assert [row["id"] for row in query(readers.database, "SELECT id FROM source_bindings")] == [bound["id"]]
        assert second.peer_count() == 1


def test_fixture_profile_refuses_reader_routes(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    editor, viewer = provision(database, "editor"), provision(database)
    fake = "rs-000000000000"
    payload = {
        "adapter": "nut", "name": "Fixture UPS", "host": "192.0.2.10", "port": 3493, "options": {"ups_name": "ups"},
    }
    before = dump_fixture(database)
    with fixture_client(database) as admin, fixture_client(database) as reader, fixture_client(database) as anon:
        assert mounted_reader_routes(admin.app) == ROUTES
        write = login(admin, editor)
        view = login(reader, viewer)
        for method, pattern in sorted(ROUTES):
            path = pattern.replace("{source_id}", fake)
            data = payload if (method, pattern) == ("POST", READERS) else (
                {"interval_seconds": 40} if method == "PATCH" else None
            )
            headers = {"If-Match": '"reader-1"'}
            assert anon.request(method, path, headers={**write, **headers}, json=data).status_code == 401, path
            assert reader.request(method, path, headers={**view, **headers}, json=data).status_code == 403, path
            response = admin.request(method, path, headers={**write, **headers}, json=data)
            assert (response.status_code, response.json()["detail"]) == (409, "Reader sources need a live site"), (
                method, path,
            )
    assert dump_fixture(database) == before


def dump_fixture(database: Path) -> dict[str, list[tuple[object, ...]]]:
    with closing(connect(database)) as conn:
        return {
            table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
            for table in ("site", "assets", "components", "source_bindings", "reader_sources")
        } | {"audit_events": [tuple(row) for row in conn.execute(
            "SELECT * FROM audit_events WHERE action NOT IN ('account.create', 'login.success') ORDER BY id"
        )]}


def test_freshness_covers_two_intervals(readers: ReaderCase) -> None:
    simulator = readers.nut()
    with readers.app() as client:
        security = readers.signed_in(client)
        refused = client.post(READERS, headers=security, json=body(simulator, interval_seconds=60, freshness_seconds=100))
        assert refused.status_code == 422, refused.text
        assert query(readers.database, "SELECT * FROM reader_sources") == []
        source = create(client, security, simulator, interval_seconds=60, freshness_seconds=120)
        widened = client.patch(
            f"{READERS}/{source['id']}", headers={**security, "If-Match": '"reader-1"'}, json={"interval_seconds": 90},
        )
        assert widened.status_code == 422, widened.text
        assert query(readers.database, "SELECT revision, interval_seconds FROM reader_sources")[0][:] == (1, 60)
    with closing(connect(readers.database)) as conn, pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        conn.execute(
            """
            INSERT INTO reader_sources (
                id, asset_id, adapter, host, port, options_json, interval_seconds, timeout_seconds, freshness_seconds
            ) VALUES ('rs-0000000000ff', ?, 'nut', '192.0.2.10', 3493, '{}', 60, 5, 100)
            """,
            (source["asset_id"],),
        )


@pytest.mark.parametrize("case", ["name", "asset-id", "both-or-neither", "has-source", "audit-failure"])
def test_create_adds_the_device_asset(readers: ReaderCase, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    simulator = readers.nut()
    assets = "SELECT id, kind, name, management_address, retired_at FROM assets ORDER BY id"
    with readers.app() as client:
        security = readers.signed_in(client)
        if case in {"asset-id", "has-source"}:
            created = client.post(
                INVENTORY + "/assets", headers=write_headers(client, security), json={"kind": "ups", "name": "Hand UPS"},
            )
            assert created.status_code == 201
            asset_id = created.json()["id"]
            if case == "has-source":
                create(client, security, simulator, name=None, asset_id=asset_id)
        before = dump(readers.database)
        if case == "name":
            source = create(client, security, simulator, name="Rack UPS")
            asset, = query(readers.database, assets)
            assert tuple(asset) == (source["asset_id"], "ups", "Rack UPS", None, None)
            row, = query(readers.database, "SELECT id, asset_id, adapter, revision FROM reader_sources")
            assert tuple(row) == (source["id"], source["asset_id"], "nut", 1)
            assert source["id"].startswith("rs-") and len(source["id"]) == 15
            assert [tuple(event) for event in query(
                readers.database, "SELECT action, revision FROM audit_events WHERE revision IS NOT NULL"
                " OR action LIKE 'reader_source.%' ORDER BY id",
            )] == [("asset.create", 1), ("reader_source.create", None)]
            assert query(readers.database, "SELECT revision, inventory_populated FROM site")[0][:] == (1, 1)
        elif case == "asset-id":
            source = create(client, security, simulator, name=None, asset_id=asset_id)
            assert source["asset_id"] == asset_id
            after = dump(readers.database)
            assert after["assets"] == before["assets"] and after["site"] == before["site"]
        elif case == "both-or-neither":
            for changes in ({"asset_id": "missing-asset"}, {"name": None}):
                response = client.post(READERS, headers=security, json=body(simulator, **changes))
                assert response.status_code == 422, response.text
            assert dump(readers.database) == before
        elif case == "has-source":
            response = client.post(READERS, headers=security, json=body(simulator, name=None, asset_id=asset_id))
            assert (response.status_code, response.json()["detail"]) == (409, "asset_has_source")
            assert dump(readers.database) == before
        else:
            original = audit.append

            def failing(conn: sqlite3.Connection, actor: audit.Actor, now: Any, event: audit.Event) -> None:
                if isinstance(event, audit.ReaderSourceEvent):
                    raise sqlite3.OperationalError("synthetic audit failure")
                original(conn, actor, now, event)

            monkeypatch.setattr(audit, "append", failing)
            response = client.post(READERS, headers=security, json=body(simulator))
            assert response.status_code == 503, response.text
            assert query(readers.database, assets) == []
            assert dump(readers.database) == before
    assert query(readers.database, "SELECT * FROM source_bindings") == []
    assert simulator.peer_count() == 0


def test_create_refuses_unusable_assets(readers: ReaderCase) -> None:
    simulator = readers.nut()
    with readers.app() as client:
        security = readers.signed_in(client)
        node = client.post(
            INVENTORY + "/assets", headers=write_headers(client, security), json={"kind": "node", "name": "Node"},
        ).json()["id"]
        for asset_id, status, detail in ((node, 409, "asset_kind"), ("absent-asset", 404, "Active asset not found")):
            response = client.post(READERS, headers=security, json=body(simulator, name=None, asset_id=asset_id))
            assert (response.status_code, response.json()["detail"]) == (status, detail)
        for adapter in ("bmc", "snmp-sentry", "snmp-switch"):
            response = client.post(READERS, headers=security, json=body(simulator, adapter=adapter))
            assert response.status_code == 422, (adapter, response.text)
    with closing(connect(readers.database)) as conn, transaction(conn):
        assert conn.execute("SELECT count(*) FROM reader_sources").fetchone()[0] == 0


def test_key_mapping(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(SNMP_FIXTURES / "sentry-both.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        asset = source["asset_id"]
        parts = client.get(INVENTORY).json()["assets"][0]["components"]
        bank, = [part["id"] for part in parts if part["kind"] == "bank"]
        outlet, = [part["id"] for part in parts if part["kind"] == "outlet"]
        path = f"{INVENTORY}/assets/{asset}/components"
        renamed = client.patch(f"{path}/{outlet}", json={"label": "Renamed"},
                               headers=write_headers(client, security))
        assert renamed.status_code == 200
        unkeyed = client.post(path, json={"kind": "outlet", "label": "AA2", "bank_id": bank},
                              headers=write_headers(client, security))
        assert unkeyed.status_code == 201
        sim.walk[(*st4OutletID, 1, 1, 2)] = "AA2"
        sim.walk[(*st4OutletState, 1, 1, 2)] = 1
        sim.walk[(*st4OutletID, 1, 1, 3)] = "AA3"
        sim.walk[(*st4OutletState, 1, 1, 3)] = 1
        poll(readers)
        data = outlets(client, asset)
        assert data["Renamed"]["energized"]["value"] is True
        assert data["AA2"]["energized"]["reason"] == "Not observed"
        assert "AA3" not in data
        assert query(readers.database, "SELECT generation FROM source_bindings")[0][0] == 1


def test_credential_never_leaves_the_store(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    canary = "SYNTH-PRIVATE-COMMUNITY-TEST"
    sim = snmp_server(load_walk(SNMP_FIXTURES / "sentry-both.walk"), community=canary)
    caplog.set_level("INFO")
    seen = set()

    with readers.app() as client:
        security = readers.signed_in(client)

        def call(method: str, path: str, status: int, revision: int = 1, **kwargs: Any) -> Any:
            response = client.request(method, path, headers={**security, "If-Match": f'"reader-{revision}"'}, **kwargs)
            assert response.status_code == status, (method, path, status, response.status_code)
            assert canary not in response.text
            seen.add((method, path))
            return response.json() if response.content else None

        body = {
            "adapter": "snmp-sentry", "name": "Synthetic credential test", "host": "127.0.0.1", "port": sim.port,
            "credential": {"community": canary},
        }
        invalid = {**body, "credential": {"community": canary, "extra": "refused"}}
        call("POST", READERS, 422, json=invalid)
        created = call("POST", READERS, 201, json=body)
        path = f"{READERS}/{created['id']}"
        record, = query(readers.database, "SELECT secret_json FROM reader_credentials")
        assert canary in record[0]
        call("PATCH", path, 200, json={"credential": {"community": canary}})
        call("POST", path + "/discover", 200)
        call("POST", path + "/enable", 409, revision=2, json={"identity": "SYNTH-ABSENT"})
        sim.mode = "error-status"
        call("POST", path + "/discover", 502)
        call("POST", path + "/enable", 502, revision=2, json={"identity": "SYNTH-DUAL-S4"})
        sim.mode = "ok"
        call("POST", path + "/enable", 200, revision=2, json={"identity": "SYNTH-DUAL-S4"})
        call("POST", path + "/discover", 409)
        poll(readers)
        node = client.post(INVENTORY + "/assets", json={"name": "Synthetic node", "kind": "node"},
                           headers=write_headers(client, security)).json()["id"]
        assert isinstance(client.app, FastAPI)
        for _, route in mounted_api(client.app, {"GET"}):
            call("GET", route.replace("{node_id}", node), 200)
        listed, = call("GET", READERS, 200)["sources"]
        assert listed["credential_set"] is True and "credential" not in listed
        call("POST", path + "/disable", 200)
        call("PATCH", path, 200, revision=2, json={"credential": None})
        assert call("POST", path + "/discover", 409) == {"detail": "credential_missing"}
        call("PATCH", path, 200, revision=3, json={"credential": {"community": canary}})
        exported = tmp_path / "export.yaml"
        export_seed(readers.database, exported, "synthetic operator", readers.clock(), LiveVolume(load_site(readers.site)).verify)
        assert canary not in exported.read_text()
        assert "device_key" not in exported.read_text() and "reader_sources" not in exported.read_text()
        call("DELETE", path, 204)
        assert not query(readers.database, "SELECT 1 FROM reader_credentials")
        assert all((method, route.replace("{source_id}", created["id"])) in seen for method, route in ROUTES)
    assert all(canary not in str(tuple(event)) for event in query(readers.database, "SELECT * FROM audit_events"))
    assert canary not in caplog.text


@pytest.mark.parametrize("community", [COMMUNITY, "a"], ids=["sentinel", "single-byte"])
def test_discovery_omits_serial_containing_community(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], community: str,
) -> None:
    walk = community_echo_walk()
    walk[(*st4UnitProductSN, 2)] = f"UNIT-{community}-SERIAL"
    walk[(*st4UnitProductSN, 3)] = f"UNIT-{community.swapcase()}-SERIAL"
    sim = snmp_server(walk, community=community)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert response.status_code == 200
        assert COMMUNITY not in response.text, "Discovery returned the community in a serial"
        identities = response.json()["identities"]
        assert "SYNTH-DUAL-S4" in identities
        assert walk[(*st4UnitProductSN, 3)] in identities
        assert all(community not in identity for identity in identities), "Discovery accepted a colliding serial"


@pytest.mark.parametrize("boundary", ["response", "stored"])
def test_enable_refuses_serial_containing_community(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], boundary: str,
) -> None:
    sim = snmp_server(community_echo_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        response = client.post(
            f"{READERS}/{source['id']}/enable", headers={**security, "If-Match": '"reader-1"'},
            json={"identity": COLLIDING_SERIAL},
        )
        if boundary == "response":
            assert COMMUNITY not in response.text, "Enable returned the community as the bound serial"
        else:
            bindings = query(readers.database, "SELECT object_id FROM source_bindings")
            assert all(COMMUNITY not in row["object_id"] for row in bindings), "Stored binding contains the community"
            assert not bindings
        assert (response.status_code, response.json()) == (409, {"detail": "identity_mismatch"})
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        (bound,) = query(readers.database, "SELECT object_id FROM source_bindings")
        assert bound["object_id"] == "SYNTH-DUAL-S4"


@pytest.mark.parametrize("boundary", ["device_key", "label", "inventory", "seed", "skipped"])
def test_outlet_omits_id_containing_community(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], tmp_path: Path, boundary: str,
) -> None:
    sim = snmp_server(community_echo_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enabled = enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        if boundary in {"device_key", "label"}:
            rows = query(readers.database, "SELECT device_key, label FROM components WHERE kind = 'outlet'")
            identifiers = [row[boundary] for row in rows]
            assert "AA1" in identifiers
            assert all(COMMUNITY not in value for value in identifiers), f"Stored outlet {boundary} contains the community"
        elif boundary == "inventory":
            inventory = client.get(INVENTORY)
            assert inventory.status_code == 200
            components = inventory.json()["assets"][0]["components"]
            assert any(row["kind"] == "outlet" and row["label"] == "AA1" for row in components)
            assert COMMUNITY not in inventory.text, "Inventory returned the community in an outlet"
        elif boundary == "seed":
            exported = tmp_path / "export.yaml"
            volume = LiveVolume(load_site(readers.site))
            export_seed(readers.database, exported, "synthetic operator", readers.clock(), volume.verify)
            seed = exported.read_text()
            assert "label: AA1\n" in seed
            assert COMMUNITY not in seed, "Seed export contains the community in an outlet label"
        else:
            poll(readers)
            assert outlets(client, source["asset_id"])["AA1"]["energized"]["value"] is True
            assert enabled["skipped"] == 2, "Enable did not skip both colliding outlets"


def test_colliding_serial_logs_only_discovery_status(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], caplog: pytest.LogCaptureFixture,
) -> None:
    sim = snmp_server(community_echo_walk())
    caplog.set_level("INFO")
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        path = f"{READERS}/{source['id']}/discover"
        assert client.post(path, headers=security).status_code == 200
        del sim.walk[(*st4UnitProductSN, 1)]
        response = client.post(path, headers=security)
    assert COMMUNITY not in caplog.text, "The reader log contains the community in a serial"
    messages = [record.getMessage() for record in caplog.records if record.name == "hub.api.readers"]
    assert messages == [
        f"Reader source {source['id']} discover: ok", f"Reader source {source['id']} discover: 502",
    ], "A discovery with no usable serial must log a fixed failure status"
    assert (response.status_code, response.json()) == (502, {"detail": "invalid_reply"})


def test_single_credential_reader() -> None:
    hub = Path(__file__).parents[1]
    readers = []
    for path in hub.rglob("*.py"):
        if "tests" in path.relative_to(hub).parts:
            continue
        tree = ast.parse(path.read_text())
        functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            sql = " ".join(node.value.casefold().split())
            if not re.search(r"\bselect\b.*\b(?:from|join)\s+reader_credentials\b", sql):
                continue
            relative = str(path.relative_to(hub))
            presence = ", exists (select 1 from reader_credentials c where c.source_id = r.id) as credential_set"
            if (relative, sql) == ("readers/store.py", presence):
                continue
            owners = [fn for fn in functions if fn.lineno <= node.lineno <= (fn.end_lineno or 0)]
            owner = max(owners, key=lambda fn: fn.lineno).name if owners else "<module>"
            readers.append((relative, owner))
    assert readers == [("readers/store.py", "load_dispatch")]
