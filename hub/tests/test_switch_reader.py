import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub import live
from hub.inventory.seed import import_seed
from hub.readers import snmp
from hub.readers.ber import OID
from hub.tests.readers import (
    READERS,
    SITE_ID,
    ReaderCase,
    dump,
    enable,
    observation,
    query,
    reader_site,
)
from hub.tests.sentry import poll
from hub.tests.sim import switch_table as table
from hub.tests.sim.snmp import FIXTURES, ReplyRows, Request, Simulator, Walk
from hub.tests.support import INVENTORY, write_headers


def add_switch(client: TestClient, security: dict[str, str], sim: Simulator, **fields: Any) -> dict[str, Any]:
    body = {
        "adapter": "snmp-switch", "host": "127.0.0.1", "port": sim.port,
        "credential": {"community": sim.community.decode()}, "timeout_seconds": 60, **fields,
    }
    if "asset_id" not in fields:
        body["name"] = "Synthetic switch"
    response = client.post(READERS, headers=security, json=body)
    assert response.status_code == 201, response.text
    created: dict[str, Any] = response.json()
    return created


def stored_ports(readers: ReaderCase, source: dict[str, Any]) -> dict[str, dict[str, Any]]:
    row = observation(readers.database, source["id"])
    assert row is not None and row["failure"] is None, None if row is None else row["failure"]
    sample = json.loads(row["sample_json"])["sample"]
    assert sample["kind"] == "switch"
    components = query(readers.database, "SELECT id, label FROM components WHERE asset_id = ?", source["asset_id"])
    labels = {part["id"]: part["label"] for part in components}
    return {labels[port["id"]]: port for port in sample["ports"]}


def test_reader_equals_snapshot_import(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], tmp_path: Path,
) -> None:
    sim = snmp_server(table.switch_walk())
    asset, source_id = "test-switch", "switch-snapshot"
    port_ids = ("port-a", "port-b")
    offline_db, offline_site = reader_site(tmp_path / "offline", [{
        "id": source_id, "adapter": "switch-snapshot", "asset_id": asset,
        "identity": table.IDENTITY, "ports": port_ids, "freshness_seconds": 3600, "future_tolerance_seconds": 0,
    }])
    seed = json.dumps({
        "schema_version": 1, "site_id": SITE_ID, "site_name": "Example Reader Site", "inventory_revision": "seed-1",
        "assets": [{"id": asset, "kind": "switch", "name": "Seeded switch", "ports": [
            {"id": identifier, "label": name} for identifier, name in zip(port_ids, (table.PORT_A, table.PORT_B), strict=True)
        ]}], "links": [], "sources": [],
    }).encode()
    for database in (readers.database, offline_db):
        import_seed(database, seed, "synthetic fixture", readers.clock(), expected_profile=f"live:{SITE_ID}")
    assert live.commission(offline_db, offline_site, source_id, "synthetic operator", readers.clock()) is None
    capture = tmp_path / "capture.json"
    capture.write_text(json.dumps(table.snapshot(source_id, port_ids)))
    assert live.import_snapshot(offline_db, offline_site, source_id, "synthetic operator", capture, readers.clock()) is None

    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim, asset_id=asset)
        result = enable(client, security, source["id"], 1, table.IDENTITY)
        assert (result["created"], result["adopted"]) == (0, 2)
        poll(readers)
    live_row = observation(readers.database, source["id"])
    offline_row = observation(offline_db, source_id)
    assert live_row is not None and offline_row is not None
    assert json.loads(live_row["sample_json"])["sample"] == json.loads(offline_row["sample_json"])["sample"]


def test_multi_mac_port(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    served: set[OID] = set()

    def record(request: Request, rows: ReplyRows) -> ReplyRows:
        for prefix in (*table.Q_COLUMNS, *table.BRIDGE_COLUMNS):
            if request.names == (prefix,) and any(oid[:len(prefix)] == prefix for oid, _ in rows):
                served.add(prefix)
        return rows

    sim = snmp_server(table.switch_walk(), reply=record)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        served.clear()
        poll(readers)
    assert served == {*table.BRIDGE_COLUMNS, *table.Q_COLUMNS}
    ports = stored_ports(readers, source)
    assert set(ports) == {table.PORT_A, table.PORT_B}
    assert tuple(ports[table.PORT_A]["macs"]) == (table.MAC_M, table.MAC_N, table.MAC_LEGACY)
    assert tuple(ports[table.PORT_B]["macs"]) == (table.MAC_M,)


@pytest.mark.parametrize("variant", ["bridge-only", "q-bridge-only", "neither", "missing-ifName", "dot1d-status-refused"])
def test_missing_tables(readers: ReaderCase, snmp_server: Callable[..., Simulator], variant: str) -> None:
    sim = snmp_server(table.switch_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        absent: tuple[OID, ...] = {
            "bridge-only": (*table.Q_COLUMNS, table.CURRENT_COLUMN, table.STATIC_VLAN),
            "q-bridge-only": table.BRIDGE_COLUMNS,
            "neither": (*table.Q_COLUMNS, *table.BRIDGE_COLUMNS),
            "missing-ifName": (table.IF_NAME,),
        }.get(variant, ())

        def refuse_status(request: Request, rows: ReplyRows) -> ReplyRows | None:
            return None if request.names == (table.BRIDGE_COLUMNS[1],) else rows

        sim.walk = {oid: value for oid, value in sim.walk.items()
                    if not any(oid[:len(prefix)] == prefix for prefix in absent)}
        if variant == "dot1d-status-refused":
            sim.reply = refuse_status
        sim.requests.clear()
        poll(readers)
    row = observation(readers.database, source["id"])
    assert row is not None
    if variant == "missing-ifName":
        assert (row["failure"], row["sample_json"]) == ("invalid_reply", None)
    elif variant == "dot1d-status-refused":
        starts = [request.names[0] for request in sim.requests]
        assert all(prefix in starts for prefix in (*table.Q_COLUMNS, *table.BRIDGE_COLUMNS))
        assert (row["failure"], row["sample_json"] is None) == ("refused", True)
    else:
        ports = stored_ports(readers, source)
        expected = {
            "bridge-only": ((table.MAC_M, table.MAC_LEGACY), ()),
            "q-bridge-only": ((table.MAC_M, table.MAC_N), (table.MAC_M,)),
            "neither": ((), ()),
        }
        assert tuple(tuple(ports[name]["macs"]) for name in (table.PORT_A, table.PORT_B)) == expected[variant]
        if variant == "bridge-only":
            assert all(port["vlans"] == [] for port in ports.values())


@pytest.mark.parametrize("failure", ["timeout", "identity_mismatch", "absent-identity"])
def test_timeout_and_identity(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    sim = snmp_server(table.switch_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        history = sim.all_requests
        sim.requests.clear()
        if failure == "identity_mismatch":
            assert isinstance(history, tuple) and history
            assert sim.all_requests == history
        if failure == "timeout":
            monkeypatch.setattr(snmp, "WAIT_SECONDS", 0.1)
            sim.mode = "silent"
        elif failure == "absent-identity":
            del sim.walk[table.BRIDGE_ADDRESS]
        else:
            sim.walk[table.BRIDGE_ADDRESS] = b"\x02\x15\x00\x00\x00\x99"
        poll(readers)
    failed = observation(readers.database, source["id"])
    assert failed is not None
    expected = "timeout" if failure == "timeout" else "identity_mismatch"
    assert (failed["failure"], failed["sample_json"] is None) == (expected, True)
    assert [request.names for request in sim.requests] == [(table.BRIDGE_ADDRESS,)] * (2 if failure == "timeout" else 1)


@pytest.mark.parametrize("variant", ["current", "current-local", "static"])
def test_local_vlan_indexes(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], caplog: pytest.LogCaptureFixture, variant: str,
) -> None:
    sim = snmp_server(table.switch_walk(vlans=variant))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        caplog.clear()
        sim.requests.clear()
        poll(readers)
    ports = stored_ports(readers, source)
    assert tuple(ports[table.PORT_A]["vlans"]) == (() if variant == "current-local" else (10,))
    assert tuple(ports[table.PORT_B]["vlans"]) == ()
    assert any(request.names == (table.STATIC_VLAN,) for request in sim.requests) == (variant == "static")
    records = [record for record in caplog.records if record.name == "hub.readers.switch"]
    assert [record.getMessage() for record in records] == ["vlan_local_index_unsupported"]


def test_timefilter_duplicates_ignored(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    walk = table.switch_walk(vlans="empty")
    for mark in (0, 5, 9):
        walk[(*table.CURRENT_COLUMN, mark, 10)] = b"\x40"
    for vlan in range(100, 125):
        walk[(*table.CURRENT_COLUMN, 5, vlan)] = b"\x40"
    sim = snmp_server(walk)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        sim.requests.clear()
        poll(readers)
    starts = [request.names[0] for request in sim.requests if request.names[0][:len(table.CURRENT_COLUMN)] == table.CURRENT_COLUMN]
    assert starts and starts[0] == table.CURRENT_VLAN
    assert all(start < (*table.CURRENT_COLUMN, 5) for start in starts)
    assert stored_ports(readers, source)[table.PORT_A]["vlans"] == [10]


def bulk_table(variant: str) -> Walk:
    walk: Walk = {table.BRIDGE_ADDRESS: bytes(table.octets(table.IDENTITY)), (*table.CURRENT_VLAN, 10): b"\x80"}
    interfaces = 1 if variant in ("port-exact", "port-overflow") else 9
    table.interfaces(walk, tuple((i + 100, f"Port {i}", 6, 1000) for i in range(1, interfaces + 1)))
    walk.update({(*table.BRIDGE_IF_INDEX, i): i + 100 for i in range(1, interfaces + 1)})
    if interfaces == 1:
        q_count, bridge_count, bridge_start = (4096, 10, 0) if variant == "port-exact" else (4096, 1, 4096)
    elif variant == "exact":
        q_count, bridge_count, bridge_start = 32768, 0, 32768
    else:
        q_count, bridge_count, bridge_start = 16384, 16385, 16384
    table.fdb(walk, table.Q_COLUMNS, [
        ((101, 2, 21, *i.to_bytes(4, "big")), i % interfaces + 1, 3) for i in range(q_count)
    ])
    table.fdb(walk, table.BRIDGE_COLUMNS, [
        ((2, 21, *i.to_bytes(4, "big")), i % interfaces + 1, 3)
        for i in range(bridge_start, bridge_start + bridge_count)
    ])
    if variant.startswith("port-column"):
        del walk[(*table.BRIDGE_COLUMNS[1], 2, 21, *(32768).to_bytes(4, "big"))]
    if variant.startswith("status-column"):
        del walk[(*table.BRIDGE_COLUMNS[0], 2, 21, *(32768).to_bytes(4, "big"))]
    return walk


@pytest.mark.parametrize("variant", [
    "port-column-exit", "port-column-short", "status-column-exit", "status-column-short",
    "exact", "port-exact", "port-overflow",
])
def test_table_bounds(readers: ReaderCase, snmp_server: Callable[..., Simulator], variant: str) -> None:
    complete = bulk_table(variant)
    # Commission the fixture's Ethernet names, then exercise table limits on a scheduled read.
    sim = snmp_server({oid: value for oid, value in complete.items() if not any(
        oid[:len(prefix)] == prefix for prefix in (*table.Q_COLUMNS, *table.BRIDGE_COLUMNS)
    )})
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        enable(client, security, source["id"], 1, table.IDENTITY)
        sim.use_fixed_walk(complete)
        overflow = "-column-" in variant
        column = table.BRIDGE_COLUMNS[1 if variant.startswith("status-") else 0]
        last = (*column, 2, 21, *(32768).to_bytes(4, "big"))
        penultimate_batch = (*column, 2, 21, *(32758).to_bytes(4, "big"))
        tails: list[ReplyRows] = []
        empty: set[OID] = set()

        def record(request: Request, rows: ReplyRows) -> ReplyRows:
            start = request.names[0]
            if start == penultimate_batch:
                inside = [row for row in rows if row[0][:len(column)] == column]
                result = inside if variant.endswith("-short") else rows[:len(inside) + 1]
                tails.append(result)
                return result
            if start in table.BRIDGE_COLUMNS and rows and rows[0][0][:len(start)] != start:
                empty.add(start)
            return rows

        sim.reply = record
        sim.requests.clear()
        poll(readers)
    row = observation(readers.database, source["id"])
    assert row is not None
    if overflow:
        tail, = tails
        assert tail[9][0] == last
        assert len(tail) == (10 if variant.endswith("-short") else 11)
        if len(tail) == 11:
            assert tail[10][0][:len(column)] != column
        resumed = any(request.names == (last,) for request in sim.requests)
        stored_count = sum(len(port["macs"]) for port in stored_ports(readers, source).values()) if row["sample_json"] else 0
        assert (row["failure"], row["sample_json"] is None) == ("too_large", True), (stored_count, resumed)
        assert not resumed
        assert not any(request.names == (table.CURRENT_VLAN,) for request in sim.requests)
        if variant.startswith("port-column"):
            assert not any(request.names == (table.BRIDGE_COLUMNS[1],) for request in sim.requests)
    elif variant == "port-overflow":
        assert (row["failure"], row["sample_json"] is None) == ("too_large", True)
    elif variant == "port-exact":
        assert (row["failure"], row["sample_json"] is None) == (None, False)
        port, = stored_ports(readers, source).values()
        assert tuple(port["macs"]) == tuple((b"\x02\x15" + i.to_bytes(4, "big")).hex(":") for i in range(4096))
    else:
        assert (row["failure"], row["sample_json"] is None) == (None, False)
        assert empty == set(table.BRIDGE_COLUMNS)
        ports = stored_ports(readers, source)
        counts = [len(port["macs"]) for port in ports.values()]
        assert len(counts) == 9 and max(counts) <= 4096 and sum(counts) == 32768


def add_link(client: TestClient, security: dict[str, str], switch: str, port: str) -> tuple[str, str]:
    def create(path: str, body: dict[str, Any]) -> str:
        reply = client.post(INVENTORY + path, headers=write_headers(client, security), json=body)
        assert reply.status_code == 201, reply.text
        return str(reply.json()["id"])

    node = create("/assets", {"kind": "node", "name": "Synthetic node"})
    interface = create(f"/assets/{node}/components", {"kind": "interface", "label": "Test NIC"})
    link = create("/links", {
        "kind": "ethernet", "a": {"asset_id": switch, "component_id": port},
        "b": {"asset_id": node, "component_id": interface}, "confirmed": True, "evidence_note": "Synthetic verified link",
    })
    return node, link


@pytest.mark.parametrize("variant", ["create", "too-many", "missing", "rename"])
def test_port_discovery(readers: ReaderCase, snmp_server: Callable[..., Simulator], variant: str) -> None:
    walk = table.switch_walk()
    if variant == "too-many":
        walk = {table.BRIDGE_ADDRESS: walk[table.BRIDGE_ADDRESS]}
        table.interfaces(walk, tuple((i, f"Ethernet {i}", 6, 1000) for i in range(1, 1026)))
    sim = snmp_server(walk)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        path = f"{READERS}/{source['id']}"
        reply = client.post(path + "/discover", headers=security)
        assert reply.status_code == 200 and reply.json()["identities"] == [table.IDENTITY]
        assert [request.names for request in sim.requests] == [(table.BRIDGE_ADDRESS,)]
        if variant == "too-many":
            before = dump(readers.database)
            assert enable(client, security, source["id"], 1, table.IDENTITY, expected=502) == {"detail": "too_large"}
            assert dump(readers.database) == before
            return
        revision = client.get(INVENTORY).json()["revision"]
        enabled = enable(client, security, source["id"], 1, table.IDENTITY)
        assert client.get(INVENTORY).json()["revision"] == revision + 1
        component_query = "SELECT id, kind, label, device_key FROM components WHERE asset_id = ? ORDER BY label"
        rows = query(readers.database, component_query, source["asset_id"])
        assert [tuple(row)[1:] for row in rows] == [("port", name, name) for name in (table.PORT_A, table.PORT_B)]
        assert (enabled["created"], enabled["adopted"], enabled["skipped"]) == (2, 0, 2)
        port_id = rows[0]["id"]
        if variant == "missing":
            node, link = add_link(client, security, source["asset_id"], port_id)
            assert client.post(path + "/disable", headers=security).status_code == 200
            del sim.walk[(*table.IF_NAME, 100)]
            again = enable(client, security, source["id"], 1, None)
            assert (again["created"], again["missing"]) == (0, 1)
            assert [tuple(row) for row in query(readers.database, component_query, source["asset_id"])] == [
                tuple(row) for row in rows
            ]
            node_view = client.get(f"/api/v1/nodes/{node}").json()["node"]
            assigned, = [port for switch in node_view["switches"] for port in switch["ports"]]
            assert (assigned["id"], assigned["link"]["id"]) == (port_id, link)
        if variant == "rename":
            url = f"{INVENTORY}/assets/{source['asset_id']}/components/{port_id}"
            response = client.patch(url, headers=write_headers(client, security), json={"label": "Editor name"})
            assert response.status_code == 200, response.text
        poll(readers)
    ports = stored_ports(readers, source)
    if variant == "missing":
        assert set(ports) == {table.PORT_B}
    else:
        expected = "Editor name" if variant == "rename" else table.PORT_A
        assert set(ports) == {expected, table.PORT_B}
        assert ports[expected]["id"] == port_id and ports[expected]["speed_mbps"] == 10000


def test_switch_peer_cannot_echo_community(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    community = "FAKE-COMMUNITY"
    walk = table.switch_walk()
    walk[(*table.IF_NAME, 100)] = f"Ethernet {community} suffix"
    sim = snmp_server(walk, community=community)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        assert enable(client, security, source["id"], 1, table.IDENTITY)["created"] == 1
        poll(readers)
        for url in (READERS, "/api/v1/sources", "/api/v1/networking", INVENTORY, "/api/v1/audit"):
            response = client.get(url)
            assert response.status_code == 200 and community not in response.text


@pytest.mark.parametrize("collision", ["rendered", "raw", "learned"])
def test_mac_fields_keep_community(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], collision: str,
) -> None:
    walk = table.switch_walk()
    expected: tuple[str, ...] = (table.MAC_M, table.MAC_N, table.MAC_LEGACY)
    if collision == "rendered":
        # "0" occurs in the rendered bridge address and in every rendered learned MAC.
        community, identity = "0", table.IDENTITY
    elif collision == "learned":
        # The ASCII bytes of "FAKE" occur in one learned MAC and not in the bridge address.
        community, identity, colliding = "FAKE", table.IDENTITY, "46:41:4b:45:01:10"
        table.fdb(walk, table.Q_COLUMNS, [((101, *table.octets(colliding)), 2, 3)])
        expected = (table.MAC_M, table.MAC_N, table.MAC_LEGACY, colliding)
    else:
        # The ASCII bytes of "FAKE" are the first four octets of the bridge address and one learned MAC.
        community, identity, colliding = "FAKE", "46:41:4b:45:00:01", "46:41:4b:45:01:10"
        walk[table.BRIDGE_ADDRESS] = bytes(table.octets(identity))
        table.fdb(walk, table.Q_COLUMNS, [((101, *table.octets(colliding)), 2, 3)])
        expected = (*expected, colliding)
    sim = snmp_server(walk, community=community)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_switch(client, security, sim)
        reply = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert reply.status_code == 200 and reply.json() == {
            "identities": [identity], "provenance": "Dell OS9 SNMP", "bound_identity": None, "revision": 1,
        }, reply.text
        enable(client, security, source["id"], 1, identity)
        poll(readers)
    assert tuple(stored_ports(readers, source)[table.PORT_A]["macs"]) == expected


def test_committed_walk_matches_generator() -> None:
    assert (FIXTURES / "switch.walk").read_text() == table.numeric_walk(table.switch_walk())
