import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub import live
from hub.app import create_app
from hub.demo import fixture_open
from hub.inventory.seed import import_seed
from hub.inventory.write import DiscoveredComponent
from hub.models import stamp
from hub.readers import fixture
from hub.readers.claims import SourceClaims
from hub.readers.device import Found, PortReading, Target
from hub.readers.refresh import Refresh, live_plan
from hub.readers.vault import Vault
from hub.tests.readers import READERS, SITE_ID, enable, observation, reader_site
from hub.tests.support import (
    ORIGIN,
    TestClock,
    fixture_client,
    live_client,
    live_seeded,
    login,
    provision,
    seeded,
)
from hub.tests.test_machine_access import PREFIX, bearer, check_pdus, check_switches, issue


def read(client: TestClient, section: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    response = client.get(section, headers=headers)
    assert response.status_code == 200, response.text
    data: dict[str, Any] = response.json()
    return data


async def poll(refresh: Refresh) -> None:
    async with asyncio.timeout(20):
        refresh.tick()
        await refresh.drain()


def switch_view(client: TestClient, asset: str) -> dict[str, Any]:
    switches: list[dict[str, Any]] = read(client, "/api/v1/networking")["switches"]
    view, = [row for row in switches if row["asset"]["id"] == asset]
    return view


def test_snapshot_v1_rejects_administrative_state(tmp_path: Path) -> None:
    database, site = live_seeded(tmp_path)
    clock = TestClock()
    source = "source-sw-1"
    operator = "synthetic snapshot operator"
    capture = tmp_path / "capture.json"
    port = {"id": "p3", "speed_mbps": 1000, "vlans": [20], "macs": ["02:00:00:00:00:01"]}

    def write_capture(reading: dict[str, object]) -> None:
        capture.write_text(json.dumps({
            "format": "portsnplugs.switch-snapshot/1", "source_id": source, "identity": "SYNTH-0001",
            "captured_at": stamp(clock()), "provenance": "Synthetic dashboard test", "ports": [reading],
        }))

    assert live.commission(database, site, source, operator, clock()) is None
    write_capture(port)
    assert live.import_snapshot(database, site, source, operator, capture, clock()) is None
    viewer = provision(database)
    with live_client(database, clock, site=site) as client:
        login(client, viewer)
        prior = switch_view(client, "sw-1")
        original = next(part for part in prior["ports"] if part["id"] == port["id"])
        assert original["speed"]["value"] == 1000
        assert original["admin_state"] == {"value": None, "unit": None, "reason": "Not observed"}
        assert prior["observation"]["sample_at"] == prior["observation"]["collected_at"] == "2026-12-05T12:00:01Z"
        for state in ("up", None):
            clock.advance(1)
            write_capture({**port, "admin_state": state})
            refused = live.import_snapshot(database, site, source, operator, capture, clock())
            assert refused is not None and refused.code == "invalid_snapshot"
            assert switch_view(client, "sw-1") == prior


def test_packaged_switch_v1_rejects_administrative_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    clock = TestClock()
    source = "source-switch"
    reply = tmp_path / "payloads" / "switch.json"
    reply.parent.mkdir()
    original = (fixture.FIXTURES / "payloads" / "switch.json").read_bytes()
    reply.write_bytes(original)

    async def transport(config: fixture.Source) -> fixture.Reply:
        if config.id != source:
            return await fixture.packaged_transport(config)
        with monkeypatch.context() as patched:
            patched.setattr(fixture, "FIXTURES", tmp_path)
            return await fixture.packaged_transport(config)

    refresh = Refresh(database, fixture_open(database, "dual"), claims=SourceClaims(), clock=clock, transport=transport)
    asyncio.run(poll(refresh))
    previous = observation(database, source)
    assert previous is not None and previous["failure"] is None
    viewer = provision(database)
    with fixture_client(database, clock=clock) as client:
        login(client, viewer)
        before = switch_view(client, "fabric")
        port = next(part for part in before["ports"] if part["id"] == "p3")
        assert port["speed"]["value"] == 1000
        assert port["admin_state"] == {"value": None, "unit": None, "reason": "Not observed"}
        assert before["observation"]["collected_at"] == "2026-12-05T12:00:01Z"
        for state in ("down", None):
            payload = json.loads(original)
            payload["sample"]["ports"][0]["admin_state"] = state
            reply.write_text(json.dumps(payload))
            clock.advance(601)
            asyncio.run(poll(refresh))
            current = observation(database, source)
            assert current is not None and current["failure"] == "invalid_reply"
            assert current["last_attempt_at"] == stamp(clock())
            for key in ("sample_json", "collected_at", "sample_at"):
                assert current[key] == previous[key], f"Rejected fixture {state!r} replaced {key}"
            view = switch_view(client, "fabric")
            assert view["ports"] == before["ports"]
            for key in ("collected_at", "sample_at"):
                assert view["observation"][key] == before["observation"][key]


def test_live_states_reach_linked_components_without_machine_disclosure(tmp_path: Path) -> None:
    database, site = reader_site(tmp_path)
    clock = TestClock()
    port_two, port_three = "synthetic-ethernet-12", "synthetic-ethernet-13"
    seed = fixture.demo_seed("dual").replace(b"demo-dual", SITE_ID.encode()).replace(
        b"{id: p2}", f'{{id: p2, label: "{port_two}"}}'.encode(),
    ).replace(b"{id: p3}", f'{{id: p3, label: "{port_three}"}}'.encode())
    import_seed(database, seed, "synthetic operator", clock(), expected_profile=f"live:{SITE_ID}")
    switch_id, pdu_id = "SYNTH-SWITCH-PRIVATE", "SYNTH-PDU-PRIVATE"
    bound_reads = []

    async def switch(target: Target, identity: str | None) -> Found:
        assert target.host == "127.0.0.1" and identity in (None, switch_id)
        if identity is not None:
            bound_reads.append(identity)
        return Found(
            (switch_id,), "Synthetic switch",
            components=(DiscoveredComponent("port", port_two), DiscoveredComponent("port", port_three)),
            ports=(PortReading(port_three, 1000, (20,), ("02:00:00:00:00:01",), "down"),
                   PortReading(port_two, 1000, (25,), (), "up")),
        )

    async def pdu(target: Target, identity: str | None) -> Found:
        assert target.host == "127.0.0.1" and identity in (None, pdu_id)
        if identity is not None:
            bound_reads.append(identity)
        return Found(
            (pdu_id,), "Synthetic PDU",
            components=(DiscoveredComponent("outlet", "o1", "b1"), DiscoveredComponent("outlet", "o2", "b1")),
            outlet_states=(("o2", True), ("o1", False)),
        )

    readers = {"snmp-switch": switch, "snmp-sentry": pdu}
    volume = live.LiveVolume(live.load_site(site))
    refresh = Refresh(database, volume, claims=SourceClaims(), clock=clock, plan=live_plan(database, volume, readers, Vault()))
    editor = provision(database, "editor")
    app = create_app(database=database, site=site, origin=ORIGIN, clock=clock, machine_enabled=True,
                     readers=readers, egress=lambda _address: True, schedule=False)
    with TestClient(app, base_url=ORIGIN) as client:
        security = login(client, editor)
        for adapter, asset, identity in (("snmp-switch", "fabric", switch_id), ("snmp-sentry", "strip-a", pdu_id)):
            response = client.post(READERS, headers=security, json={
                "adapter": adapter, "asset_id": asset, "host": "127.0.0.1", "port": 161,
                "credential": {"community": "synthetic-community"},
            })
            assert response.status_code == 201, response.text
            enabled = enable(client, security, response.json()["id"], 1, identity)
            assert (enabled["created"], enabled["adopted"]) == (0, 2), enabled
        bound_reads.clear()
        asyncio.run(poll(refresh))
        assert sorted(bound_reads) == sorted([switch_id, pdu_id])

        networking = switch_view(client, "fabric")
        ports = {port["id"]: port for port in networking["ports"]}
        assert networking["observation"]["quality"] == "fresh"
        assert {key: port["admin_state"]["value"] for key, port in ports.items()} == {
            "p1": None, "p2": "up", "p3": "down",
        }, "Administrative states must follow the mapped port IDs"
        assert ports["p2"]["speed"]["value"] == ports["p3"]["speed"]["value"] == 1000
        assert ports["p3"]["vlans"]["value"] == [20]
        assert ports["p3"]["macs"]["value"] == ["02:00:00:00:00:01"]
        pdus = read(client, "/api/v1/power")["pdus"]
        strip, = [pdu for pdu in pdus if pdu["asset"]["id"] == "strip-a"]
        outlets = {item["id"]: item for bank in strip["banks"] for item in bank["outlets"]}
        assert strip["observation"]["quality"] == "fresh"
        assert {key: item["energized"]["value"] for key, item in outlets.items()} == {"o1": False, "o2": True}
        node_path = "/nodes/compute"
        linked = read(client, "/api/v1" + node_path)["node"]
        assert linked["switches"][0]["ports"] == [ports["p3"]]
        assert linked["pdus"][0]["banks"][0]["outlets"] == [outlets["o1"]]

        client.cookies.clear()
        token = issue(database, volume.verify, clock)
        public_network = read(client, PREFIX + "/networking", bearer(token))
        public_node = read(client, PREFIX + node_path, bearer(token))["node"]
        for public, expected_ids in ((public_network, ["p1", "p2", "p3"]), (public_node, ["p3"])):
            fabric, = [item for item in public["switches"] if item["asset"]["id"] == "fabric"]
            assert sorted(port["id"] for port in fabric["ports"]) == expected_ids
            linked_port, = [port for port in fabric["ports"] if port["id"] == "p3"]
            assert linked_port["vlans"]["value"] == [20]
            assert linked_port["link"]["id"] == "network-compute"
            check_switches(public["switches"])
            encoded = json.dumps(public)
            for private in ("admin_state", switch_id, pdu_id, port_two, port_three, "02:00:00:00:00:01", "127.0.0.1"):
                assert private not in encoded
        public_strip, = [pdu for pdu in public_node["pdus"] if pdu["asset"]["id"] == "strip-a"]
        check_pdus([public_strip])
        assert public_strip["banks"][0]["outlets"][0]["energized"] == {"value": False, "unit": None}

    schemas = app.openapi()["components"]["schemas"]
    assert set(schemas["MachinePort"]["properties"]) == {"id", "speed", "vlans", "link"}
    assert set(schemas["MachineOutlet"]["properties"]) == {"id", "energized", "link"}
    assert "admin_state" in schemas["Port"]["properties"]
