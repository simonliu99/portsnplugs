import asyncio
from pathlib import Path

from hub.db import initialize
from hub.demo import fixture_open
from hub.inventory.seed import import_seed
from hub.readers.claims import SourceClaims
from hub.readers.fixture import demo_seed
from hub.readers.refresh import Refresh
from hub.tests.support import CAPTURED, TestClock, fixture_client, login, provision, seeded


def test_read_round_trip(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    clock = TestClock()
    refresh = Refresh(database, fixture_open(database, "dual"), claims=SourceClaims(), clock=clock)

    async def populate() -> None:
        refresh.tick()
        await refresh.drain()

    asyncio.run(populate())
    account = provision(database)
    with fixture_client(database, clock=clock) as client:
        login(client, account)
        networking = client.get("/api/v1/networking").json()
        node = client.get("/api/v1/nodes/compute").json()["node"]
        switch = networking["switches"][0]
        assert switch["lags"][0]["member_ids"] == ["p1", "p2"]
        port = next(port for port in switch["ports"] if port["id"] == "p3")
        assert port["macs"]["value"] == ["02:00:00:00:00:01", "02:00:00:00:00:02"]
        assert port["speed"] == {"unit": "Mbps", "value": 1000, "reason": None}
        assert port["vlans"]["value"] == [20]
        assert port["link"] == node["switches"][0]["ports"][0]["link"]
        assert port["link"]["b"]["asset"]["id"] == "compute"
        assert port["link"]["verifier"] == "fixture-author"
        assert port["link"]["source_revision"] == "dual-001"
        assert port["link"]["revision"] == 1
        assert port["link"]["verified_at"].startswith("2026-12-05")

        power = client.get("/api/v1/power").json()
        for index, psu in enumerate(("ps1", "ps2")):
            outlets = power["pdus"][index]["banks"][0]["outlets"]
            assert [outlet["id"] for outlet in outlets] == ["o1", "o2"]
            assert outlets[1]["link"] is None
            link = outlets[0]["link"]
            assert link == node["pdus"][index]["banks"][0]["outlets"][0]["link"]
            assert link["b"]["component_id"] == psu
        assert power["ups"][0]["runtime"]["value"] == 1240
        assert node["cpu"]["value"] == 24
        assert node["memory"]["unit"] == "bytes"
        assert node["filesystems"]["value"][0]["mount"] == "/"
        assert node["grafana_url"] == "https://grafana.example.test/d/demo-node"

        assert {node["id"] for node in client.get("/api/v1/nodes").json()["nodes"]} == {
            "compute", "inventory-only",
        }
        inventory_only = client.get("/api/v1/nodes/inventory-only").json()["node"]
        assert inventory_only["cpu"] == {"value": None, "unit": "%", "reason": "No metrics binding"}
        assert inventory_only["grafana_url"] is None
        assert client.get("/api/v1/nodes/absent").status_code == 404


def test_active_fixture_rejects_replaced_volume(tmp_path: Path) -> None:
    original = seeded(tmp_path)
    other = tmp_path / "other.db"
    initialize(other, "demo-dual", "Other site", "ordinary")
    raw = demo_seed("dual").replace(b"Dual Feed Demo", b"Other Synthetic Site")
    import_seed(other, raw, "fixture-operator", CAPTURED)
    current, replacement = tmp_path / "current.db", tmp_path / "replacement.db"
    current.symlink_to(original)
    replacement.symlink_to(other)
    routes = ("networking", "power", "nodes", "nodes/compute", "sources")
    account = provision(original)
    with fixture_client(current) as client:
        login(client, account)
        for route in routes:
            response = client.get(f"/api/v1/{route}")
            assert response.status_code == 200
            assert response.json()["site"]["name"] == "Dual Feed Demo"
        replacement.replace(current)
        for route in routes:
            response = client.get(f"/api/v1/{route}")
            assert response.status_code == 503
            assert response.json() == {"detail": "Inventory is unavailable"}


def test_components_in_natural_order(tmp_path: Path) -> None:
    database = tmp_path / "sort.db"
    initialize(database, "demo-dual", "Dual Feed Demo", "demo:dual")
    raw = demo_seed("dual").replace(
        b"outlets: [{id: o1, bank: b1}, {id: o2, bank: b1}]",
        b"outlets: [{id: o-c, bank: b1, label: AA1}, {id: o-b, bank: b1, label: AA2}, {id: o-a, bank: b1, label: AA10}]",
        1,
    ).replace(b"strip-a/o1", b"strip-a/o-c")
    import_seed(database, raw, "synthetic operator", CAPTURED)
    editor = provision(database, "editor")
    with fixture_client(database) as client:
        login(client, editor)
        power = client.get("/api/v1/power").json()["pdus"]
        pdu, = [row for row in power if row["asset"]["id"] == "strip-a"]
        assert [row["label"] for row in pdu["banks"][0]["outlets"]] == ["AA1", "AA2", "AA10"]
        inventory = client.get("/api/v1/inventory").json()["assets"]
        pdu, = [row for row in inventory if row["id"] == "strip-a"]
        assert [row["label"] for row in pdu["components"] if row["kind"] == "outlet"] == ["AA1", "AA2", "AA10"]
