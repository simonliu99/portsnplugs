"""Request-time device reads: discover writes nothing, and enable lands only what its check saw.

Each case drives the application under `TestClient`, whose event loop runs on its own thread, so the
simulators serve from their own threads and a second request is made from a worker thread.
"""

import asyncio
import json
import logging
import socket
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.audit import write as reader_audit
from hub.readers import bmc, store
from hub.readers.egress import production_policy
from hub.readers.sentry import st4OutletID, st4OutletState
from hub.tests.readers import (
    READERS,
    ReaderCase,
    allow_any,
    change,
    create,
    dump,
    enable,
    query,
)
from hub.tests.readers import write as write_sql
from hub.tests.sentry import add_pdu, outlets, poll, remove_outlet
from hub.tests.sim.nut import DEFAULT_SERIAL
from hub.tests.sim.redfish import UUID
from hub.tests.sim.snmp import COMMUNITY, FIXTURES, Simulator, load_walk
from hub.tests.support import INVENTORY, provision, write_headers


@pytest.mark.parametrize("case", ["reads", "enabled", "in-flight", "stalled", "loopback"])
def test_discover_reads_and_writes_nothing(readers: ReaderCase, case: str) -> None:
    simulator = readers.nut()
    with readers.app(egress=production_policy if case == "loopback" else allow_any) as client:
        security = readers.signed_in(client)
        if case == "loopback":
            with readers.app() as permissive:
                source = create(permissive, readers.signed_in(permissive), simulator)
        else:
            source = create(client, security, simulator, timeout_seconds={"in-flight": 10, "stalled": 1}.get(case, 5))
        source_id = source["id"]
        discover = f"{READERS}/{source_id}/discover"
        if case == "enabled":
            enable(client, security, source_id, 1)
            peers = simulator.peer_count()
            response = client.post(discover, headers=security)
            assert (response.status_code, response.json()["detail"]) == (409, "already_enabled")
            assert simulator.peer_count() == peers
            return
        before = dump(readers.database)
        if case == "reads":
            response = client.post(discover, headers=security)
            assert response.status_code == 200, response.text
            assert response.json() == {
                "identities": [DEFAULT_SERIAL], "provenance": "NUT upsd", "bound_identity": None, "revision": 1,
            }
            assert simulator.peer_count() == 1
        elif case == "in-flight":
            simulator.mode = "stall"
            simulator.hold = {1}
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(client.post, discover, headers=security)
                assert simulator.received.wait(10)
                second = client.post(discover, headers=security)
                simulator.release()
                assert second.status_code == 409, second.text
                assert second.json()["detail"] == "read_in_flight", second.text
                assert first.result(timeout=20).status_code == 200
            assert simulator.peer_count() == 1
        elif case == "stalled":
            simulator.mode = "stall"
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(client.post, discover, headers=security)
                assert simulator.received.wait(10)
                # Hang guard: ten times the source's one-second bound.
                response = pending.result(timeout=10)
            simulator.release()
            assert (response.status_code, response.json()["detail"]) == (502, "timeout")
        else:
            response = client.post(discover, headers=security)
            assert (response.status_code, response.json()["detail"]) == (422, "target_refused")
            assert simulator.peer_count() == 0
        assert dump(readers.database) == before


def test_reenable_cannot_cross_an_address_change(readers: ReaderCase) -> None:
    """An asset address change advances the binding generation and leaves the source revision: enable refuses."""
    simulator = readers.nut()
    other = provision(readers.database, "editor")
    revision_generation = "SELECT r.revision, b.generation FROM reader_sources r JOIN source_bindings b ON b.id = r.id"
    with readers.app() as client, readers.app() as second:
        security = readers.signed_in(client)
        other_security = readers.signed_in(second, other)
        source = create(client, security, simulator, timeout_seconds=10)
        source_id, asset_id = source["id"], source["asset_id"]
        enable(client, security, source_id, 1)
        assert client.post(f"{READERS}/{source_id}/disable", headers=security).status_code == 200
        assert [tuple(row) for row in query(readers.database, revision_generation)] == [(1, 2)]
        simulator.mode = "stall"
        simulator.hold = {2}
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                client.post, f"{READERS}/{source_id}/enable",
                headers={**security, "If-Match": '"reader-1"'}, json={"identity": DEFAULT_SERIAL},
            )
            assert simulator.received.wait(10)
            response = second.patch(
                f"{INVENTORY}/assets/{asset_id}", headers=write_headers(second, other_security),
                json={"management_address": "192.0.2.50"},
            )
            assert response.status_code == 200, response.text
            assert [tuple(row) for row in query(readers.database, revision_generation)] == [(1, 3)]
            changed = dump(readers.database)
            simulator.release()
            response = pending.result(timeout=20)
        assert response.status_code == 412, response.text
        assert response.json()["detail"] == "Reader source changed"
    assert dump(readers.database) == changed


@pytest.mark.parametrize(("change", "status"), [("patch", 412), ("delete", 404), ("retire", 409), ("session", 401)])
def test_enable_cannot_cross_a_change(readers: ReaderCase, change: str, status: int) -> None:
    simulator, moved = readers.nut(), readers.nut(serial="SYNTH-UPS-0005")
    other = provision(readers.database, "editor")
    with readers.app() as client, readers.app() as second:
        security = readers.signed_in(client)
        other_security = readers.signed_in(second, other)
        source = create(client, security, simulator, timeout_seconds=10)
        source_id, asset_id = source["id"], source["asset_id"]
        simulator.mode = "stall"
        simulator.hold = {1}
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                client.post, f"{READERS}/{source_id}/enable",
                headers={**security, "If-Match": '"reader-1"'}, json={"identity": DEFAULT_SERIAL},
            )
            assert simulator.received.wait(10)
            if change == "patch":
                response = second.patch(
                    f"{READERS}/{source_id}", headers={**other_security, "If-Match": '"reader-1"'},
                    json={"port": moved.port},
                )
                assert response.status_code == 200, response.text
            elif change == "delete":
                assert second.delete(f"{READERS}/{source_id}", headers=other_security).status_code == 204
            elif change == "retire":
                response = second.patch(
                    f"{INVENTORY}/assets/{asset_id}", headers=write_headers(second, other_security),
                    json={"retire": True},
                )
                assert response.status_code == 200, response.text
            else:
                assert client.post("/auth/logout", headers=security).status_code == 204
            changed = dump(readers.database)
            simulator.release()
            response = pending.result(timeout=20)
        assert response.status_code == status, response.text
    assert dump(readers.database) == changed
    assert query(readers.database, "SELECT * FROM source_bindings") == []
    assert moved.peer_count() == 0


def inventory_write(
    client: TestClient, security: dict[str, str], path: str, body: dict[str, Any], method: str = "POST",
) -> str:
    result = client.request(method, INVENTORY + path, headers=write_headers(client, security), json=body)
    assert result.status_code == (201 if method == "POST" else 200), result.text
    return str(result.json()["id"])


def disable_pdu(client: TestClient, security: dict[str, str], source: dict[str, Any]) -> None:
    assert client.post(f"{READERS}/{source['id']}/disable", headers=security).status_code == 200


def inventory_rows(readers: ReaderCase) -> dict[str, list[tuple[object, ...]]]:
    result = dump(readers.database)
    return {name: result[name] for name in ("site", "assets", "components", "links")}


def assign(
    client: TestClient, security: dict[str, str], asset_id: str, outlet_id: str,
) -> tuple[str, str]:
    node = inventory_write(client, security, "/assets", {"kind": "node", "name": "Synthetic node"})
    psu = inventory_write(client, security, f"/assets/{node}/components", {"kind": "psu", "label": "Synthetic PSU"})
    link = inventory_write(client, security, "/links", {
        "kind": "power_feed", "a": {"asset_id": asset_id, "component_id": outlet_id},
        "b": {"asset_id": node, "component_id": psu}, "confirmed": True, "evidence_note": "Synthetic assignment",
    })
    return node, link


@pytest.mark.parametrize("generation", [3, 4])
def test_first_enable_creates_components(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], generation: int,
) -> None:
    sim = snmp_server(load_walk(FIXTURES / f"sentry{generation}.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        revision = client.get(INVENTORY).json()["revision"]
        result = enable(client, security, source["id"], 1, f"SYNTH-S{generation}-0001")
        inv = client.get(INVENTORY).json()
        assert inv["revision"] == revision + 1
        components = inv["assets"][0]["components"]
        assert result["created"] == len(components) == 10
        banks = {row["id"]: row for row in components if row["kind"] == "bank"}
        assert {row["device_key"] for row in banks.values()} == {"1", "2"}
        expected = {"AA1", "AA2", "AA3", "AA4", "AB1", "AB2", "AB3", "AB4"}
        assert {part["label"] for part in components if part["kind"] == "outlet"} == expected
        for part in components:
            if part["kind"] == "outlet":
                assert part["label"] == part["device_key"]
                assert banks[part["bank_id"]]["device_key"] == ("1" if part["label"][1] == "A" else "2")
        event, = query(readers.database, "SELECT revision, after_json FROM audit_events WHERE action = 'reader_source.enable'")
        assert event["revision"] == inv["revision"]
        assert set(json.loads(event["after_json"])["created_components"]) == {item["id"] for item in components}
        poll(readers)
        assert outlets(client, source["asset_id"])["AA1"]["energized"]["value"] is True


@pytest.mark.parametrize("scenario", ["same", "extra", "missing"])
def test_rediscovery_adds_and_never_retires(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], scenario: str,
) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-S4-0001")
        outlet = outlets(client, source["asset_id"])["AA2"]["id"]
        assign(client, security, source["asset_id"], outlet)
        disable_pdu(client, security, source)
        before = inventory_rows(readers)
        if scenario == "extra":
            sim.walk[(*st4OutletID, 1, 1, 5)] = "AA5"
            sim.walk[(*st4OutletState, 1, 1, 5)] = 1
        if scenario == "missing":
            remove_outlet(sim)
        result = enable(client, security, source["id"], 1, None)
        after = inventory_rows(readers)
        if scenario == "extra":
            additions = [row for row in after["components"] if row not in before["components"]]
            assert [row[-1] for row in additions] == ["AA5"]
            assert len(after["components"]) == len(before["components"]) + 1
            assert after["assets"] == before["assets"] and after["links"] == before["links"]
        else:
            assert after == before
        assert (result["created"], result["missing"]) == (int(scenario == "extra"), int(scenario == "missing"))
        event, = query(readers.database, "SELECT after_json FROM audit_events WHERE action = 'reader_source.enable' ORDER BY id DESC LIMIT 1")
        assert len(json.loads(event["after_json"])["created_components"]) == int(scenario == "extra")
        poll(readers)
        if scenario == "missing":
            assert outlets(client, source["asset_id"])["AA2"]["energized"]["reason"] == "Not observed"


def test_assignment_survives_rediscovery(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        asset_id = source["asset_id"]
        enable(client, security, source["id"], 1, "SYNTH-S4-0001")
        outlet_id = outlets(client, asset_id)["AA2"]["id"]
        node, link = assign(client, security, asset_id, outlet_id)
        change(client, security, source["id"], 1, freshness_seconds=150)
        enable(client, security, source["id"], 2, None)
        inventory_write(client, security, f"/assets/{asset_id}/components/{outlet_id}", {"label": "Renamed outlet"}, "PATCH")
        disable_pdu(client, security, source)
        remove_outlet(sim)
        enable(client, security, source["id"], 2, None)
        poll(readers)
        drive = client.get(f"/api/v1/nodes/{node}").json()["node"]
        assigned, = [part for pdu in drive["pdus"] for bank in pdu["banks"] for part in bank["outlets"]]
        assert (assigned["id"], assigned["label"], assigned["link"]["id"]) == (outlet_id, "Renamed outlet", link)
        assert assigned["energized"]["reason"] == "Not observed"


@pytest.mark.parametrize("scenario", ["all", "some", "ambiguous"])
def test_attach_adopts_by_label(readers: ReaderCase, snmp_server: Callable[..., Simulator], scenario: str) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry-both.walk" if scenario != "some" else FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        asset = inventory_write(client, security, "/assets", {"kind": "pdu", "name": "Imported PDU"})
        path = f"/assets/{asset}/components"
        bank = inventory_write(client, security, path, {"kind": "bank", "label": "Existing bank"})
        component = {"kind": "outlet", "label": "AA1", "bank_id": bank}
        outlet = inventory_write(client, security, path, component)
        assign(client, security, asset, outlet)
        if scenario == "ambiguous":
            inventory_write(client, security, path, component)
        source = add_pdu(client, security, sim, asset_id=asset)
        before = dump(readers.database)
        result = enable(client, security, source["id"], 1, "SYNTH-S4-0001" if scenario == "some" else "SYNTH-DUAL-S4",
                        expected=409 if scenario == "ambiguous" else 200)
        if scenario == "ambiguous":
            assert result == {"detail": "duplicate_label"}
            assert dump(readers.database) == before
        else:
            assert result["adopted"] == 1
            assert (result["created"] > 0) == (scenario == "some")
            assert dump(readers.database)["links"] == before["links"]
            saved, = query(readers.database, "SELECT bank_id, device_key FROM components WHERE id = ?", outlet)
            assert tuple(saved) == (bank, "AA1")
            if scenario == "all":
                assert len(dump(readers.database)["components"]) == len(before["components"])


def test_retired_key_returns(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry-both.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        asset = source["asset_id"]
        original = outlets(client, asset)["AA1"]["id"]
        inventory_write(client, security, f"/assets/{asset}/components/{original}", {"retire": True}, "PATCH")
        retired, = query(readers.database, "SELECT * FROM components WHERE id = ?", original)
        disable_pdu(client, security, source)
        enable(client, security, source["id"], 1, None)
        active = outlets(client, asset)
        assert "AA1" in active
        assert active["AA1"]["id"] != original
        assert tuple(query(readers.database, "SELECT * FROM components WHERE id = ?", original)[0]) == tuple(retired)
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            write_sql(readers.database, """
                INSERT INTO components (asset_id, id, kind, label, bank_id, device_key)
                VALUES (?, 'duplicate', 'outlet', 'Duplicate outlet', ?, 'AA1')
            """, asset, retired["bank_id"])


@pytest.mark.parametrize("bad", ["", "X" * 65, "AA\xff", None])
def test_device_text_bounds(readers: ReaderCase, snmp_server: Callable[..., Simulator], bad: str | None) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry-both.walk"))
    if bad is None:
        sim.walk.update({
            (*st4OutletID, 1, cord, outlet): f"X{cord}-{outlet}"
            for cord in range(1, 5) for outlet in range(1, 129)
        })
        sim.walk[(*st4OutletID, 1, 5, 1)] = "Overflow"
    else:
        sim.walk[(*st4OutletID, 1, 1, 1)] = bad
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        before = dump(readers.database)
        result = enable(client, security, source["id"], 1, "SYNTH-DUAL-S4", expected=502 if bad is None else 200)
        if bad is None:
            assert result == {"detail": "too_large"}
            assert dump(readers.database) == before
        else:
            assert (result["created"], result["skipped"]) == (0, 1)
            assert dump(readers.database)["components"] == before["components"]


def test_enable_is_one_audited_revision(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], monkeypatch: pytest.MonkeyPatch,
) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry-both.walk"))
    sim.walk[(*st4OutletID, 1, 1, 2)] = "AA2"
    sim.walk[(*st4OutletState, 1, 1, 2)] = 2
    with readers.app() as client:
        security = readers.signed_in(client)
        asset = inventory_write(client, security, "/assets", {"kind": "pdu", "name": "Existing PDU"})
        path = f"/assets/{asset}/components"
        bank = inventory_write(client, security, path, {"kind": "bank", "label": "Existing bank"})
        adopted = inventory_write(client, security, path, {"kind": "outlet", "label": "AA1", "bank_id": bank})
        source = add_pdu(client, security, sim, asset_id=asset)
        before = dump(readers.database)

        def refuse(*_args: object) -> None:
            raise sqlite3.OperationalError("Synthetic audit failure")

        with monkeypatch.context() as control:
            control.setattr(reader_audit, "append", refuse)
            enable(client, security, source["id"], 1, "SYNTH-DUAL-S4", expected=503)
        assert dump(readers.database) == before
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        events = client.get("/api/v1/audit", params={"asset_id": source["asset_id"]}).json()["events"]
        event, = [item for item in events if item["action"] == "reader_source.enable"]
        assert event["revision"] == client.get(INVENTORY).json()["revision"]
        assert len(event["after"]["created_components"]) == 2
        assert event["after"]["adopted_components"] == [adopted]
        assert event["after"]["missing"] == 0
        assert all(value not in json.dumps(event) for value in ("SYNTH-DUAL-S4", "127.0.0.1", COMMUNITY))


def test_late_reply_cannot_cross_component_retirement(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry-both.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
        outlet = outlets(client, source["asset_id"])["AA1"]["id"]
        count = len(sim.requests)
        sim.hold.set()

        async def run() -> None:
            async with asyncio.timeout(20):
                refresh = readers.refresh()
                refresh.tick()
                try:
                    await asyncio.to_thread(sim.wait_for, count + 1)
                    await asyncio.to_thread(
                        inventory_write, client, security,
                        f"/assets/{source['asset_id']}/components/{outlet}", {"retire": True}, "PATCH",
                    )
                finally:
                    sim.hold.clear()
                await refresh.drain()

        asyncio.run(run())
        assert not query(readers.database, "SELECT 1 FROM observations")
        listed, = client.get(READERS).json()["sources"]
        assert listed["enabled"] is True
        assert query(readers.database, "SELECT generation FROM source_bindings")[0][0] == 2


SAVED = {"community": "SYNTH-DAMAGED-134"}
SAVED_BMC = {
    "redfish": {"username": "RFUSR134", "password": "RFKEY134-134"},
    "ipmi": {"username": "IPUSR134", "password": "IPKEY134-134"},
}
MARKERS = ("RFUSR134", "IPUSR134", "RFKEY134", "IPKEY134", "SYNTH-DAMAGED")


def leaks(log: str, replies: str, audit: str) -> list[str]:
    return [marker for marker in MARKERS if any(marker in surface for surface in (log, replies, audit))]


def test_credential_search_checks_every_surface() -> None:
    clean = ("discover: 409", '{"detail":"credential_unavailable"}', "reader_source.create")
    assert leaks(*clean) == []
    for marker in MARKERS:
        for index in range(len(clean)):
            surfaces = list(clean)
            surfaces[index] += f" {marker} "
            assert leaks(*surfaces) == [marker], (marker, index)


@pytest.mark.parametrize(("adapter", "options", "identity"), [
    ("snmp-switch", {}, "02:00:00:00:00:01"), ("snmp-sentry", {}, "SYNTH-SERIAL"),
    ("bmc", {"protocol": "ipmi"}, "ipmi:" + UUID.replace("-", "")), ("bmc", {"protocol": "auto"}, f"redfish:{UUID}"),
], ids=["switch", "pdu", "bmc-ipmi", "bmc-auto"])
def test_unreadable_credential_is_reported_and_stays_private(
    readers: ReaderCase, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch,
    adapter: str, options: dict[str, Any], identity: str,
) -> None:
    caplog.set_level("DEBUG")
    other = readers.nut()
    credential = SAVED_BMC if adapter == "bmc" else SAVED
    stored = "SELECT CAST(secret_json AS BLOB) AS secret FROM reader_credentials WHERE source_id = ?"
    with (
        socket.create_server(("127.0.0.1", 0)) as stream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packets,
        readers.app() as client,
    ):
        packets.bind(("127.0.0.1", 0))
        for peer in (stream, packets):
            peer.setblocking(False)
        datagrams = packets.getsockname()[1]
        if adapter == "bmc":
            options = {**options, "ipmi_port": datagrams}

        def contacted() -> bool:
            for receive in (stream.accept, lambda: packets.recv(65_535)):
                with suppress(BlockingIOError):
                    receive()
                    return True
            return False

        security = readers.signed_in(client)
        good = create(client, security, other)["id"]
        enable(client, security, good, 1)
        reply = client.post(READERS, headers=security, json={
            "adapter": adapter, "name": "Synthetic damaged source", "host": "127.0.0.1", "timeout_seconds": 1,
            "port": stream.getsockname()[1] if adapter == "bmc" else datagrams,
            "options": options, "credential": credential,
        })
        assert reply.status_code == 201, reply.text
        source_id = reply.json()["id"]
        original = bytes(query(readers.database, stored, source_id)[0]["secret"])
        assert leaks(original.decode("ascii"), "", "") == list(MARKERS[:4] if adapter == "bmc" else MARKERS[4:])

        def act(action: str) -> tuple[int, str]:
            headers = {**security, "If-Match": '"reader-1"'}
            body = {"identity": identity} if action == "enable" else None
            try:
                response = client.post(f"{READERS}/{source_id}/{action}", headers=headers, json=body)
            except Exception:
                logging.getLogger("uvicorn.error").exception("Exception in ASGI application")
                return 500, ""
            return response.status_code, response.text

        def damage(value: bytes) -> None:
            write_sql(readers.database, "UPDATE reader_credentials SET secret_json = CAST(? AS TEXT) WHERE source_id = ?",
                      value, source_id)

        def leaked(reply: str = "") -> list[str]:
            return leaks(caplog.text, reply, str(dump(readers.database)["audit_events"]))

        damages = {
            "cut-short": original[:-1], "not-utf8": original.replace(b"-134", b"\xff134"),
            "wrong-shape": original.replace(b"community", b"communitx").replace(b"username", b"usernamx"),
        }
        for name, value in damages.items():
            damage(value)
            for action in ("discover", "enable"):
                status, text = act(action)
                assert not leaked(text), f"{action} showed part of a stored credential ({name})"
                assert (status, text) == (409, '{"detail":"credential_unavailable"}'), (action, name)
            listed = client.get(READERS)
            assert listed.status_code == 200 and not leaked(listed.text)
            assert bytes(query(readers.database, stored, source_id)[0]["secret"]) == value
        write_sql(readers.database, "INSERT INTO source_bindings (id, asset_id, object_id) VALUES (?, ?, ?)",
                  source_id, reply.json()["asset_id"], identity)
        poll(readers)
        kept = [bytes(row["secret"]) for row in query(readers.database, stored, source_id)]
        assert kept == [damages["wrong-shape"]], "Polling changed the stored row"
        failures = {
            row["source_id"]: row["failure"] for row in query(readers.database, "SELECT source_id, failure FROM observations")
        }
        assert failures == {source_id: "credential_unavailable", good: None}
        assert not leaked(), "Polling showed part of a stored credential"
        assert not contacted(), "The hub contacted a device without a usable credential"

        write_sql(readers.database, "UPDATE source_bindings SET suspended = 1 WHERE id = ?", source_id)
        damage(original)
        act("discover")
        assert contacted(), "The control found no traffic with a readable credential"

        def unhandled(*_: object, **__: object) -> None:
            (bmc.BmcCredential if adapter == "bmc" else store.Credential).model_validate_json(original[:-1])

        caplog.clear()
        monkeypatch.setattr(store, "load_dispatch", unhandled)
        assert act("discover")[0] == 500
        assert set(leaks(caplog.text, "", "")) & {"RFKEY134", "IPKEY134", "SYNTH-DAMAGED"}, "The search missed the log"
