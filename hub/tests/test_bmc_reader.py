import asyncio
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.readers import bmc, redfish, store
from hub.readers.device import Found, Target
from hub.tests.bmc import IDENTITY, create, draft, leaves, peer_at
from hub.tests.readers import READERS, ReaderCase, change, enable, observation, query
from hub.tests.sentry import poll
from hub.tests.sim.redfish import MEMBER, OTHER_UUID, ROOT, Certificate, Peer, Request
from hub.tests.support import INVENTORY, fixture_client, login, provision, seeded

__all__ = ["leaves", "peer_at"]


def node(client: TestClient, source: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = client.get(f"/api/v1/nodes/{source['asset_id']}").json()["node"]
    return result


def discover(client: TestClient, security: dict[str, str], source: dict[str, Any]) -> dict[str, Any]:
    response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def test_bmc_adapter_admitted(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    with readers.app() as client:
        source = create(client, readers.signed_in(client), peer)
    assert query(readers.database, "SELECT adapter FROM reader_sources")[0]["adapter"] == "bmc"
    assert query(readers.database, "SELECT id FROM source_bindings") == []
    assert peer.connections == 0
    assert source["revision"] == 1


def test_bmc_create_attach_and_detect_safe_scope(
    readers: ReaderCase, peer_at: Callable[..., Peer], tmp_path: Path,
) -> None:
    peer = peer_at()
    viewer = provision(readers.database)
    with readers.app() as client, readers.app() as other:
        security = readers.signed_in(client)
        viewer_security = readers.signed_in(other, viewer)
        endpoint = draft(peer)
        assert other.post(READERS, headers=viewer_security, json=endpoint).status_code == 403
        no_csrf = client.post(READERS, headers={"Origin": security["Origin"]}, json=endpoint)
        assert (no_csrf.status_code, no_csrf.json()) == (403, {"detail": "Invalid CSRF token"})
        revision = client.get(INVENTORY).json()["revision"]
        wrong_kind = client.post(f"{INVENTORY}/assets", headers={
            **security, "If-Match": f'"inventory-{revision}"',
        }, json={"kind": "ups", "name": "Synthetic unrelated UPS"})
        assert wrong_kind.status_code == 201
        response = client.post(READERS, headers=security, json=draft(peer, asset_id=wrong_kind.json()["id"]))
        assert (response.status_code, response.json()) == (409, {"detail": "asset_kind"})
        created = create(client, security, peer)
        assert client.delete(f"{READERS}/{created['id']}", headers=security).status_code == 204
        attached = create(client, security, peer, asset_id=created["asset_id"])
        assert attached["asset_id"] == created["asset_id"]
        assert peer.connections == 0
        assert discover(client, security, attached)["identities"] == [IDENTITY]
        assert query(readers.database, "SELECT kind FROM assets WHERE id = ?", attached["asset_id"])[0]["kind"] == "node"
        assert not query(readers.database, "SELECT id FROM source_bindings")
        assert client.delete(f"{READERS}/{attached['id']}", headers=security).status_code == 204
        revision = client.get(INVENTORY).json()["revision"]
        retired = client.patch(f"{INVENTORY}/assets/{attached['asset_id']}", headers={
            **security, "If-Match": f'"inventory-{revision}"',
        }, json={"retire": True})
        assert retired.status_code == 200
        assert client.post(READERS, headers=security, json=draft(peer, asset_id=attached["asset_id"])).status_code == 404
        assert peer.connections == 4
    fixture_database = seeded(tmp_path / "fixture")
    fixture_editor = provision(fixture_database, "editor")
    with fixture_client(fixture_database) as fixture:
        security = login(fixture, fixture_editor)
        assert fixture.post(READERS, headers=security, json=draft(peer, host="192.0.2.42")).status_code == 409


def test_bmc_duplicate_host_refused_on_create_and_patch(
    readers: ReaderCase, peer_at: Callable[..., Peer],
) -> None:
    peer = peer_at()
    other = peer_at(host="::1")
    with readers.app() as client:
        security = readers.signed_in(client)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [
                pool.submit(client.post, READERS, headers=security, json=draft(peer, name=f"Node {index}"))
                for index in range(2)
            ]
            responses = [item.result(15) for item in pending]
        assert sorted(response.status_code for response in responses) == [201, 409]
        assert len(query(readers.database, "SELECT id FROM assets")) == 1
        response = client.post(READERS, headers=security, json=draft(peer, host="::ffff:127.0.0.1", port=443))
        assert (response.status_code, response.json()) == (409, {"detail": "bmc_host_in_use"})
        added = create(client, security, other)
        assert change(client, security, added["id"], 1, host="::1")["revision"] == 2
        response = client.patch(f"{READERS}/{added['id']}", headers={
            **security, "If-Match": '"reader-2"',
        }, json={"host": "::ffff:127.0.0.1"})
        assert (response.status_code, response.json()) == (409, {"detail": "bmc_host_in_use"})
        assert {row["host"] for row in query(readers.database, "SELECT host FROM reader_sources")} == {
            "127.0.0.1", "::1",
        }
        assert peer.connections == other.connections == 0


def test_bmc_changed_during_enable_cannot_land(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    started, release = Event(), Event()

    def hold(request: Request) -> None:
        if request.path == ROOT:
            started.set()
            assert release.wait(8), "The editor update did not reach the blocked enable"

    peer.hook = hold
    with readers.app() as client, ThreadPoolExecutor(max_workers=1) as pool:
        security = readers.signed_in(client)
        added = create(client, security, peer)
        pending = pool.submit(enable, client, security, added["id"], 1, IDENTITY, 412)
        try:
            assert started.wait(8), "The enable request did not reach the peer"
            assert change(client, security, added["id"], 1, interval_seconds=55)["revision"] == 2
        finally:
            release.set()
        pending.result(12)
    assert not query(readers.database, "SELECT id FROM source_bindings")
    assert not query(readers.database, "SELECT id FROM audit_events WHERE action = 'reader_source.enable'")


def test_redfish_unpinned_discover(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer, options={"protocol": "redfish"})
        result = discover(client, security, source)
        assert result["identities"] == [] and result["presented_certificate_sha256"] == peer.leaf.fingerprint
        assert peer.trace(1)[0].application_bytes == 0
        assert json.loads(query(readers.database, "SELECT options_json FROM reader_sources")[0][0])[
            "redfish_sha256"
        ] is None
        failed = enable(client, security, source["id"], 1, IDENTITY, 409)
        assert failed["detail"] == "certificate_unconfirmed"
        assert peer.connections == 1
        change(client, security, source["id"], 1, interval_seconds=40)
        pin = {"protocol": "redfish", "redfish_sha256": result["presented_certificate_sha256"]}
        stale = client.patch(f"{READERS}/{source['id']}", headers={
            **security, "If-Match": '"reader-1"',
        }, json={"options": pin})
        assert stale.status_code == 412
        change(client, security, source["id"], 2, options=pin)
        assert discover(client, security, source)["identities"] == [IDENTITY]


@pytest.mark.parametrize("identity", [None, "invalid", "00000000-0000-0000-0000-000000000000", OTHER_UUID])
def test_redfish_required_identity_missing_on_enable(
    readers: ReaderCase, peer_at: Callable[..., Peer], identity: object,
) -> None:
    peer = peer_at()
    peer.uuid = identity
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer)
        assert enable(client, security, source["id"], 1, IDENTITY, 409)["detail"] == "identity_mismatch"
    assert not query(readers.database, "SELECT id FROM source_bindings")
    assert not query(readers.database, "SELECT id FROM audit_events WHERE action = 'reader_source.enable'")


async def timeout(*_args: Any, **_kwargs: Any) -> None:
    raise TimeoutError


@pytest.mark.parametrize("different_uuid", [OTHER_UUID, None, [], "invalid", "ffffffff-ffff-ffff-ffff-ffffffffffff"])
def test_redfish_identity_mismatch_retains_marked_sample(
    readers: ReaderCase, peer_at: Callable[..., Peer], monkeypatch: pytest.MonkeyPatch, different_uuid: object,
) -> None:
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer)
        enable(client, security, source["id"], 1, IDENTITY)
        poll(readers)
        original = node(client, source)["bmc"]
        peer.uuid = different_uuid
        peer.power = "Off"
        readers.clock.advance(60)
        poll(readers)
        mismatched = node(client, source)["bmc"]
        monkeypatch.setattr(redfish, "_get", timeout)
        readers.clock.advance(60)
        poll(readers)
        stale = node(client, source)["bmc"]
        stored = observation(readers.database, source["id"])
        assert stored is not None and stored["identity_mismatch"] == 1
        assert stale["observation"]["identity"] == "mismatch"
        for current, failure, quality in (
            (mismatched, "identity_mismatch", "mismatch"), (stale, "timeout", "stale"),
        ):
            assert current["observation"]["failure"] == failure
            assert current["observation"]["quality"] == quality
            assert current["observation"]["identity"] == "mismatch"
            assert current["power"] == original["power"]
            assert current["health"] == original["health"]
            assert current["observation"]["collected_at"] == original["observation"]["collected_at"]


def test_redfish_late_reply_keeps_the_prior_sample(
    readers: ReaderCase, peer_at: Callable[..., Peer], monkeypatch: pytest.MonkeyPatch,
) -> None:
    peer = peer_at()
    order: list[str] = []
    fired = Event()

    def hold(request: Request) -> None:
        if request.path == MEMBER:
            order.append("held")
            # Hang guard only: the read's bound releases the reply.
            order.append("released" if fired.wait(10) else "guard")

    async def bounded(target: Target, identity: str | None) -> Found:
        try:
            return await bmc.read(target, identity)
        except asyncio.CancelledError:
            order.append("fired")
            fired.set()
            raise

    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer, timeout_seconds=1)
        enable(client, security, source["id"], 1, IDENTITY)
        poll(readers)
        original = node(client, source)["bmc"]
        assert original["power"]["value"] == "on"
        peer.power = "Off"
        peer.hook = hold
        monkeypatch.setitem(store.READERS, "bmc", bounded)
        readers.clock.advance(60)
        poll(readers)
        late = node(client, source)["bmc"]
        assert late["power"] == original["power"], "A reply after the read's bound produced a new sample"
        assert late["observation"]["collected_at"] == original["observation"]["collected_at"]
        assert (late["observation"]["failure"], late["observation"]["quality"]) == ("timeout", "stale")
        assert order[:2] == ["held", "fired"], order


def test_redfish_certificate_mismatch_retains_marked_sample(
    readers: ReaderCase, peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer)
        enable(client, security, source["id"], 1, IDENTITY)
        poll(readers)
        original = node(client, source)["bmc"]
        peer.leaf = leaves[1]
        readers.clock.advance(60)
        poll(readers)
        mismatched = node(client, source)["bmc"]
        monkeypatch.setattr(redfish, "_get", timeout)
        readers.clock.advance(60)
        poll(readers)
        stale = node(client, source)["bmc"]
        stored = observation(readers.database, source["id"])
        assert stored is not None and stored["identity_mismatch"] == 1
        assert stale["observation"]["identity"] == "mismatch"
        assert stale["observation"]["quality"] == "stale"
        assert stale["observation"]["failure"] == "timeout"
        assert mismatched["observation"]["quality"] == "mismatch"
        assert mismatched["observation"]["reason"] == "Redfish certificate mismatch"
        assert mismatched["observation"]["failure"] == "certificate_mismatch"
        for current in (mismatched, stale):
            assert current["power"] == original["power"]
            assert current["health"] == original["health"]
            assert current["observation"]["collected_at"] == original["observation"]["collected_at"]


@pytest.mark.parametrize("failure", [
    pytest.param("certificate_mismatch", id="wrong-leaf"),
    pytest.param("identity_mismatch", id="other-uuid"),
    pytest.param(None, id="same-system"),
])
def test_redfish_outcome_never_waits_for_close(
    readers: ReaderCase, peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
    monkeypatch: pytest.MonkeyPatch, failure: str | None,
) -> None:
    closes: list[str] = []

    async def stalled(_writer: asyncio.StreamWriter) -> None:
        closes.append("wait_closed")
        await asyncio.get_running_loop().create_future()

    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer, timeout_seconds=1)
        enable(client, security, source["id"], 1, IDENTITY)
        poll(readers)
        original = node(client, source)["bmc"]
        assert (original["observation"]["quality"], original["observation"]["identity"]) == ("fresh", "verified")
        assert (original["power"]["value"], original["health"]["value"]) == ("on", "ok")
        assert original["observation"]["collected_at"] is not None
        if failure == "certificate_mismatch":
            peer.leaf = leaves[1]
        elif failure == "identity_mismatch":
            peer.uuid = OTHER_UUID
        peer.power = "Off"
        peer.health = "Warning"
        monkeypatch.setattr(asyncio.StreamWriter, "wait_closed", stalled)
        readers.clock.advance(60)
        poll(readers)
        current = node(client, source)["bmc"]
        stored = observation(readers.database, source["id"])
        assert current["observation"]["failure"] == failure, closes
        assert stored is not None and stored["identity_mismatch"] == (failure is not None), closes
        if failure is None:
            assert current["observation"]["identity"] == "verified", closes
            assert (current["power"]["value"], current["health"]["value"]) == ("off", "warning"), closes
            assert current["observation"]["collected_at"] > original["observation"]["collected_at"], closes
        else:
            assert current["observation"]["identity"] == "mismatch", closes
            assert current["power"] == original["power"], closes
            assert current["health"] == original["health"], closes
            assert current["observation"]["collected_at"] == original["observation"]["collected_at"], closes
        if failure == "certificate_mismatch":
            assert client.post(f"{READERS}/{source['id']}/disable", headers=security).status_code == 200, closes
            response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
            assert (response.status_code, response.json()["detail"]) == (409, "certificate_mismatch"), closes
        assert closes == []


def test_redfish_certificate_mismatch_survives_clock_rollback(
    readers: ReaderCase, peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
) -> None:
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer)
        enable(client, security, source["id"], 1, IDENTITY)
        poll(readers)
        original = node(client, source)["bmc"]
        readers.clock.advance(60)
        peer.leaf = leaves[1]
        peer.on_connect = lambda: readers.clock.advance(-120)
        poll(readers)
        stored = observation(readers.database, source["id"])
        assert stored is not None
        assert (stored["failure"], stored["time_uncertain"], stored["identity_mismatch"]) == ("clock_uncertain", 1, 1)
        peer.leaf = leaves[0]
        peer.on_connect = None
        peer.power = "Off"
        for verify_peer in (False, True):
            if verify_peer:
                poll(readers)
            reading = node(client, source)["bmc"]
            assert (reading["observation"]["quality"], reading["observation"]["identity"]) == ("uncertain", "mismatch")
            assert reading["power"] == original["power"]
            assert reading["observation"]["collected_at"] == original["observation"]["collected_at"]
        readers.clock.advance(120)
        poll(readers)
        reading = node(client, source)["bmc"]
        assert (reading["observation"]["quality"], reading["observation"]["identity"]) == ("fresh", "verified")
        assert reading["power"]["value"] == "off"


def test_bmc_node_projection(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    viewer = provision(readers.database)
    with readers.app() as client, readers.app() as private_view:
        security = readers.signed_in(client)
        readers.signed_in(private_view, viewer)
        source = create(client, security, peer)
        assert discover(client, security, source)["identities"] == [IDENTITY]
        assert node(private_view, source)["bmc"] is None
        enable(client, security, source["id"], 1, IDENTITY)
        pending = node(private_view, source)["bmc"]
        assert pending is not None, "The BMC panel is missing before the first sample"
        assert pending["power"]["value"] is None
        poll(readers)
        visible = node(private_view, source)
        assert visible["bmc"] is not None, "The BMC panel is missing after the first sample"
        assert visible["bmc"]["power"]["value"] == "on", "The BMC reading was lost"
        assert visible["bmc"]["health"]["value"] == "ok"
        assert visible["cpu"]["value"] is None and visible["pdus"] == []
        assert visible["bmc"]["observation"]["identity"] == "verified"
        encoded = json.dumps(visible)
        for marker in (IDENTITY, peer.host, peer.leaf.fingerprint, "credential", "username", "password"):
            assert marker not in encoded
