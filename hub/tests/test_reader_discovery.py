"""Request-time device reads: discover writes nothing, and enable lands only what its check saw.

Each case drives the application under `TestClient`, whose event loop runs on its own thread, so the
simulators serve from their own threads and a second request is made from a worker thread.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from hub.readers.egress import production_policy
from hub.tests.readers import (
    READERS,
    ReaderCase,
    allow_any,
    create,
    dump,
    enable,
    query,
)
from hub.tests.sim.nut import DEFAULT_SERIAL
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
