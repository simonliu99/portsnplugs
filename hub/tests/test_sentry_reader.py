import asyncio
from collections.abc import Callable

import pytest

from hub.tests.readers import READERS, ReaderCase, change, enable, observation, query
from hub.tests.sentry import add_pdu, outlets, poll, remove_outlet
from hub.tests.sim.snmp import FIXTURES, Simulator, load_walk


def test_reads_the_bound_unit(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-S4-0001")
        poll(readers)
        values = outlets(client, source["asset_id"])
        assert len(values) == 8 and "BA2" not in values
        assert values["AA1"]["energized"]["value"] is True
        assert client.get("/api/v1/sources").json()["sources"][0]["provenance"] == "Sentry4-MIB"


def test_two_units_on_one_address(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        units = [add_pdu(client, security, sim, name=f"Synthetic PDU {i}") for i in (1, 2)]
        for index, unit in enumerate(units, 1):
            enable(client, security, unit["id"], 1, f"SYNTH-S4-000{index}")
        count = len(sim.requests)
        sim.hold.set()

        async def run() -> None:
            async with asyncio.timeout(20):
                refresh = readers.refresh()
                refresh.tick()
                try:
                    await asyncio.to_thread(sim.wait_for, count + 2)
                    assert len({request.peer for request in sim.requests[count:count + 2]}) == 2
                finally:
                    sim.hold.clear()
                await refresh.drain()

        asyncio.run(run())
        assert [outlets(client, unit["asset_id"])["AA1"]["energized"]["value"] for unit in units] == [True, False]


@pytest.mark.parametrize("generation", [3, 4])
def test_wrong_serial_is_refused(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], generation: int,
) -> None:
    sim = snmp_server(load_walk(FIXTURES / f"sentry{generation}.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        failed = enable(client, security, source["id"], 1, "SYNTH-ABSENT", expected=409)
        assert failed == {"detail": "identity_mismatch"}
        enable(client, security, source["id"], 1, f"SYNTH-S{generation}-0001")
        sim.walk = {
            oid: ("SYNTH-REPLACEMENT" if value == f"SYNTH-S{generation}-0001" else value)
            for oid, value in sim.walk.items()
        }
        poll(readers)
        failed_read = observation(readers.database, source["id"])
        assert failed_read is not None
        assert (failed_read["failure"], failed_read["sample_json"]) == ("identity_mismatch", None)


@pytest.mark.parametrize("generation", [3, 4])
def test_missing_outlets(readers: ReaderCase, snmp_server: Callable[..., Simulator], generation: int) -> None:
    sim = snmp_server(load_walk(FIXTURES / f"sentry{generation}.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, f"SYNTH-S{generation}-0001")
        remove_outlet(sim)
        poll(readers)
        values = outlets(client, source["asset_id"])
        assert values["AA2"]["energized"] == {"unit": None, "value": None, "reason": "Not observed"}
        assert values["AA1"]["energized"]["value"] is True


def test_reads_the_bound_tower(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry3.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-S3-0001")
        poll(readers)
        values = outlets(client, source["asset_id"])
        assert "BA2" not in values
        assert [values[f"AA{n}"]["energized"]["value"] for n in range(1, 5)] == [True, False, None, None]


def test_reads_sentry4_states(readers: ReaderCase, snmp_server: Callable[..., Simulator]) -> None:
    sim = snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-S4-0001")
        poll(readers)
        values = outlets(client, source["asset_id"])
        assert [values[f"AA{n}"]["energized"]["value"] for n in range(1, 4)] == [True, False, None]


@pytest.mark.parametrize(("name", "provenance", "identity", "failure"), [
    ("sentry4", "Sentry4-MIB", "SYNTH-S4-0001", None),
    ("sentry3", "Sentry3-MIB", "SYNTH-S3-0001", None),
    ("sentry-both", "Sentry4-MIB", "SYNTH-DUAL-S4", None),
    ("sentry-both", "Sentry4-MIB", "SYNTH-DUAL-S3", "identity_mismatch"),
    ("other", None, "SYNTH-ABSENT", "unsupported"),
    ("sentry-both", None, "SYNTH-DUAL-S4", "refused"),
])
def test_generation_autodetect(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], name: str, provenance: str | None,
    identity: str, failure: str | None,
) -> None:
    sim = snmp_server(load_walk(FIXTURES / f"{name}.walk"), mode="error-status" if failure == "refused" else "ok")
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        found = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert sim.requests[0].names[0][:8] == (1, 3, 6, 1, 4, 1, 1718, 4)
        if provenance is None:
            assert (found.status_code, found.json()) == (502, {"detail": failure})
        else:
            assert (found.status_code, found.json()["provenance"]) == (200, provenance)
            if name == "sentry-both":
                assert found.json()["identities"] == ["SYNTH-DUAL-S4"]
        if name == "sentry3":
            assert [item.names[0][7] for item in sim.requests] == [4, 3]
        if failure:
            expected = 409 if failure == "identity_mismatch" else 502
            result = enable(client, security, source["id"], 1, identity, expected=expected)
            assert result == {"detail": failure}
            for table in ("components", "source_bindings", "observations"):
                assert not query(readers.database, f"SELECT 1 FROM {table}")
        else:
            enable(client, security, source["id"], 1, identity)
            poll(readers)
            assert outlets(client, source["asset_id"])["AA1"]["energized"]["value"] is True
        if name not in ("sentry3", "other"):
            assert all(item.names[0][7] == 4 for item in sim.requests)


def test_dispatch_snapshot_cannot_cross_a_change(
    readers: ReaderCase, snmp_server: Callable[..., Simulator],
) -> None:
    rows = load_walk(FIXTURES / "sentry4.walk")
    old = snmp_server(rows, community="SYNTH-OLD-SENTINEL")
    new = snmp_server(rows, community="SYNTH-NEW-SENTINEL", host="0.0.0.0")
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, old)
        enable(client, security, source["id"], 1, "SYNTH-S4-0001")
        refresh = readers.refresh()
        item, = refresh.plan.sources()
        old_count = len(old.requests)
        change(client, security, source["id"], 1, host="127.0.0.2", port=new.port,
               credential={"community": new.community.decode()})
        enable(client, security, source["id"], 2, None)
        new_count = len(new.requests)
        asyncio.run(refresh.read_source(item))
        assert len(old.requests) == old_count
        assert len(new.requests) > new_count
        assert {record.community for record in new.requests} == {new.community}
