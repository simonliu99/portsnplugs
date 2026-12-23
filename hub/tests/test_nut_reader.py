"""NUT reader and live scheduler cases. Every simulator this module starts records what it received."""

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.live import LiveVolume, load_site
from hub.readers import store
from hub.readers.claims import SourceClaims
from hub.readers.device import Found, Target
from hub.readers.refresh import Refresh, live_plan
from hub.readers.vault import Vault
from hub.tests.readers import (
    READERS,
    ReaderCase,
    change,
    create,
    dump,
    enable,
    observation,
    query,
)
from hub.tests.sim.nut import DEFAULT_SERIAL, ERRORS, NutSimulator
from hub.tests.support import INVENTORY, write_headers

UNREPORTED = "SYNTH-UPS-0002"
ALTERNATE_SERIAL = "SYNTH-DEV-0001"


@pytest.fixture(scope="module", autouse=True)
def only_list_and_logout(simulator_log: list[NutSimulator]) -> Iterator[None]:
    yield
    verbs = set().union(*(simulator.verbs() for simulator in simulator_log))
    assert verbs, "No simulator in this module recorded a command"
    assert verbs <= {"LIST", "LOGOUT"}, f"NUT reader sent {sorted(verbs)}"
    for simulator in simulator_log:
        unexpected = set(simulator.lines) - {f"LIST VAR {simulator.ups}", "LOGOUT"}
        assert not unexpected, f"NUT reader sent {sorted(unexpected)}"


async def tick(refresh: Refresh, case: ReaderCase, seconds: int = 30) -> None:
    case.clock.advance(seconds)
    refresh.tick()
    await refresh.drain()


@contextmanager
def enabled(case: ReaderCase, simulator: NutSimulator, **settings: Any) -> Iterator[tuple[TestClient, dict[str, str], str]]:
    with case.app() as client:
        security = case.signed_in(client)
        source = create(client, security, simulator, **settings)
        enable(client, security, source["id"], source["revision"])
        yield client, security, source["id"]


def ups(client: TestClient) -> dict[str, Any]:
    response = client.get("/api/v1/power")
    assert response.status_code == 200, response.text
    view, = response.json()["ups"]
    result: dict[str, Any] = view
    return result


def test_disabled_until_enabled(readers: ReaderCase) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()

    async def exercise() -> None:
        with readers.app() as client:
            security = readers.signed_in(client)
            source = create(client, security, simulator)
            source_id = source["id"]
            assert query(readers.database, "SELECT * FROM source_bindings") == []
            assert readers.scheduled() == []
            for _ in range(3):
                await tick(refresh, readers)
            assert simulator.peer_count() == 0

            enable(client, security, source_id, source["revision"])
            assert simulator.peer_count() == 1
            assert readers.scheduled() == [source_id]
            await tick(refresh, readers)
            assert simulator.peer_count() == 2

            change(client, security, source_id, source["revision"], interval_seconds=40)
            for _ in range(3):
                await tick(refresh, readers, 60)
            assert simulator.peer_count() == 2
            assert readers.scheduled() == []

    asyncio.run(exercise())


@pytest.mark.parametrize(("case", "discovered"), [
    ("primary-absent", [ALTERNATE_SERIAL]),
    ("primary-wins", [DEFAULT_SERIAL]),
    ("primary-empty", []),
    ("primary-too-long", []),
])
def test_identity_field_is_chosen_by_presence(readers: ReaderCase, case: str, discovered: list[str]) -> None:
    """`device.serial` names the device only when `ups.serial` is absent, for discovery and bound reads alike."""
    simulator = readers.nut()
    simulator.variables["device.serial"] = ALTERNATE_SERIAL
    if case == "primary-absent":
        simulator.mode = "no-serial"
    elif case == "primary-empty":
        simulator.serial = ""
    elif case == "primary-too-long":
        simulator.serial = "S" * 65
    refresh = readers.refresh()
    with readers.app() as client:
        security = readers.signed_in(client)
        source_id = create(client, security, simulator)["id"]
        found = client.post(f"{READERS}/{source_id}/discover", headers=security)
        assert found.status_code == 200, found.text
        assert found.json()["identities"] == discovered
        alternate = client.post(
            f"{READERS}/{source_id}/enable", headers={**security, "If-Match": '"reader-1"'},
            json={"identity": ALTERNATE_SERIAL},
        )
        if ALTERNATE_SERIAL in discovered:
            assert alternate.status_code == 200, alternate.text
        else:
            assert (alternate.status_code, alternate.json()["detail"]) == (409, "identity_mismatch"), alternate.text
        if case == "primary-wins":
            enable(client, security, source_id, 1, identity=DEFAULT_SERIAL)
        if discovered:
            asyncio.run(tick(refresh, readers))
            read = observation(readers.database, source_id)
            assert read is not None and (read["failure"], read["identity_mismatch"]) == (None, 0)
        else:
            assert query(readers.database, "SELECT * FROM source_bindings") == []


@pytest.mark.parametrize("mode", ["wrong-identity", "no-serial"])
def test_wrong_identity_is_refused(readers: ReaderCase, mode: str) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()
    with enabled(readers, simulator) as (client, _security, _source_id):
        asyncio.run(tick(refresh, readers))
        verified = ups(client)
        assert (verified["observation"]["identity"], verified["charge"]["value"]) == ("verified", 96)
        simulator.mode = mode
        asyncio.run(tick(refresh, readers))
        refused = ups(client)
        assert refused["observation"]["identity"] == "mismatch"
        assert refused["observation"]["quality"] == "mismatch"
        assert refused["observation"]["failure"] == "identity_mismatch"
        assert refused["charge"]["value"] == 96
        assert refused["observation"]["collected_at"] == verified["observation"]["collected_at"]


def retire(client: TestClient, security: dict[str, str], asset_id: str) -> None:
    response = client.patch(
        f"{INVENTORY}/assets/{asset_id}", headers=write_headers(client, security), json={"retire": True},
    )
    assert response.status_code == 200, response.text


@pytest.mark.parametrize("case", ["reenable-in-backoff", "queued-interval-edit"])
def test_new_generation_keeps_its_own_deadline(readers: ReaderCase, case: str) -> None:
    """A re-enabled generation is read on the next tick, and its next deadline follows its own interval."""
    simulator = readers.nut()
    refresh = readers.refresh()

    async def exercise() -> None:
        with readers.app() as client:
            security = readers.signed_in(client)
            if case == "reenable-in-backoff":
                source_id = create(client, security, simulator)["id"]
                enable(client, security, source_id, 1)
                simulator.mode = "error:DATA-STALE"
                # The failed read on a 30-second interval sets a 60-second backoff deadline.
                await tick(refresh, readers)
                failed = observation(readers.database, source_id)
                assert failed is not None and failed["failure"] == "refused"
                assert client.post(f"{READERS}/{source_id}/disable", headers=security).status_code == 200
                simulator.mode = "ok"
                enable(client, security, source_id, 1)
                peers = simulator.peer_count()
                await tick(refresh, readers, 1)
                assert simulator.peer_count() == peers + 1, "the new generation waited for the old deadline"
                read = observation(readers.database, source_id)
                assert read is not None and read["failure"] is None
            else:
                source_id = create(client, security, simulator, interval_seconds=600, freshness_seconds=1200)["id"]
                enable(client, security, source_id, 1)
                await tick(refresh, readers)
                # The next item is queued at the 600-second interval, then the source is edited to 30 seconds
                # and enabled again before the queued item loads.
                readers.clock.advance(600)
                refresh.tick()
                change(client, security, source_id, 1, interval_seconds=30)
                enable(client, security, source_id, 2)
                await refresh.drain()
                peers = simulator.peer_count()
                await tick(refresh, readers, 31)
                assert simulator.peer_count() == peers + 1, "the next deadline followed the old generation's interval"

    asyncio.run(exercise())


@pytest.mark.parametrize("change_kind", ["edit-then-enable", "disable-then-enable", "delete", "retire"])
def test_late_reply_cannot_cross_a_change(readers: ReaderCase, change_kind: str) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()

    async def exercise() -> None:
        with enabled(readers, simulator) as (client, security, source_id):
            asset_id = query(readers.database, "SELECT asset_id FROM reader_sources")[0][0]
            simulator.mode = "stall"
            simulator.hold = {simulator.connections + 1}
            refresh.tick()
            assert await asyncio.to_thread(simulator.received.wait, 10)
            if change_kind == "edit-then-enable":
                changed = change(client, security, source_id, 1, interval_seconds=40)
                enable(client, security, source_id, changed["revision"], identity=None)
            elif change_kind == "disable-then-enable":
                assert client.post(f"{READERS}/{source_id}/disable", headers=security).status_code == 200
                enable(client, security, source_id, 1, identity=None)
            elif change_kind == "delete":
                assert client.delete(f"{READERS}/{source_id}", headers=security).status_code == 204
            else:
                retire(client, security, asset_id)
            simulator.release()
            await asyncio.wait_for(refresh.drain(), 10)
            assert observation(readers.database, source_id) is None, "no observation at the current generation"
            assert query(readers.database, "SELECT * FROM observations") == []

    asyncio.run(exercise())


def test_stalled_read_times_out(readers: ReaderCase) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()

    async def exercise() -> None:
        with enabled(readers, simulator, timeout_seconds=1) as (_client, _security, source_id):
            simulator.mode = "stall"
            readers.clock.advance(30)
            refresh.tick()
            assert await asyncio.to_thread(simulator.received.wait, 10)
            try:
                # Hang guard: ten times the source's one-second bound.
                done, _ = await asyncio.wait(list(refresh.pending.values()), timeout=10)
                assert done, "the stalled read did not fail at its deadline"
            finally:
                simulator.release()
                await refresh.drain()
            failed = observation(readers.database, source_id)
            assert failed is not None and failed["failure"] == "timeout"

    asyncio.run(exercise())


@pytest.mark.parametrize("mode", ["long-line", "many-lines", "large"])
def test_oversized_reply_is_refused(readers: ReaderCase, mode: str) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()
    with enabled(readers, simulator) as (_client, _security, source_id):
        simulator.mode = mode
        asyncio.run(tick(refresh, readers))
        failed = observation(readers.database, source_id)
        assert failed is not None and failed["failure"] == "too_large"


def test_failed_read_changes_only_the_observation(readers: ReaderCase) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()
    with enabled(readers, simulator) as (client, _security, source_id):
        asyncio.run(tick(refresh, readers))
        verified = observation(readers.database, source_id)
        assert verified is not None and verified["failure"] is None
        before = {table: rows for table, rows in dump(readers.database).items() if table != "observations"}
        for mode in ("close", "error:DATA-STALE", "unterminated"):
            simulator.mode = mode
            asyncio.run(tick(refresh, readers, 600))
            failed = observation(readers.database, source_id)
            assert failed is not None and failed["failure"] is not None
            assert failed["sample_json"] == verified["sample_json"]
            assert failed["collected_at"] == verified["collected_at"]
            after = {table: rows for table, rows in dump(readers.database).items() if table != "observations"}
            assert after == before
        assert ups(client)["observation"]["quality"] == "stale"


def test_reader_error_is_contained(readers: ReaderCase) -> None:
    failing, healthy = readers.nut(), readers.nut(serial="SYNTH-UPS-0003")
    with readers.app() as client:
        security = readers.signed_in(client)
        sources = {}
        for simulator, name in ((failing, "Failing UPS"), (healthy, "Healthy UPS")):
            source = create(client, security, simulator, name=name)
            enable(client, security, source["id"], 1, identity=simulator.serial)
            sources[simulator.port] = source["id"]

    async def flaky(target: Target, identity: str | None) -> Found:
        if target.port == failing.port:
            raise RuntimeError("synthetic reader defect")
        return await store.READERS["nut"](target, identity)

    volume = LiveVolume(load_site(readers.site))
    refresh = Refresh(
        readers.database, volume, claims=SourceClaims(), clock=readers.clock,
        plan=live_plan(readers.database, volume, {"nut": flaky}, Vault()),
    )

    async def scheduled_tick() -> None:
        # As the running scheduler does: a task's exception is collected, never raised to the loop.
        readers.clock.advance(30)
        refresh.tick()
        await asyncio.gather(*refresh.pending.values(), return_exceptions=True)

    asyncio.run(scheduled_tick())
    broken = observation(readers.database, sources[failing.port])
    assert broken is not None and broken["failure"] == "reader_error"
    good = observation(readers.database, sources[healthy.port])
    assert good is not None and good["failure"] is None
    asyncio.run(tick(refresh, readers, 600))
    recovered = observation(readers.database, sources[healthy.port])
    assert recovered is not None and recovered["consecutive_failures"] == 0


@pytest.mark.parametrize("variable", ["all", "absent-load"])
def test_reads_the_four_variables(readers: ReaderCase, variable: str) -> None:
    simulator = readers.nut(ups="rack-ups.2")
    if variable == "absent-load":
        del simulator.variables["ups.load"]
    refresh = readers.refresh()
    with enabled(readers, simulator) as (client, _security, _source_id):
        asyncio.run(tick(refresh, readers))
        # The enable's read and the scheduled read each send exactly these two lines.
        exchange = ["LIST VAR rack-ups.2", "LOGOUT"]
        assert simulator.finished(2) == [exchange, exchange]
        view = ups(client)
        assert view["observation"]["quality"] == "fresh"
        assert view["observation"]["identity"] == "verified"
        assert view["observation"]["provenance"] == "NUT upsd"
        assert view["observation"]["capability"] == "reader"
        assert view["state"]["value"] == "online"
        assert view["charge"]["value"] == 96
        assert view["runtime"]["value"] == 1800
        if variable == "all":
            assert view["load"]["value"] == 23
        else:
            assert view["load"] == {"value": None, "unit": "%", "reason": "Not observed"}


@pytest.mark.parametrize("token", ERRORS)
def test_error_tokens(readers: ReaderCase, token: str) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()
    with enabled(readers, simulator) as (_client, _security, source_id):
        simulator.mode = f"error:{token}"
        asyncio.run(tick(refresh, readers))
        failed = observation(readers.database, source_id)
        expected = "auth_failed" if token in {"ACCESS-DENIED", "USERNAME-REQUIRED", "PASSWORD-REQUIRED"} else "refused"
        assert failed is not None and failed["failure"] == expected


@pytest.mark.parametrize(("mode", "code"), [
    ("unterminated", "invalid_reply"), ("no-end", "invalid_reply"), ("non-utf8", "invalid_reply"),
    ("close", "unavailable"),
])
def test_malformed_replies(readers: ReaderCase, mode: str, code: str) -> None:
    simulator = readers.nut()
    refresh = readers.refresh()
    with enabled(readers, simulator) as (_client, _security, source_id):
        simulator.mode = mode
        asyncio.run(tick(refresh, readers))
        failed = observation(readers.database, source_id)
        assert failed is not None and failed["failure"] == code


def test_dispatch_snapshot_cannot_cross_a_change(readers: ReaderCase) -> None:
    first, second = readers.nut(), readers.nut()
    second.variables["battery.charge"] = "55"
    refresh = readers.refresh()

    async def exercise() -> None:
        with enabled(readers, first) as (client, security, source_id):
            first_peers = first.peer_count()
            stale = refresh.plan.sources()
            assert [item.id for item in stale] == [source_id]
            changed = change(client, security, source_id, 1, port=second.port)
            enable(client, security, source_id, changed["revision"], identity=None)
            assert second.peer_count() == 1
            readers.clock.advance(30)
            await refresh.read_source(stale[0])
            assert first.peer_count() == first_peers, "the stale item contacted the old address"
            stored = observation(readers.database, source_id)
            assert stored is not None and stored["generation"] == 3
            assert ups(client)["charge"]["value"] == 55

    asyncio.run(exercise())


def enable_events(client: TestClient) -> list[dict[str, Any]]:
    response = client.get("/api/v1/audit?limit=100")
    assert response.status_code == 200, response.text
    return [event for event in response.json()["events"] if event["action"] == "reader_source.enable"]


@pytest.mark.parametrize("case", ["no-identity", "unreported", "confirmed", "later-other", "device-changed"])
def test_first_enable_binds_the_confirmed_identity(readers: ReaderCase, case: str) -> None:
    simulator = readers.nut()
    bindings = "SELECT id, asset_id, object_id, generation, suspended, restore_inhibited FROM source_bindings"
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, simulator)
        source_id = source["id"]
        before = dump(readers.database)
        if case == "no-identity":
            refused = enable(client, security, source_id, 1, identity=None, expected=409)
            assert refused["detail"] == "identity_unconfirmed"
            assert simulator.peer_count() == 0
            assert dump(readers.database) == before
            return
        if case == "unreported":
            refused = enable(client, security, source_id, 1, identity=UNREPORTED, expected=409)
            assert refused["detail"] == "identity_mismatch"
            assert query(readers.database, bindings) == []
            assert dump(readers.database) == before
            return
        result = enable(client, security, source_id, 1)
        assert (result["identity"], result["generation"]) == (DEFAULT_SERIAL, 1)
        assert [tuple(row) for row in query(readers.database, bindings)] == [
            (source_id, source["asset_id"], DEFAULT_SERIAL, 1, 0, 0),
        ]
        listed, = client.get(READERS).json()["sources"]
        assert (listed["identity"], listed["enabled"]) == (DEFAULT_SERIAL, True)
        event, = enable_events(client)
        assert (event["after"]["identity_pinned"], event["after"]["generation"]) == (True, 1)
        assert client.post(f"{READERS}/{source_id}/disable", headers=security).status_code == 200
        if case == "confirmed":
            again = enable(client, security, source_id, 1, identity=None)
            assert (again["identity"], again["generation"]) == (DEFAULT_SERIAL, 3)
            assert [event["after"]["identity_pinned"] for event in enable_events(client)] == [False, True]
            return
        disabled = [tuple(row) for row in query(readers.database, bindings)]
        if case == "later-other":
            refused = enable(client, security, source_id, 1, identity=UNREPORTED, expected=409)
        else:
            simulator.serial = UNREPORTED
            refused = enable(client, security, source_id, 1, identity=None, expected=409)
        assert refused["detail"] == "identity_mismatch"
        assert [tuple(row) for row in query(readers.database, bindings)] == disabled
        assert client.get(READERS).json()["sources"][0]["enabled"] is False
