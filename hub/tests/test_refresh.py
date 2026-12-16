import asyncio
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from hub.db import connect, transaction
from hub.demo import fixture_open
from hub.readers.claims import SourceClaims
from hub.readers.fixture import Reply, Source, UpsSample, packaged_transport
from hub.readers.refresh import Refresh
from hub.tests.support import TestClock, fixture_client, login, provision, seeded


class Driver:
    def __init__(self, database: Path) -> None:
        self.clock = TestClock()
        self.replies: dict[str, Reply | OSError] = {}
        self.calls: Counter[str] = Counter()
        self.refresh = Refresh(database, fixture_open(database, "dual"), claims=SourceClaims(), clock=self.clock, transport=self.read)

    async def read(self, source: Source) -> Reply:
        self.calls[source.id] += 1
        reply = self.replies.get(source.id)
        if isinstance(reply, OSError):
            raise reply
        return reply if reply is not None else await packaged_transport(source)

    async def tick(self, seconds: int = 0) -> None:
        self.clock.advance(seconds)
        self.refresh.tick()
        await self.refresh.drain()


def test_ups_identity_mismatch_during_clock_rollback(tmp_path: Path) -> None:
    database = seeded(tmp_path)

    class RollbackDriver(Driver):
        async def read(self, source: Source) -> Reply:
            if source.kind == "ups" and source.id in self.replies:
                self.clock.advance(-120)
            return await super().read(source)

    driver = RollbackDriver(database)
    account = provision(database)
    with fixture_client(database, clock=driver.clock) as client:
        login(client, account)

        async def exercise() -> None:
            await driver.tick()
            original = client.get("/api/v1/power").json()["ups"][0]
            ups = next(source for source in driver.refresh.settings.sources if source.kind == "ups")
            reply = await packaged_transport(ups)
            driver.replies[ups.id] = reply.model_copy(update={"identity": "replacement-ups"})
            await driver.tick(60)
            current = client.get("/api/v1/power").json()["ups"][0]
            state = current["observation"]
            assert (state["failure"], state["quality"], state["identity"]) == ("clock_uncertain", "uncertain", "mismatch")
            assert state["collected_at"] == original["observation"]["collected_at"]
            assert current["charge"] == original["charge"]
            with closing(connect(database)) as conn:
                stored = conn.execute(
                    "SELECT failure, time_uncertain, identity_mismatch FROM observations WHERE source_id = ?", (ups.id,),
                ).fetchone()
            assert tuple(stored) == ("clock_uncertain", 1, 1)

        asyncio.run(exercise())


def test_identity_mismatch_keeps_verified_reading(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    driver = Driver(database)
    account = provision(database)
    with fixture_client(database, clock=driver.clock) as client:
        login(client, account)
        async def exercise() -> None:
            await driver.tick()
            original = client.get("/api/v1/power").json()["ups"][0]
            assert original["charge"]["value"] == 96
            ups = next(source for source in driver.refresh.settings.sources if source.kind == "ups")
            reply = await packaged_transport(ups)
            driver.replies[ups.id] = reply.model_copy(update={
                "identity": "replacement-ups",
                "sample": UpsSample(kind="ups", charge_percent=5),
            })

            metrics = next(source for source in driver.refresh.settings.sources if source.kind == "metrics")
            original_metrics = client.get("/api/v1/nodes/compute").json()["node"]
            assert original_metrics["cpu"]["value"] == 24
            metrics_reply = await packaged_transport(metrics)
            assert len({series.instance for series in metrics_reply.series}) == 1
            driver.replies[metrics.id] = metrics_reply.model_copy(update={"series": metrics_reply.series[:1]})
            await driver.tick(5)

            ups_view = client.get("/api/v1/power").json()["ups"][0]
            assert ups_view["charge"]["value"] == 96
            assert ups_view["observation"]["identity"] == "mismatch"
            assert ups_view["observation"]["collected_at"] == original["observation"]["collected_at"]
            node = client.get("/api/v1/nodes/compute").json()["node"]
            assert node["cpu"]["value"] == 24
            assert node["observation"]["quality"] == "mismatch"
            assert node["observation"]["collected_at"] == original_metrics["observation"]["collected_at"]

            driver.replies[ups.id] = OSError("Synthetic loss after a replacement")
            await driver.tick(10)
            lost = client.get("/api/v1/power").json()["ups"][0]["observation"]
            assert lost["failure"] == "unavailable"
            assert lost["identity"] == "mismatch"
            assert lost["collected_at"] == original["observation"]["collected_at"]

            del driver.replies[ups.id]
            await driver.tick(20)
            recovered = client.get("/api/v1/power").json()["ups"][0]["observation"]
            assert recovered["identity"] == "verified"
            assert recovered["failure"] is None

        asyncio.run(exercise())


def test_independent_loss_and_backoff(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    driver = Driver(database)
    account = provision(database)
    with fixture_client(database, clock=driver.clock) as client:
        login(client, account)
        def sources() -> dict[str, dict[str, str]]:
            return {source["id"]: source for source in client.get("/api/v1/sources").json()["sources"]}

        async def exercise() -> None:
            await driver.tick()
            first = sources()
            assert all(source["quality"] == "fresh" for source in first.values())
            lost = ("source-pdu-a", "source-pdu-b", "source-ups")
            for source_id in lost:
                driver.replies[source_id] = OSError("synthetic loss")
            await driver.tick(5)
            failed = sources()
            for source_id in lost:
                assert failed[source_id]["quality"] == "stale"
                assert failed[source_id]["failure"] == "unavailable"
                assert failed[source_id]["collected_at"] == first[source_id]["collected_at"]
                assert failed[source_id]["last_attempt_at"] != first[source_id]["last_attempt_at"]
            await driver.tick(5)
            assert all(driver.calls[source_id] == 2 for source_id in lost)
            for source_id in ("source-switch", "source-metrics"):
                assert driver.calls[source_id] == 3
                assert sources()[source_id]["collected_at"] != first[source_id]["collected_at"]
            await driver.tick(61)
            assert all(sources()[source_id]["quality"] == "stale" for source_id in lost)
            power = client.get("/api/v1/power").json()
            assert power["ups"][0]["charge"]["value"] == 96
            outlet = power["pdus"][0]["banks"][0]["outlets"][0]
            assert outlet["link"]["id"] == "power-compute-a"
            assert outlet["energized"]["value"] is True

        asyncio.run(exercise())


def test_observation_time_quality(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    driver = Driver(database)
    account = provision(database)
    with fixture_client(database, clock=driver.clock) as client:
        login(client, account)
        def sources() -> dict[str, dict[str, str]]:
            return {source["id"]: source for source in client.get("/api/v1/sources").json()["sources"]}

        async def exercise() -> None:
            await driver.tick()
            assert sources()["source-switch"]["quality"] == "fresh"
            await driver.tick(75)
            old = sources()
            assert old["source-switch"]["quality"] == old["source-metrics"]["quality"] == "stale"
            assert old["source-switch"]["collected_at"] == driver.clock.now.isoformat().replace("+00:00", "Z")
            switch = next(source for source in driver.refresh.settings.sources if source.kind == "switch")
            reply = await packaged_transport(switch)
            driver.replies[switch.id] = reply.model_copy(update={"sample_at": None})
            await driver.tick(5)
            assert sources()[switch.id]["quality"] == "unknown"
            assert sources()[switch.id]["sample_at"] is None
            driver.replies[switch.id] = reply.model_copy(update={
                "sample_at": driver.clock.now + timedelta(minutes=5),
            })
            await driver.tick(5)
            assert sources()[switch.id]["quality"] == "uncertain"
            assert sources()[switch.id]["sample_at"] is None
            await driver.tick(-35)
            assert sources()["source-metrics"]["quality"] == "uncertain"

        asyncio.run(exercise())


def test_late_result_cannot_cross_generation(tmp_path: Path) -> None:
    database = seeded(tmp_path)

    async def exercise() -> None:
        started, release = asyncio.Event(), asyncio.Event()
        volume = fixture_open(database, "dual")
        switch_only = volume.settings.model_copy(update={"sources": volume.settings.sources[:1]})

        async def holding(source: Source) -> Reply:
            started.set()
            await release.wait()
            return await packaged_transport(source)

        clock = TestClock()
        refresh = Refresh(database, replace(volume, settings=switch_only), claims=SourceClaims(), clock=clock, transport=holding)
        refresh.tick()
        await asyncio.wait_for(started.wait(), timeout=5)
        with closing(connect(database)) as conn, transaction(conn, write=True):
            conn.execute("UPDATE source_bindings SET generation = generation + 1 WHERE id = 'source-switch'")
        release.set()
        await refresh.drain()
        with closing(connect(database)) as conn:
            assert conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0] == 0

        clock.advance(5)
        refresh.tick()
        await refresh.drain()
        with closing(connect(database)) as conn:
            assert conn.execute("SELECT generation FROM observations").fetchone()[0] == 2

    asyncio.run(exercise())


def test_clock_rollback_remains_uncertain_until_prior_time(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    driver = Driver(database)
    source = next(source for source in driver.refresh.settings.sources if source.kind == "metrics")
    account = provision(database)
    with fixture_client(database, clock=driver.clock) as client:
        login(client, account)
        def observation() -> dict[str, str]:
            state: dict[str, str] = client.get("/api/v1/nodes/compute").json()["node"]["observation"]
            return state

        async def exercise() -> None:
            await driver.tick()
            initial = observation()
            assert initial["quality"] == "fresh"
            driver.replies[source.id] = OSError("Synthetic loss before clock rollback")
            await driver.tick(100)
            before = observation()
            assert before["failure"] == "unavailable"
            del driver.replies[source.id]
            await driver.tick(-90)
            first = observation()
            assert first["quality"] == "uncertain"
            await driver.tick(20)
            second = observation()
            assert first["last_attempt_at"] < second["last_attempt_at"] < before["last_attempt_at"]
            assert second["quality"] == "uncertain"
            assert second["collected_at"] == initial["collected_at"]

            reply = await packaged_transport(source)
            at_recovery = driver.clock.now + timedelta(seconds=70)
            series = [entry.model_copy(update={"sample_at": at_recovery}) for entry in reply.series]
            driver.replies[source.id] = reply.model_copy(update={"series": tuple(series)})
            await driver.tick(70)
            recovered = observation()
            assert recovered["quality"] == "fresh"
            assert recovered["last_attempt_at"] == before["last_attempt_at"]
            assert recovered["collected_at"] == recovered["last_attempt_at"]

        asyncio.run(exercise())


def test_one_storage_failure_does_not_stop_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = seeded(tmp_path)
    driver = Driver(database)
    fail = True

    def fail_once(path: Path) -> sqlite3.Connection:
        nonlocal fail
        if fail:
            fail = False
            with closing(connect(path)) as conn:
                conn.execute("SELECT id FROM unavailable_fixture_table")
        return connect(path)

    monkeypatch.setattr("hub.readers.refresh.connect", fail_once)

    async def exercise() -> None:
        driver.refresh.tick()
        results = await asyncio.gather(*driver.refresh.pending.values(), return_exceptions=True)
        assert isinstance(results[0], sqlite3.OperationalError)
        assert len(results) == 5
        assert results[1:] == [None] * 4
        assert driver.calls["source-switch"] == 0
        assert driver.calls["source-metrics"] == 1
        await driver.tick(5)
        assert driver.calls["source-switch"] == 1
        assert driver.calls["source-metrics"] == 2

    asyncio.run(exercise())
