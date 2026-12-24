import asyncio
import logging
import sqlite3
from collections.abc import Awaitable, Callable, Mapping
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

from hub.db import connect, transaction
from hub.demo import FixtureUnavailable, FixtureVolume
from hub.models import stamp, utc_now
from hub.readers import store
from hub.readers.claims import SourceClaims
from hub.readers.device import Reader, ReaderFailure, failure_code
from hub.readers.fixture import (
    IdentityMismatch,
    ObservedPort,
    ObservedSwitchSample,
    OutletSample,
    PduSample,
    Sample,
    Settings,
    Source,
    SwitchSample,
    Transport,
    encode_sample,
    normalize,
    packaged_transport,
)
from hub.readers.vault import Vault

Clock = Callable[[], datetime]
DueKey = tuple[str, int | None]
logger = logging.getLogger(__name__)
# Readers return no device sample time, so the future check never applies to them.
READER_FUTURE_TOLERANCE_SECONDS = 0
_BINDING = """
    SELECT b.id, b.asset_id, b.object_id, b.generation
    FROM source_bindings b JOIN assets a ON a.id = b.asset_id
    WHERE b.id = ? AND NOT b.suspended AND NOT b.restore_inhibited AND a.retired_at IS NULL
"""


class Volume(Protocol):
    def verify(self, conn: sqlite3.Connection) -> sqlite3.Row: ...


@dataclass(frozen=True)
class Scheduled:
    """One item of a tick: what to read and when. A read takes nothing else from it."""

    id: str
    key: str
    interval_seconds: int
    # A live source's binding generation: each generation keeps its own polling deadline, so a
    # newly enabled generation is read on the next tick. Fixture sources keep one per source.
    generation: int | None = None

    @property
    def due_key(self) -> DueKey:
        return (self.id, self.generation)


@dataclass(frozen=True)
class Job:
    """What a read executes, loaded in the read's first transaction."""

    source_id: str
    asset_id: str
    object_id: str
    generation: int
    timeout_seconds: float
    future_tolerance_seconds: int
    payload: Source | store.Dispatch
    # The loaded generation's interval: it sets the next deadline, not the tick-time item's.
    interval_seconds: int
    deadline: float | None = None


Reading = tuple[Sample | SwitchSample, datetime | None, str]


@dataclass(frozen=True)
class Plan:
    sources: Callable[[], list[Scheduled]]
    load: Callable[[sqlite3.Connection, Scheduled], Job | None]
    read: Callable[[Job], Awaitable[Reading]]


def fixture_plan(volume: FixtureVolume, transport: Transport) -> Plan:
    catalog = {source.id: source for source in volume.settings.sources}
    items = [Scheduled(source.id, source.endpoint, source.interval_seconds) for source in volume.settings.sources]

    def load(conn: sqlite3.Connection, item: Scheduled) -> Job | None:
        source = catalog[item.id]
        binding = conn.execute(_BINDING, (source.id,)).fetchone()
        if binding is None or (binding["asset_id"], binding["object_id"]) != (source.asset_id, source.object_id):
            return None
        return Job(
            source.id, binding["asset_id"], binding["object_id"], binding["generation"], source.timeout_seconds,
            source.future_tolerance_seconds, source, source.interval_seconds,
        )

    async def read(job: Job) -> Reading:
        assert isinstance(job.payload, Source)
        return normalize(job.payload, await transport(job.payload))

    return Plan(lambda: items, load, read)


def live_plan(database: Path, volume: Volume, readers: Mapping[str, Reader], keys: Vault) -> Plan:
    def sources() -> list[Scheduled]:
        with closing(connect(database)) as conn, transaction(conn):
            volume.verify(conn)
            return [
                Scheduled(source_id, source_id, interval, generation)
                for source_id, interval, generation in store.scheduled(conn)
            ]

    def load(conn: sqlite3.Connection, item: Scheduled) -> Job | None:
        dispatch = store.load_dispatch(conn, item.id, keys)
        if dispatch is None:
            return None
        assert dispatch.identity is not None and dispatch.generation is not None
        return Job(
            dispatch.source_id, dispatch.asset_id, dispatch.identity, dispatch.generation,
            dispatch.timeout_seconds, READER_FUTURE_TOLERANCE_SECONDS, dispatch, dispatch.interval_seconds,
        )

    async def read(job: Job) -> Reading:
        dispatch = job.payload
        assert isinstance(dispatch, store.Dispatch)
        if dispatch.target is None:
            raise ReaderFailure("credential_unavailable")
        found = await readers[dispatch.adapter](replace(dispatch.target, deadline=job.deadline), dispatch.identity)
        if dispatch.adapter == "snmp-sentry":
            outlets = tuple(
                OutletSample(id=dispatch.component_ids[key], energized=value)
                for key, value in found.outlet_states if key in dispatch.component_ids
            )
            return PduSample(kind="pdu", outlets=outlets), None, found.provenance
        if dispatch.adapter in ("snmp-switch", "snmp-switch-v3"):
            ports = (
                ObservedPort(id=dispatch.component_ids[port.key], speed_mbps=port.speed_mbps,
                             vlans=port.vlans, macs=port.macs, admin_state=port.admin_state)
                for port in found.ports if port.key in dispatch.component_ids
            )
            sample = ObservedSwitchSample(kind="switch", ports=tuple(sorted(ports, key=lambda port: port.id)))
            return sample, None, found.provenance
        if found.sample is None:
            raise ReaderFailure("identity_mismatch")
        return found.sample, None, found.provenance

    return Plan(sources, load, read)


class Refresh:
    def __init__(
        self,
        database: Path,
        volume: Volume,
        *,
        claims: SourceClaims,
        clock: Clock = utc_now,
        transport: Transport = packaged_transport,
        plan: Plan | None = None,
    ) -> None:
        self.database = database
        self.volume = volume
        self.claims = claims
        if plan is None:
            if not isinstance(volume, FixtureVolume):
                raise TypeError("A live volume needs a reader plan")
            plan = fixture_plan(volume, transport)
        self.plan = plan
        self.clock = clock
        self.pending: dict[str, asyncio.Task[None]] = {}
        self.due: dict[DueKey, datetime] = {}
        self.last_tick: datetime | None = None

    @property
    def settings(self) -> Settings:
        if not isinstance(self.volume, FixtureVolume):
            raise AttributeError("A live refresh has no fixture settings")
        return self.volume.settings

    def tick(self) -> None:
        for key, task in list(self.pending.items()):
            if task.done():
                del self.pending[key]
                if task.cancelled():
                    continue
                try:
                    task.result()
                except (sqlite3.Error, FixtureUnavailable):
                    logger.exception("Could not update observations for %s", key)
                except Exception as exc:
                    logger.error("Read task for %s failed: %s", key, type(exc).__name__)
        now = self.clock()
        if self.last_tick is not None and now < self.last_tick:
            self.due.clear()
        self.last_tick = now
        try:
            items = self.plan.sources()
        except Exception as exc:
            logger.error("Could not list sources to read: %s", type(exc).__name__)
            return
        # A deadline of a generation no longer scheduled is dropped.
        current = {item.due_key for item in items}
        self.due = {key: when for key, when in self.due.items() if key in current}
        for item in items:
            next_due = self.due.get(item.due_key)
            if item.key not in self.pending and (next_due is None or now >= next_due):
                self.pending[item.key] = asyncio.create_task(self.read_source(item))

    async def drain(self) -> None:
        """Wait for currently dispatched reads. The scheduler itself keeps ticking."""
        if self.pending:
            await asyncio.gather(*self.pending.values())

    async def run(self) -> None:
        try:
            while True:
                self.tick()
                await asyncio.sleep(1)
        finally:
            for task in self.pending.values():
                task.cancel()
            await asyncio.gather(*self.pending.values(), return_exceptions=True)

    async def read_source(self, item: Scheduled) -> None:
        claim = self.claims.try_claim(item.id)
        if claim is None:
            return
        try:
            await self._read_claimed(item)
        finally:
            claim.release()

    async def _read_claimed(self, item: Scheduled) -> None:
        attempt = self.clock()
        self.due[item.due_key] = attempt + timedelta(seconds=item.interval_seconds)
        with closing(connect(self.database)) as conn, transaction(conn):
            self.volume.verify(conn)
            job = self.plan.load(conn, item)
        if job is None:
            return
        due_key = (item.id, job.generation) if item.generation is not None else item.due_key

        failure = sample_json = sample_at = None
        try:
            async with asyncio.timeout(job.timeout_seconds) as budget:
                sample, sample_at, provenance = await self.plan.read(replace(job, deadline=budget.when()))
            sample_json = encode_sample(sample, provenance)
        except IdentityMismatch:
            failure = "identity_mismatch"
        except Exception as exc:
            failure = failure_code(exc)
            if failure == "reader_error":
                logger.error("Reader %s failed: %s", item.id, type(exc).__name__)

        rejected_identity = failure in {"identity_mismatch", "certificate_mismatch"}
        collected = self.clock()
        expected = (job.source_id, job.asset_id, job.object_id, job.generation)
        with closing(connect(self.database)) as conn, transaction(conn, write=True):
            self.volume.verify(conn)
            current = conn.execute(_BINDING, (job.source_id,)).fetchone()
            if current is None or tuple(current) != expected:
                return
            previous = conn.execute(
                "SELECT * FROM observations WHERE source_id = ? AND generation = ?",
                (job.source_id, job.generation),
            ).fetchone()
            attempt_stamp = stamp(attempt)
            collected_stamp = stamp(collected)
            prior_clock = previous["clock_high_water_at"] if previous else ""
            clock_high_water = max(prior_clock, attempt_stamp, collected_stamp)
            backwards = collected < attempt or min(attempt_stamp, collected_stamp) < prior_clock
            future = (
                sample_at is not None
                and sample_at > collected + timedelta(seconds=job.future_tolerance_seconds)
            )
            uncertain = backwards or future
            if uncertain:
                failure = "clock_uncertain"

            identity_mismatch = rejected_identity or (
                failure is not None and previous is not None and bool(previous["identity_mismatch"])
            )
            failures = (previous["consecutive_failures"] if previous else 0) + 1 if failure else 0
            if failure:
                sample_json = previous["sample_json"] if previous else None
                sampled = previous["sample_at"] if previous else None
                success = previous["collected_at"] if previous else None
            else:
                sampled = stamp(sample_at) if sample_at else None
                success = stamp(collected)
            conn.execute(
                """
                INSERT OR REPLACE INTO observations (
                    source_id, generation, last_attempt_at, clock_high_water_at,
                    collected_at, sample_at, sample_json,
                    failure, identity_mismatch, time_uncertain, consecutive_failures
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.source_id, job.generation, attempt_stamp, clock_high_water,
                    success, sampled, sample_json,
                    failure, int(identity_mismatch), int(uncertain), failures,
                ),
            )
        interval = min(600, job.interval_seconds * (2 ** min(6, failures)))
        self.due[due_key] = collected + timedelta(seconds=interval)
