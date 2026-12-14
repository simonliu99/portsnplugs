import asyncio
import logging
import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

from hub.db import connect, transaction
from hub.demo import FixtureUnavailable, FixtureVolume
from hub.models import stamp, utc_now
from hub.readers.fixture import (
    IdentityMismatch,
    Source,
    Transport,
    encode_sample,
    normalize,
    packaged_transport,
)

Clock = Callable[[], datetime]
logger = logging.getLogger(__name__)
_BINDING = """
    SELECT b.id, b.asset_id, b.object_id, b.generation
    FROM source_bindings b JOIN assets a ON a.id = b.asset_id
    WHERE b.id = ? AND NOT b.suspended AND NOT b.restore_inhibited AND a.retired_at IS NULL
"""


class Refresh:
    def __init__(
        self,
        database: Path,
        volume: FixtureVolume,
        *,
        clock: Clock = utc_now,
        transport: Transport = packaged_transport,
    ) -> None:
        self.database = database
        self.volume = volume
        self.settings = volume.settings
        self.clock = clock
        self.transport = transport
        self.pending: dict[str, asyncio.Task[None]] = {}
        self.due: dict[str, datetime] = {}
        self.last_tick: datetime | None = None

    def tick(self) -> None:
        for endpoint, task in list(self.pending.items()):
            if task.done():
                del self.pending[endpoint]
                try:
                    task.result()
                except (sqlite3.Error, FixtureUnavailable):
                    logger.exception("Could not update fixture observations for %s", endpoint)
        now = self.clock()
        if self.last_tick is not None and now < self.last_tick:
            self.due.clear()
        self.last_tick = now
        for source in self.settings.sources:
            next_due = self.due.get(source.id)
            if source.endpoint not in self.pending and (next_due is None or now >= next_due):
                self.pending[source.endpoint] = asyncio.create_task(self._refresh(source))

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

    async def _refresh(self, source: Source) -> None:
        attempt = self.clock()
        self.due[source.id] = attempt + timedelta(seconds=source.interval_seconds)
        with closing(connect(self.database)) as conn, transaction(conn):
            self.volume.verify(conn)
            binding = conn.execute(_BINDING, (source.id,)).fetchone()
        if binding is None or (binding["asset_id"], binding["object_id"]) != (
            source.asset_id, source.object_id
        ):
            return

        failure = sample_json = sample_at = None
        try:
            async with asyncio.timeout(source.timeout_seconds):
                reply = await self.transport(source)
            sample, sample_at, provenance = normalize(source, reply)
            sample_json = encode_sample(sample, provenance)
        except IdentityMismatch:
            failure = "identity_mismatch"
        except TimeoutError:
            failure = "timeout"
        except OSError:
            failure = "unavailable"
        except ValueError:
            failure = "invalid_reply"

        rejected_identity = failure == "identity_mismatch"
        collected = self.clock()
        with closing(connect(self.database)) as conn, transaction(conn, write=True):
            self.volume.verify(conn)
            current = conn.execute(_BINDING, (source.id,)).fetchone()
            if current is None or tuple(current) != tuple(binding):
                return
            previous = conn.execute(
                "SELECT * FROM observations WHERE source_id = ? AND generation = ?",
                (source.id, binding["generation"]),
            ).fetchone()
            attempt_stamp = stamp(attempt)
            collected_stamp = stamp(collected)
            prior_clock = previous["clock_high_water_at"] if previous else ""
            clock_high_water = max(prior_clock, attempt_stamp, collected_stamp)
            backwards = collected < attempt or min(attempt_stamp, collected_stamp) < prior_clock
            future = (
                sample_at is not None
                and sample_at > collected + timedelta(seconds=source.future_tolerance_seconds)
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
                    source.id, binding["generation"], attempt_stamp, clock_high_water,
                    success, sampled, sample_json,
                    failure, int(identity_mismatch), int(uncertain), failures,
                ),
            )
        interval = min(600, source.interval_seconds * (2 ** min(6, failures)))
        self.due[source.id] = collected + timedelta(seconds=interval)
