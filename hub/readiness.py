import asyncio
import logging
import sqlite3
from asyncio import shield
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from hub.db import connect, transaction
from hub.demo import VolumeUnavailable

PROBE_TIMEOUT = 1.0
SQLITE_TIMEOUT = 0.25
log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Probe:
    deadline: float
    result: asyncio.Future[bool]


class Readiness:
    def __init__(
        self, database: Path, verify_volume: Callable[[sqlite3.Connection], sqlite3.Row], *,
        schedule: bool,
    ) -> None:
        self._database = database
        self._verify_volume = verify_volume
        self._schedule = schedule
        self._lifetime: object | None = None
        self._scheduler: asyncio.Task[None] | None = None
        self._pending: Probe | None = None

    def start(self, scheduler: asyncio.Task[None] | None) -> None:
        self._scheduler = scheduler
        self._lifetime = object()

    def stop(self) -> None:
        self._lifetime = None
        self._scheduler = None

    def _running(self) -> bool:
        return self._lifetime is not None and (
            not self._schedule or (self._scheduler is not None and not self._scheduler.done())
        )

    def _read_volume(self) -> None:
        with closing(connect(self._database, read_only=True, timeout=SQLITE_TIMEOUT)) as conn:
            with transaction(conn):
                self._verify_volume(conn)

    def _submit(self, loop: asyncio.AbstractEventLoop) -> Probe:
        deadline = loop.time() + PROBE_TIMEOUT
        lifetime = self._lifetime
        result: asyncio.Future[bool] = loop.create_future()
        worker = loop.run_in_executor(None, self._read_volume)
        timer = loop.call_at(deadline, result.set_result, False)

        def finished(completed: asyncio.Future[None]) -> None:
            timer.cancel()
            self._pending = None
            error = completed.exception()
            if error is not None and not isinstance(error, (VolumeUnavailable, sqlite3.Error, OSError)):
                log.error("Unexpected readiness probe failure", exc_info=error)
            if not result.done():
                result.set_result(error is None and self._lifetime is lifetime and loop.time() < deadline)

        worker.add_done_callback(finished)
        self._pending = Probe(deadline, result)
        return self._pending

    async def check(self) -> bool:
        if not self._running():
            return False
        lifetime = self._lifetime
        loop = asyncio.get_running_loop()
        probe = self._pending or self._submit(loop)
        if loop.time() >= probe.deadline:
            return False
        # Each waiter may leave independently. The worker owns the slot until it completes.
        available = await shield(probe.result)
        return available and loop.time() < probe.deadline and self._lifetime is lifetime and self._running()
