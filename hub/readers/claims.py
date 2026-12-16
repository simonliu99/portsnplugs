"""Event-loop admission and worker ownership for reads of a configured source."""

from __future__ import annotations

import asyncio
from asyncio import shield
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

COMMISSIONING_WRITE_LIMIT = 4


class CommissioningWriteBusy(Exception):
    pass


class CommissioningWriteUnavailable(Exception):
    pass


class SourceClaims:
    def __init__(self) -> None:
        self._held: set[str] = set()
        self._executor: ThreadPoolExecutor | None = None
        self._accepting_writes = False
        self._outstanding_writes: set[asyncio.Future[Any]] = set()

    def try_claim(self, source_id: str) -> SourceClaim | None:
        if source_id in self._held:
            return None
        self._held.add(source_id)
        return SourceClaim(self, source_id)

    def start_workers(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=COMMISSIONING_WRITE_LIMIT)
        self._accepting_writes = True

    def close_writes(self) -> None:
        self._accepting_writes = False

    async def join_workers(self) -> None:
        executor = self._executor
        if executor is None:
            return
        try:
            drain = asyncio.gather(*self._outstanding_writes, return_exceptions=True)
            await shield(drain)
        finally:
            # If teardown is canceled, the SQLite work still has to finish before volume unlock.
            executor.shutdown(wait=True, cancel_futures=False)
            self._executor = None


class SourceClaim:
    def __init__(self, registry: SourceClaims, source_id: str) -> None:
        self._registry = registry
        self._source_id = source_id
        self._caller_owns = True

    def release(self) -> None:
        if self._caller_owns:
            self._caller_owns = False
            self._registry._held.remove(self._source_id)

    async def run_worker[T, *Args](self, fn: Callable[[*Args], T], /, *args: *Args) -> T:
        """Run the concluding write and transfer this claim to the worker on submission."""
        assert self._caller_owns
        registry = self._registry
        executor = registry._executor
        if executor is None or not registry._accepting_writes:
            raise CommissioningWriteUnavailable
        if len(registry._outstanding_writes) >= COMMISSIONING_WRITE_LIMIT:
            raise CommissioningWriteBusy

        accepted: Future[None] = Future()

        def guarded_write(*worker_args: *Args) -> T:
            accepted.result()
            return fn(*worker_args)

        def finished(completed: asyncio.Future[T]) -> None:
            completed.exception()
            registry._outstanding_writes.remove(completed)
            registry._held.remove(self._source_id)

        # Submission can enqueue work before starting a thread fails. Let the worker
        # enter the transaction only once this loop has counted it and transferred the claim.
        try:
            worker = asyncio.get_running_loop().run_in_executor(executor, guarded_write, *args)
            registry._outstanding_writes.add(worker)
            self._caller_owns = False
            worker.add_done_callback(finished)
            accepted.set_result(None)
        finally:
            if not accepted.done():
                accepted.cancel()
        return await shield(worker)
