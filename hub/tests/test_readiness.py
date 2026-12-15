import asyncio
import gc
import sqlite3
import threading
import weakref
from collections.abc import AsyncIterator, Callable, Coroutine
from concurrent.futures import Executor
from contextlib import asynccontextmanager, closing
from contextvars import Context
from dataclasses import replace
from pathlib import Path
from typing import Any, Never

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub import readiness
from hub.app import create_app
from hub.db import MIGRATIONS, connect, initialize
from hub.demo import fixture_initialize
from hub.live import LiveVolume, load_site
from hub.readers.fixture import Reply, Source, packaged_transport
from hub.readers.refresh import Job, Refresh
from hub.tests.support import ORIGIN, seeded
from hub.tests.test_generic_site import site_copy

READY = "/readyz"


def make_app(database: Path, *, live: bool = False, schedule: bool = False) -> FastAPI:
    if live:
        site = site_copy(database.parent)
        volume = LiveVolume(load_site(site))
        initialize(database, volume.site.site_id, volume.site.name, volume.profile)
        return create_app(
            database=database, fixture="", site=site, origin=ORIGIN, schedule=schedule,
            announce=lambda _line: None,
        )
    fixture_initialize(database, "dual")
    return create_app(
        database=database, fixture="dual", origin=ORIGIN, schedule=schedule,
        announce=lambda _line: None,
    )


def expect(response: httpx.Response, status: int) -> None:
    assert response.status_code == status, response.text
    assert response.json() == {"status": "ready" if status == 200 else "unavailable"}
    assert response.headers["cache-control"] == "no-store"


def run_case(case: Coroutine[Any, Any, None]) -> None:
    async def bounded() -> None:
        async with asyncio.timeout(30):
            await case

    asyncio.run(bounded())


@asynccontextmanager
async def client_for(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        yield client


@pytest.mark.parametrize(("live", "schedule"), [(False, True), (True, True), (True, False)])
def test_readiness_healthy_profiles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live: bool, schedule: bool,
) -> None:
    database = tmp_path / "inventory.db"
    app = make_app(database, live=live, schedule=schedule)
    original_run = Refresh.run
    starts = reads = 0

    async def watch_scheduler(refresh: Refresh) -> None:
        nonlocal starts
        starts += 1
        refresh.plan = replace(refresh.plan, read=unexpected_read)
        await original_run(refresh)

    async def unexpected_read(_job: Job) -> Never:
        nonlocal reads
        reads += 1
        pytest.fail("A fresh volume dispatched a reader during readiness")

    monkeypatch.setattr(Refresh, "run", watch_scheduler)

    async def exercise() -> None:
        async with app.router.lifespan_context(app), client_for(app) as client:
            if not schedule:
                for suffix in ("-wal", "-shm"):
                    assert not Path(f"{database}{suffix}").exists(), f"Unexpected {suffix} sidecar before probe"
            expect(await client.get(READY), 200)
            assert starts == int(schedule)
            assert reads == 0

    run_case(exercise())


@pytest.mark.parametrize("live", [False, True], ids=["fixture", "live"])
@pytest.mark.parametrize("invalid", ["version", "identity", "profile"])
def test_readiness_invalidated_active_volume(tmp_path: Path, live: bool, invalid: str) -> None:
    database = tmp_path / "inventory.db"
    app = make_app(database, live=live)

    def change(sql: str, read: str, expected: object, args: tuple[object, ...] = ()) -> None:
        with closing(connect(database)) as conn:
            conn.execute(sql, args)
        with closing(connect(database)) as conn:
            assert conn.execute(read).fetchone()[0] == expected

    with TestClient(app, base_url=ORIGIN) as client:
        expect(client.get(READY), 200)
        if invalid == "version":
            change("PRAGMA user_version = 0", "PRAGMA user_version", 0)
            expect(client.get(READY), 503)
            change(f"PRAGMA user_version = {len(MIGRATIONS)}", "PRAGMA user_version", len(MIGRATIONS))
        else:
            column = {"identity": "id", "profile": "profile"}[invalid]
            read = f"SELECT {column} FROM site WHERE singleton = 1"
            write = f"UPDATE site SET {column} = ? WHERE singleton = 1"
            with closing(connect(database)) as conn:
                original = conn.execute(read).fetchone()[0]
            change(write, read, "invalid-for-readiness", ("invalid-for-readiness",))
            expect(client.get(READY), 503)
            change(write, read, original, (original,))
        expect(client.get(READY), 200)


def test_readiness_missing_database(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    with TestClient(make_app(database), base_url=ORIGIN) as client:
        expect(client.get(READY), 200)
        database.unlink()
        expect(client.get(READY), 503)
        assert not database.exists()


def test_readiness_outside_lifespan(tmp_path: Path) -> None:
    app = make_app(tmp_path / "inventory.db")

    async def exercise() -> None:
        async with client_for(app) as client:
            expect(await client.get(READY), 503)
            async with app.router.lifespan_context(app):
                expect(await client.get(READY), 200)
            expect(await client.get(READY), 503)

    run_case(exercise())


def test_readiness_read_only_wal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "inventory.db"
    app = make_app(database)
    observed = 0

    def check_write_refusal(path: Path, **kwargs: Any) -> sqlite3.Connection:
        nonlocal observed
        conn = connect(path, **kwargs)
        try:
            with pytest.raises(sqlite3.OperationalError, match="readonly database") as blocked:
                conn.execute("UPDATE site SET name = name WHERE singleton = 1")
            assert blocked.value.sqlite_errorcode == sqlite3.SQLITE_READONLY
        except BaseException:
            conn.close()
            raise
        observed += 1
        return conn

    monkeypatch.setattr(readiness, "connect", check_write_refusal)
    with TestClient(app, base_url=ORIGIN) as client, closing(connect(database)) as writer:
        site_id = writer.execute("SELECT id FROM site").fetchone()[0]
        assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        wal = Path(f"{database}-wal")
        assert wal.stat().st_size == 0
        expect(client.get(READY), 200)
        writer.execute("UPDATE site SET id = 'wal-site'")
        assert wal.stat().st_size > 0
        expect(client.get(READY), 503)
        writer.execute("UPDATE site SET id = ?", (site_id,))
        expect(client.get(READY), 200)
    assert observed == 3


def test_readiness_connection_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    budgets: list[int] = []

    def measure(path: Path, **kwargs: Any) -> sqlite3.Connection:
        conn = connect(path, **kwargs)
        budgets.append(conn.execute("PRAGMA busy_timeout").fetchone()[0])
        return conn

    monkeypatch.setattr(readiness, "connect", measure)
    with TestClient(make_app(tmp_path / "inventory.db"), base_url=ORIGIN) as client:
        expect(client.get(READY), 200)
    assert budgets == [250]


class HeldProbe:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, raise_after_release: bool = False) -> None:
        loop = asyncio.get_running_loop()
        loop_thread = threading.get_ident()
        self.started = asyncio.Event()
        self.release = threading.Event()
        self.calls = 0
        real_read = readiness.Readiness._read_volume

        def read(check: readiness.Readiness) -> None:
            self.calls += 1
            assert threading.get_ident() != loop_thread, "The SQLite probe ran on the event loop"
            if self.calls == 1:
                loop.call_soon_threadsafe(self.started.set)
                assert self.release.wait(15), "The test did not release the probe worker"
                if raise_after_release:
                    raise sqlite3.OperationalError("Synthetic late SQLite failure")
            real_read(check)

        monkeypatch.setattr(readiness.Readiness, "_read_volume", read)


@pytest.mark.parametrize("late_error", [False, True], ids=["late-success", "late-sqlite-error"])
def test_readiness_deadline_retains_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, late_error: bool,
) -> None:
    app = make_app(tmp_path / "inventory.db")

    async def exercise() -> None:
        loop = asyncio.get_running_loop()
        check: readiness.Readiness = app.state.readiness
        held = HeldProbe(monkeypatch, raise_after_release=late_error)
        assert readiness.PROBE_TIMEOUT == 1
        monkeypatch.setattr(readiness, "PROBE_TIMEOUT", 60.0)
        waiters: asyncio.Queue[asyncio.Future[bool]] = asyncio.Queue()
        timers: list[tuple[asyncio.TimerHandle, Callable[[], None]]] = []
        workers: list[weakref.ReferenceType[asyncio.Future[None]]] = []
        completed = asyncio.Event()
        diagnostics: list[str] = []
        schedule_at = loop.call_at
        submit = loop.run_in_executor
        shield = asyncio.shield

        def observe_waiter(result: asyncio.Future[bool]) -> asyncio.Future[bool]:
            waiters.put_nowait(result)
            return shield(result)

        def control_deadline(
            deadline: float, callback: Callable[..., None], *args: object, context: Context | None = None,
        ) -> asyncio.TimerHandle:
            handle = schedule_at(deadline, callback, *args, context=context)
            if args == (False,):
                timers.append((handle, lambda: callback(*args)))
            return handle

        def track_worker(
            executor: Executor | None, action: Callable[..., None], *args: object,
        ) -> asyncio.Future[None]:
            future = submit(executor, action, *args)
            if action == check._read_volume:
                workers.append(weakref.ref(future))
                future.add_done_callback(lambda _future: loop.call_soon(completed.set))
            return future

        monkeypatch.setattr(readiness, "shield", observe_waiter)
        monkeypatch.setattr(loop, "call_at", control_deadline)
        monkeypatch.setattr(loop, "run_in_executor", track_worker)
        loop.set_exception_handler(lambda _loop, details: diagnostics.append(str(details["message"])))

        async with app.router.lifespan_context(app), client_for(app) as client, asyncio.TaskGroup() as requests:
            try:
                abandoned = requests.create_task(client.get(READY))
                await held.started.wait()
                active = await waiters.get()
                first = requests.create_task(client.get(READY))
                second = requests.create_task(client.get(READY))
                peers = [await waiters.get(), await waiters.get()]
                assert len(workers) == 1, "Concurrent requests submitted multiple SQLite probes"
                assert all(peer is active for peer in peers)
                abandoned.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await abandoned
                assert not active.done()
                assert len(timers) == len(workers) == held.calls == 1

                handle, expire = timers[0]
                handle.cancel()
                expire()
                try:
                    async with asyncio.timeout(10):
                        expect(await first, 503)
                        expect(await second, 503)
                except TimeoutError:
                    pytest.fail("The deadline did not return HTTP 503 while the worker was held")
                expect(await client.get(READY), 503)
                assert held.calls == 1 and not completed.is_set()

                held.release.set()
                await completed.wait()
                gc.collect()
                assert workers[0]() is None, "The completed probe worker future is still retained"
                expect(await client.get(READY), 200)
                assert held.calls == len(workers) == 2
                assert not any("exception was never retrieved" in message for message in diagnostics), diagnostics
                assert "exception was never retrieved" not in caplog.text
            finally:
                held.release.set()

    run_case(exercise())


@pytest.mark.parametrize("exit_kind", ["return", "cancel", "raise"])
def test_readiness_scheduler_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_kind: str,
) -> None:
    app = make_app(tmp_path / "inventory.db", schedule=True)

    async def exercise() -> None:
        scheduler: asyncio.Future[asyncio.Task[None]] = asyncio.get_running_loop().create_future()
        leave = asyncio.Event()
        response: httpx.Response | None = None

        async def controlled_run(_refresh: Refresh) -> None:
            task = asyncio.current_task()
            assert task is not None
            scheduler.set_result(task)
            await leave.wait()
            if exit_kind == "raise":
                raise RuntimeError("Synthetic scheduler failure")

        monkeypatch.setattr(Refresh, "run", controlled_run)
        monkeypatch.setattr(readiness, "PROBE_TIMEOUT", 60.0)

        async def lifecycle() -> None:
            nonlocal response
            async with app.router.lifespan_context(app), client_for(app) as client:
                task = await scheduler
                expect(await client.get(READY), 200)
                held = HeldProbe(monkeypatch)
                finished = asyncio.Event()
                task.add_done_callback(lambda _: finished.set())
                async with asyncio.TaskGroup() as requests:
                    pending = requests.create_task(client.get(READY))
                    try:
                        await held.started.wait()
                        if exit_kind == "cancel":
                            task.cancel()
                        else:
                            leave.set()
                        await finished.wait()
                        assert task.done()
                        held.release.set()
                        response = await pending
                    finally:
                        held.release.set()
                assert held.calls == 1
                expect(await client.get(READY), 503)

        if exit_kind == "raise":
            with pytest.raises(RuntimeError, match="Synthetic scheduler failure"):
                await lifecycle()
        else:
            await lifecycle()
        assert response is not None
        expect(response, 503)

    run_case(exercise())


def test_readiness_while_reader_is_pending(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)

    async def exercise() -> None:
        entered = asyncio.Event()
        release = asyncio.Event()
        pending: set[str] = set()

        async def transport(source: Source) -> Reply:
            pending.add(source.id)
            entered.set()
            try:
                await release.wait()
                return await packaged_transport(source)
            finally:
                pending.remove(source.id)

        monkeypatch.setattr(readiness, "PROBE_TIMEOUT", 0.75)
        app = create_app(
            database=database, fixture="dual", origin=ORIGIN, transport=transport,
            announce=lambda _line: None,
        )
        async with app.router.lifespan_context(app), client_for(app) as client:
            try:
                await entered.wait()
                expect(await client.get(READY), 200)
                assert pending and not release.is_set()
            finally:
                release.set()

    run_case(exercise())
