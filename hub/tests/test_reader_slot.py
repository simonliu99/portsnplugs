"""Exercise shared live reader admission through the app, scheduler and authenticated editor routes."""

import asyncio
import json
import socket
import sqlite3
from collections import Counter
from collections.abc import AsyncIterator, Callable, Coroutine, Iterator
from concurrent.futures import Executor, ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import timedelta
from functools import wraps
from pathlib import Path
from threading import Event
from typing import Any

import anyio
import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient, Response

from hub import app as application
from hub.api import readers as api
from hub.audit import write as audit_write
from hub.db import data_volume_lock, transaction
from hub.readers import claims as admission
from hub.readers import nut, redfish, store
from hub.readers.claims import SourceClaims
from hub.readers.device import Found, Reader, ReaderFailure, Target, failure_code
from hub.readers.fixture import BmcSample, UpsSample
from hub.readers.refresh import Refresh, Scheduled
from hub.readiness import Readiness
from hub.tests.bmc import IDENTITY
from hub.tests.readers import READERS, allow_any, dump, observation, query, reader_site
from hub.tests.support import ORIGIN, Account, TestClock, provision

DEVICE_TIMEOUT = 10
HANG_GUARD = 120
PORT = 3493
FINGERPRINT = "a" * 64


def bounded[**P](fn: Callable[P, Coroutine[Any, Any, None]]) -> Callable[P, None]:
    @wraps(fn)
    def run(*args: P.args, **kwargs: P.kwargs) -> None:
        async def case() -> None:
            async with asyncio.timeout(HANG_GUARD):
                await fn(*args, **kwargs)

        asyncio.run(case())

    return run


@dataclass
class Gate:
    entered: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)

    async def hold(self) -> None:
        self.entered.set()
        await self.release.wait()


@dataclass
class WorkerGate:
    entered: asyncio.Event = field(default_factory=asyncio.Event)
    release: Event = field(default_factory=Event)

    def hold(self, loop: asyncio.AbstractEventLoop) -> None:
        loop.call_soon_threadsafe(self.entered.set)
        assert self.release.wait(HANG_GUARD), "The test did not release the transaction worker"


@dataclass(frozen=True)
class Source:
    id: str
    asset_id: str
    identity: str


class Devices:
    def __init__(self) -> None:
        self.calls: Counter[str] = Counter()
        self.hooks: dict[str, Callable[[], Coroutine[Any, Any, None]]] = {}
        self.tasks: dict[str, asyncio.Task[Any] | None] = {}
        self.deadlines: dict[str, float | None] = {}

    async def read(self, target: Target, required: str | None) -> Found:
        assert isinstance(target.options, nut.NutOptions)
        serial = target.options.ups_name
        self.calls[serial] += 1
        self.tasks[serial] = asyncio.current_task()
        self.deadlines[serial] = target.deadline
        hook = self.hooks.pop(serial, None)
        if hook is not None:
            await hook()
        if required is not None and serial != required:
            raise ReaderFailure("identity_mismatch")
        sample = UpsSample(kind="ups", charge_percent=float(60 + self.calls[serial]))
        return Found((serial,), f"Synthetic {serial}", sample)


async def sign_in(client: AsyncClient, account: Account) -> dict[str, str]:
    bootstrap = await client.get("/auth/bootstrap")
    assert bootstrap.status_code == 200, bootstrap.text
    response = await client.post(
        "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": bootstrap.json()["csrf_token"]},
        json={"username": account.username, "password": account.password},
    )
    assert response.status_code == 200, response.text
    return {"Origin": ORIGIN, "X-CSRF-Token": response.json()["csrf_token"]}


@dataclass
class Case:
    app: FastAPI
    database: Path
    client: AsyncClient
    headers: dict[str, str]
    refresh: Refresh
    clock: TestClock

    @property
    def claims(self) -> SourceClaims:
        claims = self.app.state._source_claims
        assert isinstance(claims, SourceClaims)
        return claims

    async def add(self, key: str, *, asset_id: str | None = None, bmc: bool = False) -> Source:
        draft: dict[str, Any] = {"asset_id": asset_id} if asset_id else {"name": f"Synthetic {key}"}
        draft.update(
            adapter="bmc" if bmc else "nut", host="127.0.0.1", port=443 if bmc else PORT,
            interval_seconds=30, timeout_seconds=DEVICE_TIMEOUT, freshness_seconds=120,
        )
        if bmc:
            draft.update(options={"protocol": "redfish", "redfish_sha256": FINGERPRINT})
            draft["credential"] = {"redfish": {"username": "synthetic", "password": "synthetic"}}
        else:
            draft["options"] = {"ups_name": key}
        response = await self.client.post(READERS, headers=self.headers, json=draft)
        assert response.status_code == 201, response.text
        return Source(response.json()["id"], response.json()["asset_id"], IDENTITY if bmc else key)

    async def action(self, source: Source, action: str = "discover") -> Response:
        if action == "enable":
            return await self.client.post(
                f"{READERS}/{source.id}/enable", headers={**self.headers, "If-Match": '"reader-1"'},
                json={"identity": source.identity},
            )
        return await self.client.post(f"{READERS}/{source.id}/{action}", headers=self.headers)

    async def enable(self, source: Source) -> None:
        response = await self.action(source, "enable")
        assert response.status_code == 200, response.text

    async def disable(self, source: Source) -> None:
        response = await self.action(source, "disable")
        assert response.status_code == 200, response.text

    def item(self, source: Source) -> Scheduled:
        item, = [item for item in self.refresh.plan.sources() if item.id == source.id]
        return item

    def observations(self, source: Source) -> list[tuple[object, ...]]:
        return [
            tuple(row) for row in query(
                self.database, "SELECT * FROM observations WHERE source_id = ? ORDER BY generation", source.id,
            )
        ]

    def assert_sample(self, source: Source, charge: float) -> None:
        row = observation(self.database, source.id)
        assert row is not None and row["failure"] is None
        sample = json.loads(row["sample_json"])
        assert sample["provenance"] == f"Synthetic {source.identity}"
        assert sample["sample"]["charge_percent"] == charge

    async def tick(self) -> None:
        self.refresh.tick()
        await self.refresh.drain()


@asynccontextmanager
async def live_case(
    directory: Path, read: Reader, *, bmc: Reader | None = None,
    schedule: bool = False, lock: bool = False,
) -> AsyncIterator[Case]:
    database, site = reader_site(directory)
    account, clock = provision(database, "editor"), TestClock()
    readers = {**store.READERS, "nut": read}
    if bmc is not None:
        readers["bmc"] = bmc
    app = application.create_app(
        database=database, site=site, origin=ORIGIN, clock=clock, schedule=schedule,
        egress=allow_any, readers=readers,
    )
    instances: list[Refresh] = []

    def capture(*args: Any, **kwargs: Any) -> Refresh:
        refresh = Refresh(*args, **kwargs)
        instances.append(refresh)
        return refresh

    with pytest.MonkeyPatch.context() as capture_app, (
        data_volume_lock(directory) if lock else nullcontext()
    ):
        capture_app.setattr(application, "Refresh", capture)
        async with app.router.lifespan_context(app):
            capture_app.undo()
            refresh, = instances
            async with AsyncClient(transport=ASGITransport(app), base_url=ORIGIN) as client:
                yield Case(app, database, client, await sign_in(client, account), refresh, clock)


def conflict(response: Response) -> None:
    assert (response.status_code, response.json()) == (409, {"detail": "read_in_flight"}), response.text


@dataclass(frozen=True)
class Submission:
    probe: store.Probe
    future: asyncio.Future[Any]


class Writes:
    def __init__(self, patch: pytest.MonkeyPatch) -> None:
        self.loop = asyncio.get_running_loop()
        self.submissions: asyncio.Queue[Submission] = asyncio.Queue()
        self.entries: list[store.Probe] = []
        self.before: dict[str, WorkerGate] = {}
        self.after: dict[str, WorkerGate] = {}
        submit = self.loop.run_in_executor

        def record(executor: Executor | None, fn: Callable[..., Any], *args: Any) -> asyncio.Future[Any]:
            if len(args) != 3 or not isinstance(args[1], store.Probe):
                return submit(executor, fn, *args)
            probe = args[1]
            before = self.before.pop(probe.source_id, None)
            after = self.after.pop(probe.source_id, None)

            def work() -> Any:
                self.entries.append(probe)
                if before is not None:
                    before.hold(self.loop)
                result = fn(*args)
                if after is not None:
                    after.hold(self.loop)
                return result

            future = submit(executor, work)
            self.submissions.put_nowait(Submission(probe, future))
            return future

        patch.setattr(self.loop, "run_in_executor", record)


def device_timers(patch: pytest.MonkeyPatch) -> dict[asyncio.Task[Any] | None, list[asyncio.Timeout]]:
    timers: dict[asyncio.Task[Any] | None, list[asyncio.Timeout]] = {}
    timeout = asyncio.timeout

    def record(delay: float | None) -> asyncio.Timeout:
        budget = timeout(delay)
        if delay == DEVICE_TIMEOUT:
            timers.setdefault(asyncio.current_task(), []).append(budget)
        return budget

    patch.setattr(asyncio, "timeout", record)
    return timers


def expire(timers: list[asyncio.Timeout]) -> None:
    assert len(timers) == 1 and timers[0].when() is not None, "The device deadline was not armed"
    timers[0].reschedule(asyncio.get_running_loop().time())


@pytest.mark.parametrize("action", ["discover", "enable"])
@bounded
async def test_poll_blocks_commissioning_across_generation(tmp_path: Path, action: str) -> None:
    devices, poll = Devices(), Gate()
    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("a"), await case.add("b")
        await case.enable(primary)
        await case.tick()
        item = case.item(primary)
        prior = case.observations(primary)
        assert len(prior) == 1
        await case.enable(other)
        devices.hooks["a"] = poll.hold
        case.clock.advance(30)
        case.refresh.tick()
        try:
            await poll.entered.wait()
            await case.disable(primary)
            generation, = query(case.database, "SELECT generation FROM source_bindings WHERE id = ?", primary.id)
            assert item.generation is not None and generation[0] == item.generation + 1
            conflict(await case.action(primary, action))
            assert devices.calls["a"] == 3
            await case.refresh.pending[other.id]
            assert devices.calls["b"] == 2
            case.assert_sample(other, 62)
        finally:
            poll.release.set()
            await case.refresh.drain()
        assert observation(case.database, primary.id) is None
        assert case.observations(primary) == prior
        response = await case.action(primary, action)
        assert response.status_code == 200, response.text
        assert devices.calls["a"] == 4


@pytest.mark.parametrize("direct", [False, True], ids=["tick", "stale-item-after-enable-commit"])
@bounded
async def test_enable_holds_poll_until_commit_worker_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direct: bool,
) -> None:
    devices, reader, commit = Devices(), Gate(), WorkerGate()
    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("a"), await case.add("b")
        await case.enable(primary)
        await case.tick()
        item = case.item(primary)
        prior_due = case.refresh.due[item.due_key]
        prior_rows = case.observations(primary)
        assert len(prior_rows) == 1
        case.clock.advance(30)
        await case.disable(primary)
        await case.enable(other)
        writes = Writes(monkeypatch)
        writes.after[primary.id] = commit
        devices.hooks["a"] = reader.hold
        enable = asyncio.create_task(case.action(primary, "enable"))
        try:
            await reader.entered.wait()
            assert primary.id not in {item.id for item in case.refresh.plan.sources()}
            reader.release.set()
            await commit.entered.wait()
            new = case.item(primary)
            assert item.generation is not None and new.generation == item.generation + 2
            assert not enable.done()
            if direct:
                await case.refresh.read_source(item)
                assert devices.calls["a"] == 3, "The direct stale item made a device call during Enable"
                assert case.refresh.due[item.due_key] == prior_due
            await case.tick()
            await case.tick()
            assert devices.calls["a"] == 3, "A scheduled read overlapped the Enable worker"
            assert new.due_key not in case.refresh.due
            assert observation(case.database, primary.id) is None
            assert case.observations(primary) == prior_rows
            assert devices.calls["b"] == 2
            case.assert_sample(other, 62)
        finally:
            reader.release.set()
            commit.release.set()
            result = await enable
        assert result.status_code == 200, result.text
        await case.tick()
        assert devices.calls["a"] == 4
        current = observation(case.database, primary.id)
        assert current is not None and current["generation"] == new.generation
        case.assert_sample(primary, 64)
        assert new.due_key in case.refresh.due


@bounded
async def test_stale_scheduled_entry_defers_without_side_effects(tmp_path: Path) -> None:
    devices, editor = Devices(), Gate()
    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("a"), await case.add("b")
        await case.enable(primary)
        await case.enable(other)
        stale = case.item(primary)
        assert [(row["host"], row["port"]) for row in query(
            case.database, "SELECT host, port FROM reader_sources ORDER BY id",
        )] == [("127.0.0.1", PORT)] * 2
        await case.disable(primary)
        devices.hooks["a"] = editor.hold
        discover = asyncio.create_task(case.action(primary))
        try:
            await editor.entered.wait()
            before = dict(case.refresh.due), case.observations(primary), devices.calls["a"]
            await case.refresh.read_source(stale)
            assert (case.refresh.due, case.observations(primary), devices.calls["a"]) == before
            await case.tick()
            assert devices.calls["b"] == 2 and observation(case.database, other.id) is not None
        finally:
            editor.release.set()
            result = await discover
        assert result.status_code == 200, result.text
        await case.enable(primary)
        await case.tick()
        assert devices.calls["a"] == 4 and observation(case.database, primary.id) is not None


@bounded
async def test_preview_admission_and_polling_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    devices, poll = Devices(), Gate()
    polls = previews = 0

    async def bmc_read(target: Target, identity: str | None) -> Found:
        nonlocal polls
        assert identity == IDENTITY and target.port == 443
        polls += 1
        if polls == 2:
            await poll.hold()
        return Found((IDENTITY,), "Synthetic BMC", BmcSample(kind="bmc", power="on", health=None))

    async def preview(target: Target, *, connect_seconds: float | None = None) -> Found:
        nonlocal previews
        assert target.port == 443 and connect_seconds is None
        previews += 1
        return Found((), "Synthetic preview", presented_certificate_sha256=FINGERPRINT)

    monkeypatch.setattr(redfish, "preview", preview)
    async with live_case(tmp_path, devices.read, bmc=bmc_read) as case:
        primary = await case.add("node", bmc=True)
        await case.enable(primary)
        case.refresh.tick()
        try:
            await poll.entered.wait()
            await case.disable(primary)
            cleared = await case.client.patch(
                f"{READERS}/{primary.id}", headers={**case.headers, "If-Match": '"reader-1"'},
                json={"options": {"protocol": "redfish", "redfish_sha256": None}},
            )
            assert cleared.status_code == 200, cleared.text
            conflict(await case.action(primary))
            assert previews == 0 and polls == 2
        finally:
            poll.release.set()
            await case.refresh.drain()
        result = await case.action(primary)
        assert result.status_code == 200 and previews == 1, result.text
        assert result.json()["presented_certificate_sha256"] == FINGERPRINT
        assert result.json()["revision"] == 2


@bounded
async def test_preview_editor_conflict_without_scheduler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    devices, preview_gate = Devices(), Gate()
    previews = 0

    async def preview(target: Target) -> Found:
        nonlocal previews
        assert target.port == 443
        previews += 1
        if previews == 1:
            await preview_gate.hold()
        return Found((), "Synthetic preview", presented_certificate_sha256=FINGERPRINT)

    monkeypatch.setattr(redfish, "preview", preview)
    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("node", bmc=True), await case.add("other")
        cleared = await case.client.patch(
            f"{READERS}/{primary.id}", headers={**case.headers, "If-Match": '"reader-1"'},
            json={"options": {"protocol": "redfish", "redfish_sha256": None}},
        )
        assert cleared.status_code == 200, cleared.text
        holder = asyncio.create_task(case.action(primary))
        try:
            await preview_gate.entered.wait()
            conflict(await case.action(primary))
            assert previews == 1
            assert (await case.action(other)).status_code == 200 and devices.calls["other"] == 1
        finally:
            preview_gate.release.set()
            result = await holder
        assert result.status_code == 200, result.text
        assert (await case.action(primary)).status_code == 200 and previews == 2


@bounded
async def test_source_claims_are_app_local(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, second, gate = Devices(), Devices(), Gate()
    async with (
        live_case(tmp_path / "first", first.read, schedule=True) as left,
        live_case(tmp_path / "second", second.read) as right,
    ):
        with monkeypatch.context() as fixed_id:
            fixed_id.setattr(store, "token_hex", lambda size: "f" * (size * 2))
            a, b = await left.add("a"), await right.add("b")
        assert a.id == b.id
        first.hooks["a"] = gate.hold
        discover = asyncio.create_task(left.action(a))
        try:
            await gate.entered.wait()
            result = await right.action(b)
            assert (result.status_code, second.calls["b"]) == (200, 1), result.text
            assert not discover.done()
        finally:
            gate.release.set()
            result = await discover
        assert result.status_code == 200, result.text


@pytest.mark.parametrize(
    ("owner", "outcome"),
    [("poll", "timeout"), ("discover", "timeout"), ("enable", "timeout"),
     ("discover", "cancel"), ("discover", "failure"), ("enable", "success")],
)
@bounded
async def test_reader_cleanup_owns_claim_until_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner: str, outcome: str,
) -> None:
    devices, reading, cleanup = Devices(), Gate(), Gate()
    mapped: list[str] = []
    def map_failure(error: BaseException) -> str:
        code = failure_code(error)
        mapped.append(code)
        return code

    async def hold_read() -> None:
        try:
            await reading.hold()
            if outcome == "failure":
                raise ReaderFailure("unavailable")
        finally:
            with anyio.CancelScope(shield=True):
                await cleanup.hold()

    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("a"), await case.add("b")
        if owner == "poll":
            await case.enable(primary)
        await case.enable(other)
        before = devices.calls["a"]
        devices.hooks["a"] = hold_read
        timers = device_timers(monkeypatch)
        monkeypatch.setattr("hub.readers.refresh.failure_code", map_failure)
        holder: asyncio.Task[None] | asyncio.Task[Response]
        result: Response | None = None
        detached: asyncio.Task[Any] | None = None
        if owner == "poll":
            case.refresh.tick()
            holder = case.refresh.pending[primary.id]
        else:
            holder = asyncio.create_task(case.action(primary, owner))
        try:
            await reading.entered.wait()
            detached = devices.tasks["a"]
            if owner == "poll":
                await case.disable(primary)
            if outcome == "timeout":
                expire([
                    timer for group in timers.values() for timer in group
                    if timer.when() == devices.deadlines["a"]
                ])
            elif outcome == "cancel":
                holder.cancel()
            else:
                reading.release.set()
            await cleanup.entered.wait()
            conflict(await case.action(primary))
            assert devices.calls["a"] == before + 1 and not holder.done()
            if owner == "poll":
                await case.refresh.pending[other.id]
            else:
                case.refresh.tick()
                await case.refresh.pending[other.id]
            assert devices.calls["b"] == 2 and observation(case.database, other.id) is not None
        finally:
            reading.release.set()
            cleanup.release.set()
            if outcome == "cancel":
                with pytest.raises(asyncio.CancelledError):
                    await holder
            else:
                result = await holder
            if detached is not None and detached is not holder:
                await asyncio.gather(detached, return_exceptions=True)
        if owner == "poll":
            assert mapped == ["timeout"] and not case.observations(primary)
        elif outcome == "timeout":
            assert isinstance(result, Response)
            assert (result.status_code, result.json()) == (502, {"detail": "timeout"})
        elif outcome == "failure":
            assert isinstance(result, Response)
            assert (result.status_code, result.json()) == (502, {"detail": "unavailable"})
        elif outcome == "success":
            assert isinstance(result, Response) and result.status_code == 200
            await case.disable(primary)
        assert (await case.action(primary)).status_code == 200
        assert devices.calls["a"] == before + 2


@bounded
async def test_eligible_poll_timeout_keeps_sample_and_backs_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    devices, poll = Devices(), Gate()
    async with live_case(tmp_path, devices.read) as case:
        source = await case.add("a")
        await case.enable(source)
        await case.tick()
        prior = observation(case.database, source.id)
        assert prior is not None
        case.clock.advance(30)
        devices.hooks["a"] = poll.hold
        timers = device_timers(monkeypatch)
        case.refresh.tick()
        try:
            await poll.entered.wait()
            expire(timers.get(devices.tasks["a"], []))
            await case.refresh.drain()
        finally:
            poll.release.set()
        current = observation(case.database, source.id)
        assert current is not None and current["failure"] == "timeout" and current["consecutive_failures"] == 1
        assert (current["sample_json"], current["collected_at"]) == (prior["sample_json"], prior["collected_at"])
        assert case.refresh.due[case.item(source).due_key] == case.clock() + timedelta(seconds=60)
        case.clock.advance(60)
        await case.tick()
        retried = observation(case.database, source.id)
        assert retried is not None and retried["failure"] is None and devices.calls["a"] == 4


@pytest.mark.parametrize("before_start", [True, False], ids=["before-start", "in-reader"])
@bounded
async def test_canceled_poll_is_reaped_and_retried(tmp_path: Path, before_start: bool) -> None:
    devices, poll = Devices(), Gate()
    async with live_case(tmp_path, devices.read) as case:
        source = await case.add("a")
        await case.enable(source)
        if not before_start:
            devices.hooks["a"] = poll.hold
        case.refresh.tick()
        task = case.refresh.pending[source.id]
        try:
            if not before_start:
                await poll.entered.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            poll.release.set()
        assert devices.calls["a"] == (1 if before_start else 2)
        assert observation(case.database, source.id) is None
        case.clock.advance(30)
        await case.tick()
        assert observation(case.database, source.id) is not None
        assert devices.calls["a"] == (2 if before_start else 3)


async def wait_first(a: asyncio.Future[Any], event: asyncio.Event) -> bool:
    waiter = asyncio.create_task(event.wait())
    try:
        done, _ = await asyncio.wait((a, waiter), return_when=asyncio.FIRST_COMPLETED)
        return waiter in done and a not in done
    finally:
        waiter.cancel()
        await asyncio.gather(waiter, return_exceptions=True)


@bounded
async def test_scheduler_shutdown_joins_reader_cleanup(tmp_path: Path) -> None:
    devices, reading, cleanup = Devices(), Gate(), Gate()
    started: asyncio.Queue[tuple[Case, Source]] = asyncio.Queue()
    stop = asyncio.Event()

    async def hold_read() -> None:
        try:
            await reading.hold()
        finally:
            await cleanup.hold()

    async def serve() -> None:
        async with live_case(tmp_path, devices.read, schedule=True) as case:
            source = await case.add("a")
            await case.enable(source)
            devices.hooks["a"] = hold_read
            case.refresh.tick()
            started.put_nowait((case, source))
            await stop.wait()

    serving = asyncio.create_task(serve())
    case, source = await started.get()
    try:
        await reading.entered.wait()
        stop.set()
        assert await wait_first(serving, cleanup.entered), "The scheduler exited before reader cleanup"
        assert not serving.done() and not case.refresh.pending[source.id].done()
    finally:
        reading.release.set()
        cleanup.release.set()
        stop.set()
        await serving
    assert case.refresh.pending[source.id].cancelled()
    assert not case.observations(source)
    case.clock.advance(30)
    await case.tick()
    assert devices.calls["a"] == 3 and observation(case.database, source.id) is not None


@pytest.mark.parametrize("rollback", [False, True], ids=["success", "rollback"])
@bounded
async def test_cancel_enable_while_commit_worker_is_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rollback: bool,
) -> None:
    devices, before, after = Devices(), WorkerGate(), WorkerGate()
    async with live_case(tmp_path, devices.read) as case:
        primary, other = await case.add("a"), await case.add("b")
        await case.enable(other)
        writes = Writes(monkeypatch)
        writes.before[primary.id] = before
        if not rollback:
            writes.after[primary.id] = after
        saved = dump(case.database)
        original_append = audit_write.append
        if rollback:
            def fail_once(*args: Any, **kwargs: Any) -> Any:
                monkeypatch.setattr(audit_write, "append", original_append)
                raise sqlite3.OperationalError("Synthetic commissioning audit failure")

            monkeypatch.setattr(audit_write, "append", fail_once)

        editor = asyncio.create_task(case.action(primary, "enable"))
        released = asyncio.Event()
        submitted: Submission | None = None
        try:
            submitted = await writes.submissions.get()
            submitted.future.add_done_callback(lambda _: released.set())
            await before.entered.wait()
            editor.cancel()
            with pytest.raises(asyncio.CancelledError):
                await editor
            conflict(await case.action(primary))
            assert devices.calls["a"] == 1 and not submitted.future.done()
            await case.tick()
            assert observation(case.database, other.id) is not None and devices.calls["b"] == 2
            before.release.set()
            if not rollback:
                await after.entered.wait()
                item = case.item(primary)
                await case.tick()
                assert devices.calls["a"] == 1 and item.due_key not in case.refresh.due
                assert observation(case.database, primary.id) is None
        finally:
            before.release.set()
            after.release.set()
            await asyncio.gather(editor, return_exceptions=True)
            if submitted is not None:
                await released.wait()

        assert submitted is not None
        if rollback:
            error = submitted.future.exception()
            assert isinstance(error, HTTPException) and error.status_code == 503
            after_failure = dump(case.database)
            for table in ("source_bindings", "components", "audit_events", "reader_sources"):
                assert after_failure[table] == saved[table]
            await case.enable(primary)
        else:
            assert submitted.future.exception() is None
        await case.tick()
        assert observation(case.database, primary.id) is not None
        assert devices.calls["a"] == (3 if rollback else 2)


@pytest.mark.parametrize("invalidate", ["patch", "logout"])
@bounded
async def test_claim_preserves_commissioning_and_stale_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalidate: str,
) -> None:
    devices, gate, late, timeout = Devices(), Gate(), Gate(), Gate()
    async with live_case(tmp_path, devices.read) as case:
        source = await case.add("a")
        discover_path = f"{READERS}/{source.id}/discover"
        enable_path = f"{READERS}/{source.id}/enable"
        devices.hooks["a"] = gate.hold
        editor = asyncio.create_task(case.action(source))
        try:
            await gate.entered.wait()
            async with AsyncClient(transport=ASGITransport(case.app), base_url=ORIGIN) as visitor:
                missing = await visitor.post(discover_path, headers={"Origin": ORIGIN})
                viewer_headers = await sign_in(visitor, provision(case.database))
                viewer = await visitor.post(discover_path, headers=viewer_headers)
            csrf = await case.client.post(discover_path, headers={"Origin": ORIGIN})
            assert missing.status_code == 401, missing.text
            assert (viewer.status_code, viewer.json()) == (403, {"detail": "Editor access required"})
            assert (csrf.status_code, csrf.json()) == (403, {"detail": "Invalid CSRF token"})
            assert devices.calls["a"] == 1
        finally:
            gate.release.set()
            assert (await editor).status_code == 200

        stale = await case.client.post(
            enable_path, headers={**case.headers, "If-Match": '"reader-2"'}, json={"identity": "a"},
        )
        assert (stale.status_code, stale.json()) == (412, {"detail": "Reader source changed"})
        confirm = await case.client.post(enable_path, headers={**case.headers, "If-Match": '"reader-1"'})
        assert (confirm.status_code, confirm.json()) == (409, {"detail": "identity_unconfirmed"})
        assert devices.calls["a"] == 1
        mismatch = await case.client.post(
            enable_path, headers={**case.headers, "If-Match": '"reader-1"'}, json={"identity": "wrong"},
        )
        assert (mismatch.status_code, mismatch.json()) == (409, {"detail": "identity_mismatch"})
        assert devices.calls["a"] == 2

        with monkeypatch.context() as capture:
            timers = device_timers(capture)
            devices.hooks["a"] = timeout.hold
            reader = asyncio.create_task(case.action(source))
            try:
                await timeout.entered.wait()
                expire(timers.get(devices.tasks["a"], []))
                result = await reader
                assert (result.status_code, result.json()) == (502, {"detail": "timeout"})
            finally:
                timeout.release.set()
                await asyncio.gather(reader, return_exceptions=True)

        devices.hooks["a"] = late.hold
        enable = asyncio.create_task(case.action(source, "enable"))
        try:
            await late.entered.wait()
            if invalidate == "patch":
                response = await case.client.patch(
                    f"{READERS}/{source.id}", headers={**case.headers, "If-Match": '"reader-1"'},
                    json={"interval_seconds": 40},
                )
                assert response.status_code == 200, response.text
                expected = 412
            else:
                response = await case.client.post("/auth/logout", headers=case.headers)
                assert response.status_code == 204, response.text
                expected = 401
            saved = dump(case.database)
        finally:
            late.release.set()
            result = await enable
        assert result.status_code == expected, result.text
        assert devices.calls["a"] == 4
        assert dump(case.database) == saved and not saved["source_bindings"]


@pytest.mark.parametrize("mode", ["timeout", "cancel"])
@bounded
async def test_nut_close_is_terminal_before_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    loop = asyncio.get_running_loop()
    entered, disconnected = asyncio.Event(), asyncio.Event()
    open_connection = asyncio.open_connection
    timers = device_timers(monkeypatch)
    calls: Counter[int] = Counter()
    opened: list[tuple[socket.socket, asyncio.StreamWriter]] = []
    adapter_task: asyncio.Task[Any] | None = None
    aborted = False
    retry_saw_terminal_close = False

    async def connect(host: str, port: int, *, flags: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        nonlocal adapter_task, retry_saw_terminal_close
        assert host == "127.0.0.1" and flags == socket.AI_NUMERICHOST
        calls[port] += 1
        if port == PORT and calls[PORT] == 2:
            retry_saw_terminal_close = aborted and first_writer.transport.get_write_buffer_size() == 0
        if port == PORT and calls[PORT] == 1:
            adapter_task = asyncio.current_task()
            return first_reader, first_writer

        local, peer = socket.socketpair()
        peer.setblocking(False)
        reader, writer = await open_connection(sock=local)
        opened.append((peer, writer))
        name = "a" if port == PORT else "b"
        reader.feed_data(
            f'BEGIN LIST VAR {name}\nVAR {name} ups.serial "{name}"\nEND LIST VAR {name}\n'.encode()
        )
        return reader, writer

    first_local, first_peer = socket.socketpair()
    with closing(first_local), closing(first_peer):
        first_local.setblocking(False)
        first_local.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        for _ in range(100):
            try:
                first_local.send(b"x" * 4096)
            except BlockingIOError:
                break
        else:
            raise AssertionError("Socketpair did not exhibit backpressure")
        first_reader, first_writer = await open_connection(sock=first_local)
        first_reader.feed_data(b'BEGIN LIST VAR a\nVAR a ups.serial "a"\nEND LIST VAR a\n')
        wait_closed = first_writer.wait_closed
        transport = first_writer.transport
        abort = transport.abort
        protocol = transport.get_protocol()
        connection_lost = protocol.connection_lost

        async def record_close() -> None:
            entered.set()
            await wait_closed()

        def record_abort() -> None:
            nonlocal aborted
            abort()
            aborted = True

        def record_disconnect(error: Exception | None) -> None:
            connection_lost(error)
            disconnected.set()

        monkeypatch.setattr(first_writer, "wait_closed", record_close)
        monkeypatch.setattr(transport, "abort", record_abort)
        monkeypatch.setattr(protocol, "connection_lost", record_disconnect)
        monkeypatch.setattr(asyncio, "open_connection", connect)
        try:
            async with live_case(tmp_path, nut.read) as case:
                primary, other = await case.add("a"), await case.add("b")
                patch = await case.client.patch(
                    f"{READERS}/{other.id}", headers={**case.headers, "If-Match": '"reader-1"'},
                    json={"port": PORT + 1},
                )
                assert patch.status_code == 200, patch.text
                holder = asyncio.create_task(case.action(primary))
                try:
                    await entered.wait()
                    assert first_writer.is_closing() and first_local.fileno() >= 0
                    assert transport.get_write_buffer_size() > 0 and not aborted
                    response = await case.action(other)
                    assert response.status_code == 200 and response.json()["identities"] == ["b"], response.text
                    if mode == "timeout":
                        expire(timers.get(adapter_task, []))
                        response = await holder
                        assert (response.status_code, response.json()) == (502, {"detail": "timeout"})
                    else:
                        holder.cancel()
                        with pytest.raises(asyncio.CancelledError):
                            await holder
                    response = await case.action(primary)
                    assert retry_saw_terminal_close, "The retry entered before terminal abort discarded NUT output"
                    assert response.status_code == 200 and response.json()["identities"] == ["a"], response.text
                    assert calls == {PORT: 2, PORT + 1: 1}
                    await disconnected.wait()
                    assert first_local.fileno() == -1
                    for (peer, writer), name in zip(opened, ("b", "a"), strict=True):
                        commands = bytearray()
                        while data := await loop.sock_recv(peer, 256):
                            commands.extend(data)
                        assert commands == f"LIST VAR {name}\nLOGOUT\n".encode()
                        assert writer.is_closing()
                finally:
                    transport.abort()
                    holder.cancel()
                    await asyncio.gather(holder, return_exceptions=True)
        finally:
            transport.abort()
            await disconnected.wait()
            for peer, writer in opened:
                writer.transport.abort()
                peer.close()


@bounded
async def test_enable_worker_does_not_block_readiness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    devices, commit = Devices(), WorkerGate()
    probed = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
    read_volume = Readiness._read_volume

    @contextmanager
    def hold_write(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
        with transaction(conn, write=write):
            if write:
                assert conn.in_transaction and conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
                commit.hold(loop)
            yield

    def probe(readiness: Readiness) -> None:
        loop.call_soon_threadsafe(probed.set)
        read_volume(readiness)

    async with live_case(tmp_path, devices.read) as case:
        primary = await case.add("a")
        monkeypatch.setattr(api, "transaction", hold_write)
        monkeypatch.setattr(Readiness, "_read_volume", probe)
        editor = asyncio.create_task(case.action(primary, "enable"))
        try:
            await commit.entered.wait()
            assert not editor.done()
            ready = await case.client.get("/readyz")
            assert (ready.status_code, ready.json()) == (200, {"status": "ready"}), ready.text
            assert probed.is_set() and not commit.release.is_set() and not editor.done()
        finally:
            commit.release.set()
            result = await editor
        assert result.status_code == 200, result.text


@bounded
async def test_lifespan_joins_commissioning_commit_after_request_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    devices, worker_gate = Devices(), WorkerGate()
    started: asyncio.Queue[tuple[Case, Source]] = asyncio.Queue()
    stop, draining = asyncio.Event(), asyncio.Event()
    writes = Writes(monkeypatch)

    async def serve() -> None:
        async with live_case(tmp_path, devices.read, lock=True) as case:
            started.put_nowait((case, await case.add("a")))
            await stop.wait()

    serving = asyncio.create_task(serve())
    case, primary = await started.get()
    writes.before[primary.id] = worker_gate
    editor = asyncio.create_task(case.action(primary, "enable"))
    worker: asyncio.Future[Any] | None = None
    try:
        worker = (await writes.submissions.get()).future
        await worker_gate.entered.wait()
        editor.cancel()
        with pytest.raises(asyncio.CancelledError):
            await editor
        def watch_drain(drain: asyncio.Future[Any]) -> asyncio.Future[Any]:
            assert case.claims._outstanding_writes == {worker}
            assert getattr(drain, "_children") == [worker] and not worker.done()
            draining.set()
            return asyncio.shield(drain)

        monkeypatch.setattr(admission, "shield", watch_drain)
        stop.set()
        assert await wait_first(serving, draining), "The lifespan exited before joining the Enable worker"
        assert not worker.done() and not serving.done()
        with pytest.raises(ValueError, match="Restore volume is in use"), data_volume_lock(tmp_path, restore=True):
            pytest.fail("Restore acquired the volume while the Enable worker was live")
    finally:
        worker_gate.release.set()
        stop.set()
        await asyncio.gather(editor, return_exceptions=True)
        await serving
        if worker is not None:
            await worker
    assert not case.claims._outstanding_writes and not case.claims._held
    binding, = query(case.database, "SELECT object_id FROM source_bindings WHERE id = ?", primary.id)
    assert binding["object_id"] == primary.identity
    with data_volume_lock(tmp_path, restore=True):
        assert serving.done()


def one_commissioning_worker(*, max_workers: int) -> ThreadPoolExecutor:
    assert max_workers == 4
    return ThreadPoolExecutor(max_workers=1)


@bounded
async def test_failed_enable_submission_cannot_reach_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    devices, gate = Devices(), WorkerGate()
    monkeypatch.setattr(admission, "ThreadPoolExecutor", one_commissioning_worker)
    async with live_case(tmp_path, devices.read) as case:
        active, refused = await case.add("active"), await case.add("refused")
        executor = case.claims._executor
        assert executor is not None
        queue = getattr(executor, "_work_queue")
        writes = Writes(monkeypatch)
        writes.before[active.id] = gate
        write_entries = 0
        failures = 0

        @contextmanager
        def count_transactions(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
            nonlocal write_entries
            if write:
                write_entries += 1
            with transaction(conn, write=write):
                yield

        def fail_after_insertion() -> None:
            nonlocal failures
            # The only worker is held. The real executor inserts its item before calling this hook.
            assert queue.qsize() == 1
            failures += 1
            raise RuntimeError("Synthetic commissioning thread-start failure")

        monkeypatch.setattr(api, "transaction", count_transactions)
        first = asyncio.create_task(case.enable(active))
        try:
            submitted = await writes.submissions.get()
            assert submitted.probe.source_id == active.id
            await gate.entered.wait()
            assert queue.empty() and write_entries == 0
            with monkeypatch.context() as inject:
                inject.setattr(executor, "_adjust_thread_count", fail_after_insertion)
                with pytest.raises(RuntimeError, match="Synthetic commissioning thread-start failure"):
                    await case.enable(refused)
            assert failures == 1 and devices.calls["refused"] == 1
            assert case.claims._outstanding_writes == {submitted.future}
            assert case.claims._held == {active.id}
        finally:
            gate.release.set()
            await first
            # A marker on the same single worker establishes that it processed the refused item.
            await asyncio.get_running_loop().run_in_executor(executor, lambda: None)

        assert write_entries == 1, "A refused commissioning write entered its transaction"
        assert not case.claims._held and not case.claims._outstanding_writes
        assert not query(case.database, "SELECT id FROM source_bindings WHERE id = ?", refused.id)
        enable_audits = "SELECT id FROM audit_events WHERE action = 'reader_source.enable' AND subject_id = ?"
        assert not query(case.database, enable_audits, refused.id)
        await case.enable(refused)
        assert devices.calls["refused"] == 2 and write_entries == 2
        bound, = query(case.database, "SELECT object_id FROM source_bindings WHERE id = ?", refused.id)
        assert bound["object_id"] == refused.identity and len(query(case.database, enable_audits, refused.id)) == 1


@bounded
async def test_enable_write_capacity_survives_source_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    devices, gate = Devices(), WorkerGate()
    monkeypatch.setattr(admission, "ThreadPoolExecutor", one_commissioning_worker)
    async with live_case(tmp_path, devices.read) as case:
        old = await case.add("old")
        await case.enable(old)
        await case.disable(old)
        prior_generation, = query(case.database, "SELECT generation FROM source_bindings WHERE id = ?", old.id)
        assert prior_generation[0] == 2
        old_enables = "SELECT id FROM audit_events WHERE action = 'reader_source.enable' AND subject_id = ?"
        prior_events = query(case.database, old_enables, old.id)
        assert len(prior_events) == 1
        head, canceled, last = [await case.add(key) for key in ("head", "cancel", "last")]
        writes = Writes(monkeypatch)
        writes.before[head.id] = gate
        editors: list[asyncio.Task[Response]] = []
        submissions: list[Submission] = []
        try:
            for source in (head, old, canceled, last):
                editors.append(asyncio.create_task(case.action(source, "enable")))
                submitted = await writes.submissions.get()
                assert submitted.probe.source_id == source.id
                submissions.append(submitted)
            await gate.entered.wait()
            assert [probe.source_id for probe in writes.entries] == [head.id]
            assert submissions[1].probe.generation == prior_generation[0]
            editors[2].cancel()
            with pytest.raises(asyncio.CancelledError):
                await editors[2]
            accepted = {submitted.future for submitted in submissions}
            assert case.claims._outstanding_writes == accepted and not any(f.done() for f in accepted)

            deleted = await case.client.delete(f"{READERS}/{old.id}", headers=case.headers)
            assert deleted.status_code == 204, deleted.text
            replacement = await case.add("replacement", asset_id=old.asset_id)
            assert replacement.id != old.id and replacement.asset_id == old.asset_id
            saved = dump(case.database)

            replacing = asyncio.create_task(case.action(replacement, "enable"))
            editors.append(replacing)
            unexpected = asyncio.create_task(writes.submissions.get())
            try:
                done, _ = await asyncio.wait((replacing, unexpected), return_when=asyncio.FIRST_COMPLETED)
                assert unexpected not in done, "A fifth commissioning write reached the executor"
                rejected = replacing.result()
                assert (rejected.status_code, rejected.json()) == (503, {"detail": "commissioning_write_busy"})
            finally:
                unexpected.cancel()
                await asyncio.gather(unexpected, return_exceptions=True)
            assert devices.calls["replacement"] == 1
            assert [probe.source_id for probe in writes.entries] == [head.id]
            assert case.claims._outstanding_writes == accepted
            assert dump(case.database) == saved
            available = await case.action(replacement)
            assert available.status_code == 200 and devices.calls["replacement"] == 2
        finally:
            gate.release.set()
            replies = await asyncio.gather(*editors, return_exceptions=True)
            await asyncio.gather(*(submission.future for submission in submissions), return_exceptions=True)

        assert isinstance(replies[0], Response) and replies[0].status_code == 200
        assert isinstance(replies[1], Response) and replies[1].status_code == 404
        assert isinstance(replies[2], asyncio.CancelledError)
        assert isinstance(replies[3], Response) and replies[3].status_code == 200
        assert not case.claims._outstanding_writes
        assert not query(case.database, "SELECT id FROM source_bindings WHERE id IN (?, ?)", old.id, replacement.id)
        assert query(case.database, old_enables, old.id) == prior_events
        await case.enable(replacement)
        committed, = query(case.database, "SELECT id, object_id FROM source_bindings WHERE asset_id = ?", old.asset_id)
        assert tuple(committed) == (replacement.id, "replacement")
