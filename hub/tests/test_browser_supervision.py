import asyncio
import json
import os
import signal
import sys
from pathlib import Path
from typing import Callable

import pytest

from hub.tests import browser, browser_supervision as supervision
from hub.tests import test_sequence_python as sequence_controls

CASE_A = {"location": {"file": "/tests/a.spec.ts", "line": 17, "column": 2}, "titlePath": ["a", "first case"]}
CASE_B = {"location": {"file": "/tests/b.spec.ts", "line": 21, "column": 3}, "titlePath": ["b", "second case"]}
sequence = sequence_controls.sequence


def snapshot(file: Path, sequence: int, stage: str, *, active: object = None, completed: object = None) -> None:
    file.write_text(json.dumps({"sequence": sequence, "stage": stage, "active": active, "lastCompleted": completed}))


class Child:
    def __init__(self) -> None:
        self.done = asyncio.Event()
        self.returncode: int | None = None
        self.pid = 42

    def finish(self, code: int) -> None:
        self.returncode = code
        self.done.set()

    async def wait(self) -> int:
        await self.done.wait()
        assert self.returncode is not None
        return self.returncode


def test_browser_sequence_dispatch_has_no_elapsed_alarm(sequence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEQUENCE_TEST_BROWSER_ALARM", "1")
    sequence_controls.candidate(sequence, "python3", "cpython 3.13.0", usable=True)
    result, run = sequence_controls.run_sequence(sequence, "browser-signin")
    browser_command = json.loads((sequence / "browser-command.json").read_text())
    assert browser_command == [str(run / "venv/bin/python"), "-m", "hub.tests.browser", str(run / "browser"),
                               "signin.spec.ts"], "Browser dispatch has an elapsed-time wrapper or altered arguments"
    assert result.returncode == 0, result.stdout + result.stderr
    assert "browser exit=0 " in (run / "summary.txt").read_text()


@pytest.mark.parametrize("extra", [[], ["signin.spec.ts"]], ids=["full", "focused"])
def test_browser_run_allows_progress_past_the_former_suite_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str],
) -> None:
    async def check() -> None:
        child = Child()
        clock = 0.0
        file = tmp_path / "progress.json"
        events = [(1, "active"), (2, "between"), (3, "active"), (4, "between"), (5, "finished")]
        seen: list[tuple[int, str]] = []

        async def launch(*command: str, cwd: str, env: dict[str, str], start_new_session: bool) -> Child:
            assert command[-(len(extra) + 1):] == ("--", *extra)
            assert cwd == "web" and start_new_session
            assert env["PORTSNPLUGS_BROWSER_PROGRESS"] == str(file)
            return child

        async def advance(_exited: asyncio.Task[int], _shutdown: supervision.Shutdown, remaining: float) -> None:
            nonlocal clock
            assert remaining == supervision.PROGRESS_ALLOWANCE
            sequence, stage = events[len(seen)]
            case = CASE_A if sequence <= 2 else CASE_B
            snapshot(file, sequence, stage, active=case if stage == "active" else None,
                     completed=case if stage != "active" else None)
            seen.append((sequence, stage))
            clock += 70
            if stage == "finished":
                child.finish(0)

        async def cleanup(_run: Path, group: int, shutdown: supervision.Shutdown) -> bool:
            assert group == child.pid and shutdown.requested.result() == "complete"
            return True

        monkeypatch.setattr(supervision.asyncio, "create_subprocess_exec", launch)
        monkeypatch.setattr(supervision, "progress_time", lambda: clock)
        monkeypatch.setattr(supervision, "wait_for_progress", advance)
        monkeypatch.setattr(supervision, "cleanup", cleanup)
        assert await browser.run(tmp_path, extra) == 0
        assert seen == events and child.returncode == 0 and clock > 165

    asyncio.run(check())


def test_browser_watchdog_accepts_coalesced_transitions_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def check() -> None:
        child = Child()
        loop = asyncio.get_running_loop()
        file = tmp_path / "progress.json"
        shutdown = supervision.Shutdown(loop)
        clock = 0.0
        waits = 0
        allowance = supervision.PROGRESS_ALLOWANCE

        async def advance(_exited: asyncio.Task[int], _shutdown: supervision.Shutdown, remaining: float) -> None:
            nonlocal clock, waits
            waits += 1
            match waits:
                case 1:
                    assert remaining == allowance
                    snapshot(file, 1, "active", active=CASE_A)
                    clock = 100
                case 2:
                    assert remaining == allowance
                    snapshot(file, 2, "between", completed=CASE_A)
                    snapshot(file, 3, "active", active=CASE_B, completed=CASE_A)
                    clock = 200
                case 3:
                    assert remaining == allowance
                    clock = 100 + allowance
                case 4:
                    assert remaining == 100
                    snapshot(file, 2, "between", completed=CASE_A)
                    clock += 25
                case 5:
                    assert remaining == 75
                    snapshot(file, 4, "active", completed=CASE_A)
                    clock += 25
                case 6:
                    assert remaining == 50
                    file.write_text("{")
                    clock = 200 + allowance
                case _:
                    pytest.fail("A repeated, old or invalid snapshot reset the deadline")

        monkeypatch.setattr(supervision, "progress_time", lambda: clock)
        monkeypatch.setattr(supervision, "wait_for_progress", advance)
        result = await supervision.watch(child, file, shutdown, allowance)
        assert result == (1, "watchdog", "Browser suite stalled during /tests/b.spec.ts:21:3 b › second case")
        assert waits == 6

    asyncio.run(check())


@pytest.mark.parametrize(("stage", "exit_code", "trigger", "name"), [
    ("startup", None, "watchdog", "startup"),
    ("between", None, "watchdog", "between cases (last completed /tests/a.spec.ts:17:2 a › first case)"),
    ("finished", None, "watchdog", "runner shutdown (last completed /tests/a.spec.ts:17:2 a › first case)"),
    ("active", 7, "runner failure", None),
    ("active", 0, "reporting failure", "reporter did not publish completion"),
    ("finished", 0, "complete", None),
])
def test_browser_watchdog_rechecks_exit_at_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str, exit_code: int | None, trigger: str, name: str | None,
) -> None:
    async def check() -> None:
        child = Child()
        file = tmp_path / "progress.json"
        allowance = supervision.PROGRESS_ALLOWANCE
        clock = 0.0
        if stage != "startup":
            snapshot(file, 1, stage, active=CASE_A if stage == "active" else None,
                     completed=CASE_A if stage != "active" else None)

        async def advance(_exited: asyncio.Task[int], _shutdown: supervision.Shutdown, remaining: float) -> None:
            nonlocal clock
            assert remaining == allowance
            clock += remaining
            if exit_code is not None:
                child.finish(exit_code)

        monkeypatch.setattr(supervision, "progress_time", lambda: clock)
        monkeypatch.setattr(supervision, "wait_for_progress", advance)
        code, observed_trigger, diagnostic = await supervision.watch(
            child, file, supervision.Shutdown(asyncio.get_running_loop()), allowance,
        )
        assert code == (1 if trigger in {"watchdog", "reporting failure"} else exit_code)
        assert observed_trigger == trigger
        assert (diagnostic is None if name is None else diagnostic is not None and name in diagnostic)

    asyncio.run(check())


def test_browser_shutdown_latched_through_registration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def check() -> None:
        child = Child()
        acknowledged = asyncio.Event()
        loop = asyncio.get_running_loop()
        install = loop.add_signal_handler
        installed: dict[signal.Signals, tuple[object, ...]] = {}

        def register(signum: signal.Signals, handler: Callable[..., None], *args: object) -> None:
            installed[signum] = args
            def delivered() -> None:
                handler(*args)
                acknowledged.set()

            install(signum, delivered)

        async def launch(*_args: object, **_kwargs: object) -> Child:
            assert set(installed) == set(supervision.SIGNALS)
            os.kill(os.getpid(), signal.SIGTERM)
            await acknowledged.wait()
            return child

        async def cleanup(_run: Path, group: int, shutdown: supervision.Shutdown) -> bool:
            assert shutdown.requested.result() == "TERM"
            assert group == child.pid
            child.finish(0)
            return True

        monkeypatch.setattr(loop, "add_signal_handler", register)
        monkeypatch.setattr(supervision.asyncio, "create_subprocess_exec", launch)
        monkeypatch.setattr(supervision, "cleanup", cleanup)
        assert await browser.run(tmp_path, []) == 128 + signal.SIGTERM
        assert child.done.is_set()

    asyncio.run(check())


@pytest.mark.parametrize("forced", [False, True], ids=["graceful", "escalated"])
def test_browser_shutdown_sweeps_only_owned_groups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, forced: bool,
) -> None:
    async def check() -> None:
        kept: list[asyncio.subprocess.Process] = []
        run = tmp_path / "browser"
        run.mkdir()
        term_deadline = 5.0

        async def launch(marker: str, ignore_term: bool = False) -> asyncio.subprocess.Process:
            script = "import signal, sys; " + (
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); " if ignore_term else ""
            ) + "print('ready', flush=True); sys.stdin.read()"
            process = await asyncio.create_subprocess_exec(
                sys.executable, "-c", script, marker, start_new_session=True,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            )
            kept.append(process)
            assert process.stdout is not None
            assert await process.stdout.readline() == b"ready\n"
            return process

        try:
            runner = await launch("synthetic-browser-runner", forced)
            detached = await launch(f"--user-data-dir={run}/chromium/synthetic", forced)
            unrelated = await launch(f"--user-data-dir={tmp_path}/unrelated/chromium/synthetic")
            shutdown = supervision.Shutdown(asyncio.get_running_loop())
            shutdown.request("watchdog")
            sent: list[signal.Signals] = []
            send = supervision.signal_groups

            def record(groups: set[int], signum: signal.Signals) -> None:
                if groups:
                    sent.append(signum)
                    assert unrelated.pid not in groups
                send(groups, signum)

            async def advance(_interval: float) -> None:
                if forced and sent == [signal.SIGTERM]:
                    shutdown.started -= term_deadline
                else:
                    await asyncio.wait_for(asyncio.gather(runner.wait(), detached.wait()), 5)

            monkeypatch.setattr(supervision, "TERM_ALLOWANCE", term_deadline)
            monkeypatch.setattr(supervision, "signal_groups", record)
            monkeypatch.setattr(supervision.asyncio, "sleep", advance)
            assert await supervision.cleanup(run, runner.pid, shutdown)
            assert not supervision.group_exists(runner.pid) and not supervision.group_exists(detached.pid)
            assert supervision.group_exists(unrelated.pid)
            assert sent == ([signal.SIGTERM, signal.SIGKILL] if forced else [signal.SIGTERM])
            receipt = json.loads((run / "shutdown.json").read_text())
            assert receipt["verified"] and receipt["groups"] == sorted([runner.pid, detached.pid])
        finally:
            for process in kept:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
            await asyncio.gather(*(process.wait() for process in kept))

    asyncio.run(check())


def test_browser_watchdog_saves_diagnostic_when_log_reader_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def check() -> None:
        child = Child()
        clock = 0.0
        read_fd, write_fd = os.pipe()
        os.close(read_fd)

        async def launch(*_args: object, **_kwargs: object) -> Child:
            snapshot(tmp_path / "progress.json", 1, "active", active=CASE_A)
            return child

        async def advance(_exited: asyncio.Task[int], _shutdown: supervision.Shutdown, remaining: float) -> None:
            nonlocal clock
            clock += remaining

        async def cleanup(run: Path, group: int, shutdown: supervision.Shutdown) -> bool:
            with pytest.raises(BrokenPipeError):
                os.write(write_fd, b"closed")
            assert group == child.pid and shutdown.requested.result() == "watchdog"
            child.finish(1)
            (run / "test-cleaned").touch()
            return True

        log_diagnostic = supervision.log_diagnostic

        def closed_log(message: str) -> None:
            original = os.dup(2)
            try:
                os.dup2(write_fd, 2)
                log_diagnostic(message)
            finally:
                os.dup2(original, 2)
                os.close(original)

        monkeypatch.setattr(supervision.asyncio, "create_subprocess_exec", launch)
        monkeypatch.setattr(supervision, "progress_time", lambda: clock)
        monkeypatch.setattr(supervision, "wait_for_progress", advance)
        monkeypatch.setattr(supervision, "cleanup", cleanup)
        monkeypatch.setattr(supervision, "log_diagnostic", closed_log)
        try:
            assert await browser.run(tmp_path, []) == 1
            assert (tmp_path / "test-cleaned").is_file()
            assert "/tests/a.spec.ts:17:2 a › first case" in (tmp_path / "diagnostic.txt").read_text()
        finally:
            os.close(write_fd)

    asyncio.run(check())

@pytest.mark.parametrize(("extra", "stalled"), [([], False), (["signin.spec.ts"], False), ([], True)])
def test_old_browser_launcher_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str], stalled: bool,
) -> None:
    import runpy

    checkout = Path(os.environ["PORTSNPLUGS_SEQUENCE_TEST_CHECKOUT"])
    old_run = runpy.run_path(str(checkout / "hub/tests/browser.py"))["run"]

    async def check() -> None:
        loop = asyncio.get_running_loop()
        clock = loop.time()
        child = Child()
        file = tmp_path / "progress.json"
        seen: list[tuple[int, str]] = []
        outcomes: list[str] = []
        ready = asyncio.Event()
        original_timeout = asyncio.timeout
        guards: list[float | None] = []

        def timeout(seconds: float | None) -> asyncio.Timeout:
            guards.append(seconds)
            return original_timeout(seconds)

        def terminate() -> None:
            outcomes.append("terminated")
            child.finish(-signal.SIGTERM)

        class OldChild(Child):
            async def wait(self) -> int:
                ready.set()
                return await super().wait()

            def terminate(self) -> None:
                terminate()

        child = OldChild()

        async def launch(*command: str, **_kwargs: object) -> OldChild:
            assert command[-(len(extra) + 1):] == ("--", *extra)
            outcomes.append("launched")
            return child

        async def drive() -> None:
            nonlocal clock
            await ready.wait()
            for sequence, stage in [(1, "active"), (2, "between"), (3, "active"), (4, "between"), (5, "finished")]:
                case = CASE_A if sequence <= 2 else CASE_B
                snapshot(file, sequence, stage, active=case if stage == "active" else None,
                         completed=case if stage != "active" else None)
                seen.append((sequence, stage))
                clock += 200 if stalled else 70
                for _ in range(4):
                    await asyncio.sleep(0)
                if stalled or child.returncode is not None:
                    return
            child.finish(0)

        monkeypatch.setattr(loop, "time", lambda: clock)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
        monkeypatch.setattr(asyncio, "timeout", timeout)
        producer = asyncio.create_task(drive())
        observed = ""
        code = None
        try:
            code = await old_run(tmp_path, extra)
        except TimeoutError as error:
            observed = f"{type(error).__name__}: {error}"
        finally:
            await producer
        expected_guard = 120 if extra else 165
        assert guards == [expected_guard] and ready.is_set() and outcomes[0] == "launched"
        assert seen[0] == (1, "active")
        if stalled:
            assert "/tests/a.spec.ts:17:2 a › first case" in observed, (
                f"Old launcher produced no named case diagnostic: {observed}, events={seen}, outcomes={outcomes}"
            )
        else:
            assert code == 0 and seen[-1] == (5, "finished"), (
                f"Old launcher interrupted individually healthy transitions: {observed}, "
                f"guard={expected_guard}, events={seen}, outcomes={outcomes}"
            )

    asyncio.run(check())
