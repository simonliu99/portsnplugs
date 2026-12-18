import asyncio
import json
import os
import re
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

PROGRESS_ALLOWANCE = 240
SHUTDOWN_ALLOWANCE = 15
TERM_ALLOWANCE = 5
OBSERVE_INTERVAL = 0.1
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


@dataclass(frozen=True)
class Case:
    file: str
    line: int
    column: int
    title: tuple[str, ...]

    @classmethod
    def parse(cls, value: object) -> "Case":
        if not isinstance(value, dict):
            raise ValueError("Invalid browser case")
        location, title = value.get("location"), value.get("titlePath")
        if not isinstance(location, dict) or not isinstance(title, list):
            raise ValueError("Missing browser case location or title")
        file, line, column = location.get("file"), location.get("line"), location.get("column")
        if (
            not isinstance(file, str) or not file
            or type(line) is not int or line < 1 or type(column) is not int or column < 1
            or not title or not all(isinstance(part, str) for part in title) or not any(title)
        ):
            raise ValueError("Invalid browser case location or title")
        return cls(file, line, column, tuple(title))

    def describe(self) -> str:
        title = " › ".join(part for part in self.title if part)
        return f"{self.file}:{self.line}:{self.column} {title}"


@dataclass(frozen=True)
class Progress:
    sequence: int = 0
    stage: str = "startup"
    active: Case | None = None
    completed: Case | None = None

    def update(self, file: Path) -> "Progress":
        if self.stage == "finished":
            return self
        try:
            value = json.loads(file.read_text())
            if not isinstance(value, dict) or not {"sequence", "stage", "active", "lastCompleted"} <= value.keys():
                return self
            sequence, stage = value["sequence"], value["stage"]
            if type(sequence) is not int or sequence <= self.sequence or stage not in ("active", "between", "finished"):
                return self
            active = Case.parse(value["active"]) if value["active"] is not None else None
            completed = Case.parse(value["lastCompleted"]) if value["lastCompleted"] is not None else None
            if (stage == "active") != (active is not None) or (stage == "between" and completed is None):
                return self
        except (OSError, ValueError):
            return self
        return Progress(sequence, stage, active, completed)

    def stalled(self) -> str:
        if self.active is not None:
            return f"Browser suite stalled during {self.active.describe()}"
        stage = {"startup": "startup", "between": "between cases", "finished": "runner shutdown"}[self.stage]
        previous = f" (last completed {self.completed.describe()})" if self.completed else ""
        return f"Browser suite stalled {stage}{previous}"


class Shutdown:
    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.requested: asyncio.Future[str] = loop.create_future()
        self.started = 0.0

    def request(self, trigger: str) -> None:
        if not self.requested.done():
            self.started = self.loop.time()
            self.requested.set_result(trigger)


class Runner(Protocol):
    @property
    def returncode(self) -> int | None: ...

    async def wait(self) -> int: ...


def progress_time() -> float:
    return asyncio.get_running_loop().time()


async def wait_for_progress(exited: asyncio.Task[int], shutdown: Shutdown, remaining: float) -> None:
    await asyncio.wait((exited, shutdown.requested), timeout=min(OBSERVE_INTERVAL, remaining),
                       return_when=asyncio.FIRST_COMPLETED)


async def watch(
    process: Runner, file: Path, shutdown: Shutdown, deadline: float,
) -> tuple[int, str, str | None]:
    progress = Progress()
    exited = asyncio.create_task(process.wait())
    try:
        while not shutdown.requested.done():
            current = progress.update(file)
            if current is not progress:
                progress = current
                deadline = progress_time() + PROGRESS_ALLOWANCE
            if process.returncode is not None:
                if process.returncode == 0 and progress.stage != "finished":
                    return 1, "reporting failure", "Browser progress reporter did not publish completion"
                return process.returncode, "complete" if process.returncode == 0 else "runner failure", None
            remaining = deadline - progress_time()
            if progress.active is not None and file.with_name("watchdog-trigger").is_file():
                remaining = 0
            if remaining <= 0:
                return 1, "watchdog", progress.stalled()
            await wait_for_progress(exited, shutdown, remaining)
        trigger = shutdown.requested.result()
        return 128 + signal.Signals["SIG" + trigger].value, trigger, None
    finally:
        exited.cancel()


def marked_groups(run: Path, deadline: float) -> set[int]:
    def lookup(*command: str) -> str:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise TimeoutError("Browser shutdown budget elapsed")
        result = subprocess.run(command, capture_output=True, text=True, timeout=min(1, remaining))
        if result.returncode not in (0, 1) or result.stderr:
            raise OSError(f"{command[0]} could not verify browser process groups")
        return result.stdout

    profile = re.escape(str(run / "chromium") + "/")
    fixture = re.escape(str(run) + "/")
    matches = lookup("pgrep", "-f", "--", f"--user-data-dir={profile}|hub[.]tests[.]browser --serve {fixture}").split()
    if not matches:
        return set()
    rows = lookup("ps", "-o", "pid=,pgid=", "-p", ",".join(matches))
    groups = {int(row.split()[1]) for row in rows.splitlines()}
    if os.getpgrp() in groups or any(group <= 1 for group in groups):
        raise OSError("Browser marker found a process without a private group")
    return groups


def group_exists(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    return True


def signal_groups(groups: set[int], signum: signal.Signals) -> None:
    for group in groups:
        try:
            os.killpg(group, signum)
        except ProcessLookupError:
            continue


async def cleanup(run: Path, group: int | None, shutdown: Shutdown) -> bool:
    deadline = shutdown.started + SHUTDOWN_ALLOWANCE
    term_deadline = shutdown.started + TERM_ALLOWANCE
    known = {group} if group is not None else set()
    signaled: set[int] = set()
    signum = signal.SIGTERM
    remaining = known.copy()
    recheck_after_runner = group is not None
    error = None
    verified = False
    while True:
        try:
            known.update(marked_groups(run, deadline))
            remaining = {group for group in known if group_exists(group)}
            error = None
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            error = str(failure)
        if not remaining and error is None:
            if recheck_after_runner:
                recheck_after_runner = False
                continue
            verified = True
            break
        now = shutdown.loop.time()
        if now >= term_deadline and signum == signal.SIGTERM:
            signum = signal.SIGKILL
            signaled.clear()
        try:
            signal_groups(remaining - signaled, signum)
        except OSError as failure:
            error = str(failure)
        signaled.update(remaining)
        if now >= deadline:
            break
        await asyncio.sleep(min(OBSERVE_INTERVAL, deadline - now))
    (run / "shutdown.json").write_text(json.dumps({
        "job": os.environ.get("RUN_QUEUE_JOB"),
        "attempt": os.environ.get("RUN_QUEUE_ATTEMPT"),
        "trigger": shutdown.requested.result(),
        "runnerGroup": group,
        "groups": sorted(known),
        "remainingGroups": sorted(remaining),
        "verified": verified,
        "error": error,
    }) + "\n")
    return verified


def log_diagnostic(message: str) -> None:
    try:
        blocking = os.get_blocking(2)
        os.set_blocking(2, False)
        try:
            os.write(2, (message + "\n").encode())
        finally:
            os.set_blocking(2, blocking)
    except OSError:
        pass


async def supervise(run: Path, command: list[str], env: dict[str, str]) -> int:
    profile = run / "chromium"
    profile.mkdir()
    file = run / "progress.json"
    if os.environ.get("PORTSNPLUGS_PROBE_MODE") == "publication-error":
        file.mkdir()
    env.update(TMPDIR=str(profile), PORTSNPLUGS_BROWSER_PROGRESS=str(file))
    loop = asyncio.get_running_loop()
    shutdown = Shutdown(loop)
    for signum in SIGNALS:
        loop.add_signal_handler(signum, shutdown.request, signum.name.removeprefix("SIG"))
    process = None
    code, trigger, diagnostic = 1, "launcher failure", None
    try:
        deadline = progress_time() + PROGRESS_ALLOWANCE
        process = await asyncio.create_subprocess_exec(*command, cwd="web", env=env, start_new_session=True)
        code, trigger, diagnostic = await watch(process, file, shutdown, deadline)
    except OSError as error:
        diagnostic = f"Browser launcher failed: {error}"
    finally:
        shutdown.request(trigger)
        try:
            verified = await cleanup(run, process.pid if process is not None else None, shutdown)
        finally:
            for signum in SIGNALS:
                loop.remove_signal_handler(signum)
    if not verified:
        diagnostic = "\n".join(filter(None, (diagnostic, f"Browser cleanup could not be verified in {run}")))
        code = code or 1
    if diagnostic:
        (run / "diagnostic.txt").write_text(diagnostic + "\n")
        log_diagnostic(diagnostic)
    return 128 - code if code < 0 else code
