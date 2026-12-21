import os
import re
import select
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Protocol


SERVICE_SLICE = "app.slice"


CGROUPS = Path("/sys/fs/cgroup")


MAIN_STATUS = re.compile(
    rb"^Main processes terminated with: code=(exited|killed|dumped)/status=([0-9]{1,3}|[A-Z0-9]{2,12})$",
    re.MULTILINE,
)


SERVICE_RESULT = re.compile(rb"^Finished with result: ([a-z][a-z-]{0,31})$", re.MULTILINE)


class PreflightFailure(Exception):
    pass


class Deadline(PreflightFailure):
    pass


class Cancelled(PreflightFailure):
    def __init__(self, signum: int) -> None:
        super().__init__(f"cancellation signal={signum}")
        self.signum = signum


def require(condition: bool, check: str) -> None:
    if not condition:
        raise PreflightFailure(check)


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise Deadline("deadline reached")
    return seconds


def wait_readable(fd: int, signal_fd: int, deadline: float) -> None:
    ready, _, _ = select.select([fd, signal_fd], [], [], remaining(deadline))
    if signal_fd in ready:
        raise Cancelled(os.read(signal_fd, 1)[0])
    if fd not in ready:
        raise Deadline("deadline reached")


def cgroup(pid: int) -> Path:
    membership = Path(f"/proc/{pid}/cgroup").read_text().strip()
    require(membership.startswith("0::/") and "\n" not in membership, "cgroup v2 membership")
    return Path(membership.removeprefix("0::"))


def open_pidfd(pid: int) -> int:
    if sys.platform == "linux":
        return os.pidfd_open(pid)
    raise PreflightFailure("Linux pidfds are required")


def populated(events: Path) -> bool:
    rows = [row for row in events.read_text().splitlines() if row.startswith("populated ")]
    require(rows in (["populated 0"], ["populated 1"]), "cgroup population field")
    return rows == ["populated 1"]


def verify_cgroup_empty(events: Path) -> None:
    try:
        require(not populated(events), "cgroup still populated")
    except FileNotFoundError:
        require(not events.parent.exists(), "cgroup exists without population evidence")


def verify_empty(events: Path, members: list[int]) -> None:
    require(bool(members), "cleanup has no registered members")
    verify_cgroup_empty(events)
    exited, _, _ = select.select(members, [], [], 0)
    require(len(exited) == len(members), "a registered member survived")


def manager(*args: str, deadline: float) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["systemctl", "--user", "--no-ask-password", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=min(4, remaining(deadline)),
        check=False,
    )


@dataclass(frozen=True)
class UnitState:
    transient: bool
    terminal: bool
    boundary: str
    result: str


def inspect_unit(unit: str, deadline: float) -> UnitState:
    properties = "ActiveState,ControlGroup,Job,Result,Transient"
    reply = manager("show", "--all", f"--property={properties}", unit, deadline=deadline)
    require(reply.returncode == 0, f"unit query exit={reply.returncode}")
    fields = (line.partition("=") for line in os.fsdecode(reply.stdout).splitlines())
    values = {name: value for name, separator, value in fields if separator}
    require({"ActiveState", "ControlGroup", "Job", "Transient"} <= values.keys(),
            "unit state is incomplete")
    require(values["Transient"] in ("yes", "no"), "unit ownership is unavailable")
    transient = values["Transient"] == "yes"
    terminal = values["ActiveState"] in ("inactive", "failed") and not values["Job"]
    result = values.get("Result", "") if transient and terminal else ""
    return UnitState(
        transient,
        terminal,
        values["ControlGroup"],
        result if re.fullmatch(r"[a-z][a-z-]{0,31}", result) else "unavailable",
    )


class Launcher(Protocol):
    def poll(self) -> int | None: ...
    def kill(self) -> None: ...
    def wait(self, timeout: float) -> int: ...


@dataclass
class CaseEvidence:
    stage: str = "launch"
    owned: bool = False
    boundary_conflict: bool = False
    stop: str = "not-requested"
    recovery_stop: str = "not-requested"
    launcher: int | None = None
    service: str = "unavailable"
    main: str = "unavailable"
    cleanup: str = "unproven"


CASE_ERRORS = (PreflightFailure, OSError, subprocess.SubprocessError)


def failure_label(error: BaseException) -> str:
    return str(error).replace(" ", "-") if isinstance(error, PreflightFailure) else type(error).__name__


def stop_unit(unit: str, deadline: float) -> str:
    try:
        return str(manager("stop", unit, deadline=deadline).returncode)
    except CASE_ERRORS as exc:
        return failure_label(exc)


def settle_case(
    unit: str, boundary: Path, launcher: Launcher, channel: socket.socket,
    members: list[int], control: tuple[int, int, Path], evidence: CaseEvidence,
    deadline: float, failed: bool,
) -> list[str]:
    recovery_problems: list[str] = []
    if failed:
        channel.close()
        try:
            if launcher.poll() is None:
                launcher.kill()
            evidence.launcher = launcher.wait(timeout=min(1, remaining(deadline)))
        except CASE_ERRORS as exc:
            recovery_problems.append(f"launcher-reap:{failure_label(exc)}")

    state = None
    try:
        state = inspect_unit(unit, deadline)
        if state.transient:
            evidence.owned = True
            evidence.service = state.result
            if state.boundary and state.boundary != str(boundary):
                evidence.boundary_conflict = True
    except CASE_ERRORS as exc:
        recovery_problems.append(f"unit-query:{failure_label(exc)}")

    if evidence.owned and (state is None or not state.terminal):
        if not failed:
            recovery_problems.append("unit-active-after-launcher-exit")
        evidence.recovery_stop = stop_unit(unit, deadline)
        state = None

    problems: list[str] = []
    try:
        if state is None:
            state = inspect_unit(unit, deadline)
        if evidence.service == "unavailable":
            evidence.service = state.result
        require(evidence.owned, "unit activation was not acknowledged")
        require(state.terminal, "unit is not terminal or still has a job")
        require(not evidence.boundary_conflict and state.boundary in ("", str(boundary)),
                "unit cgroup changed")
    except CASE_ERRORS as exc:
        problems.append(f"unit-state:{failure_label(exc)}")

    try:
        events = CGROUPS / boundary.relative_to("/") / "cgroup.events"
        if members:
            verify_empty(events, members)
        else:
            verify_cgroup_empty(events)
    except CASE_ERRORS as exc:
        problems.append(f"kernel:{failure_label(exc)}")

    try:
        assert_control(*control, boundary)
        remaining(deadline)
    except CASE_ERRORS as exc:
        problems.append(f"outside:{failure_label(exc)}")
    if not problems:
        evidence.cleanup = "verified"
    return recovery_problems + problems


def assert_control(pid: int, handle: int, expected: Path, boundary: Path) -> None:
    require(not select.select([handle], [], [], 0)[0], "outside control exited")
    require(cgroup(pid) == expected and not expected.is_relative_to(boundary), "control joined the unit")


def read_main_status(diagnostics: IO[bytes]) -> bytes:
    diagnostics.seek(0)
    matches = list(MAIN_STATUS.finditer(diagnostics.read(16 * 1024)))
    require(len(matches) == 1, "main outcome unavailable")
    code, status = matches[0].groups(b"")
    return code + b"/status=" + status


def record_signal(_signum: int, _frame: object) -> None:
    pass
