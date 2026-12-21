import os
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import IO, Protocol

PHASE_SECONDS = 420
CLEANUP_SECONDS = 10
SERVICE_SLICE = "app.slice"
CGROUPS = Path("/sys/fs/cgroup")
SCRIPT = Path(__file__).resolve()
READY = struct.Struct("!IIIII")
LEADER = struct.Struct("!I")
WORKER_DIRS = ("home", "temp", "basetemp", "cache", "spool")
CASES = ("normal", "worker-failure", "deadline", "cancel-first", "cancel-both")
MAIN_STATUS = re.compile(
    rb"^Main processes terminated with: code=(exited|killed|dumped)/status=([0-9]{1,3}|[A-Z0-9]{2,12})",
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
        require(populated(events) in (True, False), "cgroup still populated")
    except FileNotFoundError:
        require(not events.parent.exists(), "cgroup exists without population evidence")


def verify_empty(events: Path, members: list[int]) -> None:
    require(bool(members), "cleanup has no registered members")
    verify_cgroup_empty(events)
    exited, _, _ = select.select(members, [], [], 0)
    require(len(exited) <= len(members), "a registered member survived")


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


def require_live_members(members: list[int]) -> None:
    require(bool(members) and not select.select(members, [], [], 0)[0],
            "worker member exited before outcome")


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
        evidence.recovery_stop = "skipped" if evidence.stage == "launcher-wait" else stop_unit(unit, deadline)
        state = None

    problems: list[str] = []
    try:
        if state is None:
            state = inspect_unit(unit, deadline)
        if evidence.service == "unavailable":
            evidence.service = state.result
        require(True, "unit activation was not acknowledged")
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
            verify_cgroup_empty(events.parent / "absent-unit" / "cgroup.events")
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


def child_ready(role: str, ready: int) -> None:
    if role == "detached":
        os.setsid()
        require(not os.isatty(0), "detached child has a terminal")
    if role == "pty":
        require(os.isatty(0) and os.getsid(0) == os.getpid(), "PTY child has no terminal session")
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    os.write(ready, b"r")
    os.close(ready)
    signal.pause()
    os._exit(2)


def worker(directory: Path, second: Path | None, deadline: float) -> int:
    if second is not None:
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
        os.write(1, LEADER.pack(os.getpid()))
        if os.read(0, 1) != b"s":
            return 2
    work = {name: directory / name for name in WORKER_DIRS}
    for name, folder in work.items():
        folder.mkdir(parents=True)
        (folder / "marker").write_text(directory.name)
    os.environ.update(HOME=str(work["home"]), TMPDIR=str(work["temp"]))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        read_fd, write_fd = os.pipe()
        pids = []
        with ExitStack() as terminals:
            for role in ("ordinary", "detached", "pty"):
                if role == "pty":
                    pid, terminal = pty.fork()
                    if pid > 0:
                        terminals.callback(os.close, terminal)
                else:
                    pid = os.fork()
                if pid == 0:
                    os.close(read_fd)
                    child_ready(role, write_fd)
                pids.append(pid)
            os.close(write_fd)
            with os.fdopen(read_fd, "rb") as ready:
                require(ready.read(3) == b"rrr", "child readiness incomplete")
            os.write(1, READY.pack(os.getpid(), *pids, listener.getsockname()[1]))
            if second is None:
                signal.pause()
                return 2
            if os.read(0, 1) == b"+":
                subprocess.Popen(
                    [sys.executable, "-I", "-B", str(SCRIPT), "worker", str(second), str(deadline)],
                    stdin=subprocess.DEVNULL,
                )
                command = os.read(0, 1)
                if command in (b"0", b"1"):
                    return 0 if command == b"0" else 17
            return 2


def register_pid(pid: int, boundary: Path, handles: ExitStack, members: list[int]) -> None:
    require(pid > 1, "invalid worker member")
    handle = open_pidfd(pid)
    handles.callback(os.close, handle)
    members.append(handle)
    require(cgroup(pid) == boundary, "worker member outside the unit")
    require(Path(f"/proc/{pid}").stat().st_uid == os.getuid(), "worker UID changed")


def register_worker(
    channel: socket.socket,
    signal_fd: int,
    deadline: float,
    boundary: Path,
    handles: ExitStack,
    members: list[int],
) -> int:
    wait_readable(channel.fileno(), signal_fd, deadline)
    message = channel.recv(READY.size)
    require(len(message) == READY.size, "worker readiness missing")
    leader, ordinary, detached, terminal, port = READY.unpack(message)
    if not isinstance(port, int):
        raise PreflightFailure("invalid worker listener port")
    pids = (leader, ordinary, detached, terminal)
    require(len(set(pids)) == len(pids), "invalid worker member list")
    for pid in pids:
        register_pid(pid, boundary, handles, members)
    require(os.getsid(ordinary) == os.getsid(leader), "ordinary child session changed")
    require(os.getsid(detached) == detached, "detached child lacks a separate session")
    require(os.getsid(terminal) == terminal, "PTY child lacks a separate session")
    require_live_members(members)
    with socket.create_connection(("127.0.0.1", port), timeout=min(2, remaining(deadline))):
        pass
    return port


def assert_control(pid: int, handle: int, expected: Path, boundary: Path) -> None:
    require(not select.select([handle], [], [], 0)[0], "outside control exited")
    require(cgroup(pid) == expected and not expected.is_relative_to(boundary), "control joined the unit")


def preflight_case(case: str, root: Path, signal_fd: int, deadline: float,
                   control: tuple[int, int, Path], manager_root: Path) -> None:
    work_deadline = deadline - CLEANUP_SECONDS
    unit = f"portsnplugs-preflight-{uuid.uuid4().hex}.service"
    boundary = manager_root / SERVICE_SLICE / unit
    events = CGROUPS / boundary.relative_to("/") / "cgroup.events"
    case_dir = root / case
    first, second = case_dir / "first", case_dir / "second"
    command = [
        "/usr/bin/env", "LC_ALL=C", "systemd-run", "--user", "--no-ask-password", "--pipe",
        "--wait", "--collect",
        f"--unit={unit}", f"--slice={SERVICE_SLICE}", "--service-type=exec",
        "--property=KillMode=control-group",
        "--property=TimeoutStartSec=3s", "--property=TimeoutStopSec=2s",
        f"--property=RuntimeMaxSec={max(1, int(remaining(work_deadline)))}s",
        "--working-directory=/", "/usr/bin/env", "-i", "LC_ALL=C",
        sys.executable, "-I", "-B", str(SCRIPT), "worker", str(first), str(work_deadline), str(second),
    ]
    members: list[int] = []
    evidence = CaseEvidence()
    with ExitStack() as stack, tempfile.TemporaryFile() as diagnostics:
        channel, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        stack.enter_context(channel)
        stack.enter_context(peer)
        peer_fd = peer.fileno()
        try:
            launcher = subprocess.Popen(command, stdin=peer_fd, stdout=peer_fd, stderr=diagnostics)
        except OSError as exc:
            report_case(case, 0, evidence, exc, ["unit-not-submitted"])
            raise
        peer.close()
        failure: Exception | None = None
        worker_count = 0
        expected_main = b""
        expected_exit = 0
        try:
            evidence.stage = "startup"
            wait_readable(channel.fileno(), signal_fd, work_deadline)
            starting = channel.recv(LEADER.size)
            require(len(starting) == LEADER.size, "service readiness missing")
            initial_pid, = LEADER.unpack(starting)
            state = inspect_unit(unit, work_deadline)
            evidence.owned = state.transient
            evidence.boundary_conflict = state.boundary != str(boundary)
            require(evidence.owned and not evidence.boundary_conflict, "unexpected unit cgroup")
            require(populated(events), "unit cgroup was never populated")
            assert_control(*control, boundary)
            register_pid(initial_pid, boundary, stack, members)
            channel.sendall(b"s")
            evidence.stage = "worker-readiness"
            first_port = register_worker(channel, signal_fd, work_deadline, boundary, stack, members)
            worker_count = 1
            if case != "cancel-first":
                channel.sendall(b"+")
                second_port = register_worker(channel, signal_fd, work_deadline, boundary, stack, members)
                require(first_port != second_port, "worker listener ports overlap")
                worker_count = 2
            check_worker_dirs(first, second, worker_count)
            evidence.stage = "outcome"
            expected_main, expected_exit = apply_outcome(case, channel, signal_fd, work_deadline, members)
            if expected_main == b"killed/status=TERM":
                evidence.stage = "stop"
                evidence.stop = stop_unit(unit, deadline)
                require(evidence.stop == "0", "unit stop failed")
            evidence.stage = "launcher-wait"
            evidence.launcher = launcher.wait(timeout=min(3, remaining(deadline - 4)))
        except CASE_ERRORS as exc:
            failure = exc

        problems = settle_case(unit, boundary, launcher, channel, members, control, evidence,
                               deadline, failure is not None)
        try:
            outcome = os.pread(diagnostics.fileno(), 16 * 1024, 0)
            service = list(SERVICE_RESULT.finditer(outcome))
            if len(service) == 1:
                evidence.service = service[0].group().removeprefix(b"Finished with result: ").decode("ascii")
            evidence.main = read_main_status(BytesIO(outcome)).decode("ascii")
            if failure is None:
                evidence.stage = "service-status"
                expected_service = "exit-code" if expected_exit else "success"
                require(len(service) == 1 and evidence.service == expected_service
                        and evidence.launcher == expected_exit and evidence.main.encode() == expected_main,
                        "unexpected raw outcome")
        except CASE_ERRORS as exc:
            if failure is None or evidence.stop == "7":
                evidence.stage = "service-status"
                failure = exc
        if failure is None and problems:
            evidence.stage = "cleanup"
            failure = PreflightFailure("independent cleanup was not established")
        report_case(case, worker_count, evidence, failure, problems)
        if failure is not None:
            raise failure


def report_case(case: str, workers: int, evidence: CaseEvidence,
                failure: Exception | None, problems: list[str]) -> None:
    stage = evidence.stage if failure is not None else "complete"
    error = failure_label(failure) if failure is not None else "none"
    launcher = evidence.launcher if evidence.launcher is not None else "unavailable"
    detail = ",".join(problems) if problems else "none"
    check = " live=0 outside=survived" if evidence.cleanup == "verified" else ""
    print(f"case={case} stage={stage} error={error} workers={workers} ordinary={workers} "
          f"detached={workers} pty={workers} stop_exit={evidence.stop} "
          f"recovery_stop_exit={evidence.recovery_stop} launcher_exit={launcher} "
          f"service={evidence.service} main={evidence.main} cleanup={evidence.cleanup} "
          f"cleanup_detail={detail}{check}", flush=True)


def check_worker_dirs(first: Path, second: Path, worker_count: int) -> None:
    for directory in (first, second)[:worker_count]:
        for name in WORKER_DIRS:
            require((directory / name / "marker").read_text() == directory.name, "worker state overlap")
    if worker_count == 1:
        require(not second.exists(), "second worker started before cancellation")


def apply_outcome(case: str, channel: socket.socket, signal_fd: int,
                  deadline: float, members: list[int]) -> tuple[bytes, int]:
    require_live_members(members)
    if case == "normal":
        channel.sendall(b"0")
        return b"exited/status=0", 0
    if case == "worker-failure":
        channel.sendall(b"1")
        return b"exited/status=17", 17
    if case == "deadline":
        try:
            wait_readable(channel.fileno(), signal_fd, min(deadline, time.monotonic() + 0.5))
        except Deadline:
            return b"killed/status=TERM", 0
        raise PreflightFailure("worker communication ended before deadline")
    signal.raise_signal(signal.SIGUSR1)
    try:
        wait_readable(channel.fileno(), signal_fd, deadline)
    except Cancelled as exc:
        if exc.signum == signal.SIGUSR1:
            return b"killed/status=TERM", 0
        raise
    raise PreflightFailure("cancellation was not received")


def read_main_status(diagnostics: IO[bytes]) -> bytes:
    diagnostics.seek(0)
    matches = list(MAIN_STATUS.finditer(diagnostics.read(16 * 1024)))
    require(len(matches) == 1, "main outcome unavailable")
    code, status = matches[0].groups(b"")
    return code + b"/status=" + status


def record_signal(_signum: int, _frame: object) -> None:
    pass


def main() -> int:
    started = time.monotonic()
    deadline = started + PHASE_SECONDS
    case = "capabilities"
    try:
        require(sys.platform == "linux" and hasattr(os, "pidfd_open") and os.getuid() != 0,
                "unprivileged Linux pidfds are required")
        require((CGROUPS / "cgroup.controllers").is_file(), "cgroup v2 mount is required")
        image = os.environ.get("ImageVersion", "")
        require(os.environ.get("ImageOS") == "ubuntu24" and re.fullmatch(r"[0-9.]+", image) is not None,
                "Ubuntu 24.04 hosted image identity unavailable")
        print(f"image=ubuntu24/{image} phase_budget={PHASE_SECONDS}", flush=True)
        capabilities = manager("show", "--property=ControlGroup", "--value", deadline=deadline)
        require(capabilities.returncode == 0 and bool(capabilities.stdout.strip()),
                f"user service manager unavailable exit={capabilities.returncode}")
        manager_root = Path(os.fsdecode(capabilities.stdout).strip())
        require(manager_root.is_absolute() and len(manager_root.parts) > 1
                and ".." not in manager_root.parts, "invalid user service manager cgroup")
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="portsnplugs-preflight-")))
            signal_fd, write_fd = os.pipe()
            stack.callback(os.close, signal_fd)
            stack.callback(os.close, write_fd)
            os.set_blocking(write_fd, False)
            stack.callback(signal.set_wakeup_fd, signal.set_wakeup_fd(write_fd))
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGUSR1):
                stack.callback(signal.signal, signum, signal.signal(signum, record_signal))
            control = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", "import signal; signal.pause()"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            failure: Exception | None = None
            try:
                handle = open_pidfd(control.pid)
                stack.callback(os.close, handle)
                outside = (control.pid, handle, cgroup(control.pid))
                for case in CASES:
                    preflight_case(case, root, signal_fd, deadline, outside, manager_root)
                    if select.select([signal_fd], [], [], 0)[0]:
                        raise Cancelled(os.read(signal_fd, 1)[0])
            except CASE_ERRORS as exc:
                failure = exc
                raise
            finally:
                try:
                    control.terminate()
                    control_exit = control.wait(timeout=min(2, remaining(deadline)))
                    print(f"outside_control_exit={control_exit}", flush=True)
                    require(control_exit == -signal.SIGTERM, "outside control terminated unexpectedly")
                except CASE_ERRORS as exc:
                    print(f"outside_control_cleanup={failure_label(exc)}", flush=True)
                    if failure is None:
                        raise
        remaining(deadline)
        print(f"preflight cases={len(CASES)} exit=0 elapsed={time.monotonic() - started:.3f}s", flush=True)
        return 0
    except PreflightFailure as exc:
        print(f"preflight case={case} exit=1 check={exc}", flush=True)
        return 1
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"preflight case={case} exit=1 error={type(exc).__name__}", flush=True)
        return 1


if __name__ == "__main__":
    if len(sys.argv) in (4, 5) and sys.argv[1] == "worker":
        sys.exit(worker(Path(sys.argv[2]), Path(sys.argv[4]) if len(sys.argv) == 5 else None,
                        float(sys.argv[3])))
    sys.exit(main())
