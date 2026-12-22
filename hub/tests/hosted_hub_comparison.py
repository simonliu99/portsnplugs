import json
import os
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
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from hub.tests import hosted_hub_boundary as boundary
from hub.tests.hosted_hub_evidence import (
    EvidenceError,
    WorkerLedger,
    read_ledger,
    read_nodeids,
    report_ledger,
    write_json,
)

PHASE_SECONDS = 420
CLEANUP_SECONDS = 10
ROOT = Path(__file__).resolve().parents[2]
MODULE = "hub.tests.hosted_hub_comparison"
LEADER = struct.Struct("!I")
FAILURES = boundary.CASE_ERRORS + (EvidenceError, ValueError, KeyError)


@dataclass(frozen=True)
class Budget:
    started: float
    clock: Callable[[], float] = time.monotonic

    @property
    def deadline(self) -> float:
        return self.started + PHASE_SECONDS

    @property
    def work_deadline(self) -> float:
        return self.deadline - CLEANUP_SECONDS

    def work_remaining(self) -> float:
        seconds = self.work_deadline - self.clock()
        if seconds <= 0:
            raise boundary.Deadline("hub work cutoff reached")
        return seconds


@dataclass(frozen=True)
class ComparisonCounts:
    reference: int
    serial_complete: int
    candidate_complete: int
    shared_complete: int
    disagreements: int


@dataclass(frozen=True)
class PhaseResult:
    status: int
    cleanup_verified: bool
    seconds: float
    serial: WorkerLedger | None
    counts: ComparisonCounts | None = None


def roles(phase: str) -> tuple[str, ...]:
    return ("first", "second") if phase == "candidate" else (phase,)


def worker_command(python: str, role: str, work: Path, reference: Path, deadline: float) -> list[str]:
    return [python, "-B", "-m", MODULE, "worker", role, str(work), str(reference), str(deadline)]


def execute_worker(role: str, work: Path, reference: Path, cutoff: float) -> int:
    import pytest

    from hub.tests.hosted_hub_comparison_plugin import Ledger

    boundary.remaining(cutoff)
    independent = None if role == "reference" else reference
    args = ["-q", "--durations=3", "--basetemp", str(work / "basetemp"),
            "-o", f"cache_dir={work / 'cache'}", "hub/tests"]
    if role == "reference":
        args.append("--collect-only")
    return int(pytest.main(args, plugins=[Ledger(ROOT, work, role, independent)]))


def execute_unit(phase: str, workspace: Path, reference: Path, cutoff: float) -> int:
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, boundary.remaining(cutoff))
    os.write(1, LEADER.pack(os.getpid()))
    if os.read(0, 1) != b"s":
        return 2
    workers: dict[int, tuple[Path, subprocess.Popen[bytes]]] = {}
    results: list[int] = []
    with ExitStack() as stack:
        for role in roles(phase):
            boundary.remaining(cutoff)
            work = workspace / role
            for name in ("home", "tmp"):
                (work / name).mkdir(parents=True)
            env = {"HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
                   "PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
            with (work / "pytest.log").open("wb") as log:
                write_json(work / "worker.json", {"state": "starting"})
                child = subprocess.Popen(worker_command(sys.executable, role, work, reference, cutoff),
                                         env=env, stdin=subprocess.DEVNULL, stdout=log,
                                         stderr=subprocess.STDOUT)
            write_json(work / "worker.json", {"state": "started"})
            handle = boundary.open_pidfd(child.pid)
            stack.callback(os.close, handle)
            workers[handle] = (work, child)
        while workers:
            ready, _, _ = select.select(list(workers), [], [], boundary.remaining(cutoff))
            if not ready:
                raise boundary.Deadline("hub workers exceeded cutoff")
            for handle in ready:
                work, child = workers.pop(handle)
                exit_code = child.wait(timeout=boundary.remaining(cutoff))
                write_json(work / "worker.json", {"state": "exited", "exit": exit_code})
                results.append(exit_code)
    return 0 if all(code == 0 for code in results) else 1


def unit_command(python: str, phase: str, workspace: Path, reference: Path, unit: str,
                 budget: Budget) -> list[str]:
    return [
        "/usr/bin/env", "LC_ALL=C", "systemd-run", "--user", "--no-ask-password", "--pipe", "--wait",
        "--collect", "--expand-environment=no", f"--unit={unit}", f"--slice={boundary.SERVICE_SLICE}",
        "--service-type=exec", "--property=KillMode=control-group", "--property=TimeoutStartSec=3s",
        "--property=TimeoutStopSec=2s", f"--property=RuntimeMaxSec={budget.work_remaining():.6f}s",
        f"--working-directory={ROOT}", "/usr/bin/env", "-i", "LC_ALL=C.UTF-8", f"PATH={os.environ['PATH']}",
        python, "-B", "-m", MODULE, "unit", phase, str(workspace), str(reference), str(budget.work_deadline),
    ]


def register_leader(leader: int, group: Path, stack: ExitStack) -> int:
    handle = boundary.open_pidfd(leader)
    stack.callback(os.close, handle)
    boundary.require(boundary.cgroup(leader) == group and Path(f"/proc/{leader}").stat().st_uid == os.getuid(),
                     "unit leader identity mismatch")
    return handle


def emit_worker_state(phase: str, workspace: Path) -> bool:
    passed = True
    for role in roles(phase):
        path = workspace / role / "worker.json"
        value = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"state": "never-launched"}
        state, exit_code = value["state"], value.get("exit")
        boundary.require(state in ("never-launched", "starting", "started", "exited"), "worker state invalid")
        boundary.require(exit_code is None or type(exit_code) is int, "worker exit invalid")
        passed = passed and state == "exited" and exit_code == 0
        print(f"phase={phase} worker={role} state={state} "
              f"raw_exit={exit_code if exit_code is not None else 'unavailable'}", flush=True)
    return passed


def reconcile_candidate(first: WorkerLedger, second: WorkerLedger, serial: WorkerLedger,
                        universe: list[str]) -> ComparisonCounts:
    if first.completed.keys() & second.completed.keys():
        raise EvidenceError("partitions-overlap")
    combined = first.completed | second.completed
    common = combined.keys() & serial.completed.keys()
    disagreements = sum(combined[node] != serial.completed[node] for node in common)
    return ComparisonCounts(len(universe), len(serial.completed), len(combined), len(common), disagreements)


def check_cancellation(signal_fd: int) -> None:
    if select.select([signal_fd], [], [], 0)[0]:
        raise boundary.Cancelled(os.read(signal_fd, 1)[0])


def run_phase(python: str, phase: str, workspace: Path, reference: Path, signal_fd: int,
              manager_root: Path, control: tuple[int, int, Path], universe: list[str] | None = None,
              serial: PhaseResult | None = None) -> PhaseResult:
    budget = Budget(time.monotonic())
    check_cancellation(signal_fd)
    workspace.mkdir()
    unit = f"portsnplugs-comparison-{uuid.uuid4().hex}.service"
    group = manager_root / boundary.SERVICE_SLICE / unit
    events = boundary.CGROUPS / group.relative_to("/") / "cgroup.events"
    command = unit_command(python, phase, workspace, reference, unit, budget)
    proof = boundary.CaseEvidence()
    primary: Exception | None = None
    members: list[int] = []
    with ExitStack() as stack, tempfile.TemporaryFile() as diagnostic:
        channel, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        stack.enter_context(channel)
        stack.enter_context(peer)
        launcher = subprocess.Popen(command, stdin=peer.fileno(), stdout=peer.fileno(), stderr=diagnostic)
        peer.close()
        try:
            proof.stage = "startup"
            boundary.wait_readable(channel.fileno(), signal_fd, budget.work_deadline)
            message = channel.recv(LEADER.size)
            boundary.require(len(message) == LEADER.size, "unit readiness missing")
            leader, = LEADER.unpack(message)
            state = boundary.inspect_unit(unit, budget.work_deadline)
            proof.owned = state.transient
            proof.boundary_conflict = state.boundary != str(group)
            boundary.require(proof.owned and not proof.boundary_conflict, "unexpected unit cgroup")
            boundary.require(boundary.populated(events), "unit cgroup never populated")
            boundary.assert_control(*control, group)
            members.append(register_leader(leader, group, stack))
            launch_fd = boundary.open_pidfd(launcher.pid)
            stack.callback(os.close, launch_fd)
            channel.sendall(b"s")
            proof.stage = "execution"
            boundary.wait_readable(launch_fd, signal_fd, budget.work_deadline)
            proof.launcher = launcher.wait(timeout=min(1, boundary.remaining(budget.deadline)))
            if proof.launcher != 0:
                budget.work_remaining()
                raise boundary.PreflightFailure("unit reported worker failure")
        except boundary.CASE_ERRORS as exc:
            primary = exc

        problems = boundary.settle_case(unit, group, launcher, channel, members, control, proof,
                                        budget.deadline, primary is not None)
        data = os.pread(diagnostic.fileno(), 16 * 1024, 0)
        services = list(boundary.SERVICE_RESULT.finditer(data))
        if len(services) == 1:
            proof.service = services[0].group().removeprefix(b"Finished with result: ").decode("ascii")
        try:
            proof.main = boundary.read_main_status(BytesIO(data)).decode("ascii")
        except boundary.PreflightFailure:
            proof.main = "unavailable"

    workers_ok = emit_worker_state(phase, workspace)
    cleanup_ok = proof.cleanup == "verified"
    workers_complete = primary is None and cleanup_ok and not problems and workers_ok
    serial_ledger = None
    counts = None
    if cleanup_ok and universe is not None:
        try:
            boundary.remaining(budget.deadline)
            ledgers = {role: read_ledger(workspace / role, universe, role, not workers_complete)
                       for role in roles(phase)}
            for role, ledger in ledgers.items():
                report_ledger(role, ledger)
            serial_ledger = ledgers.get("serial")
            if phase == "candidate":
                if serial is None or serial.serial is None:
                    raise EvidenceError("serial-ledger-missing")
                counts = reconcile_candidate(ledgers["first"], ledgers["second"], serial.serial, universe)
        except FAILURES as exc:
            if primary is None:
                proof.stage = "reconciliation"
                primary = exc

    finished = budget.clock()
    if not isinstance(primary, boundary.Cancelled):
        try:
            check_cancellation(signal_fd)
        except boundary.Cancelled as exc:
            proof.stage = "finalization"
            primary = exc
    if primary is None and finished >= budget.deadline:
        proof.stage = "finalization"
        primary = boundary.Deadline("hub phase cutoff reached")
    if isinstance(primary, boundary.Cancelled):
        status = 128 + primary.signum
    elif isinstance(primary, boundary.Deadline):
        status = 142
    elif primary is not None or not workers_complete:
        status = 1
    elif counts is not None and (counts.candidate_complete != counts.reference or counts.disagreements):
        status = 1
    else:
        status = 0
    elapsed = finished - budget.started
    print(f"phase={phase} exit={status} wall={elapsed:.3f} stage={proof.stage} "
          f"error={boundary.failure_label(primary) if primary is not None else 'none'} "
          f"launcher_exit={proof.launcher} service={proof.service} main={proof.main} "
          f"recovery_stop_exit={proof.recovery_stop} cleanup={proof.cleanup} "
          f"cleanup_detail={','.join(problems) if problems else 'none'}", flush=True)
    return PhaseResult(status, cleanup_ok, elapsed, serial_ledger, counts)


def compare(python: str, work: Path, signal_fd: int, manager_root: Path,
            control: tuple[int, int, Path]) -> tuple[PhaseResult, PhaseResult] | None:
    reference = work / "reference-phase" / "reference" / "collection.json"
    universe_result = run_phase(python, "reference", work / "reference-phase", reference,
                                signal_fd, manager_root, control)
    if universe_result.status != 0 or not universe_result.cleanup_verified:
        return None
    universe = read_nodeids(reference)
    print(f"reference_cases={len(universe)} comparison_order=serial,candidate caches=isolated os_cache=shared",
          flush=True)
    serial_phase = work / "serial-phase"
    serial = run_phase(python, "serial", serial_phase, reference, signal_fd, manager_root, control, universe)
    if not serial.cleanup_verified or serial.status not in (0, 142) or serial.serial is None:
        return None
    candidate_phase = work / "candidate-phase"
    candidate = run_phase(python, "candidate", candidate_phase, reference, signal_fd, manager_root, control,
                          universe, serial)
    return serial, candidate


def report_comparison(serial: PhaseResult, candidate: PhaseResult) -> int:
    counts = candidate.counts
    if counts is not None:
        parity = serial.status == candidate.status == 0 and counts.shared_complete == counts.reference
        print(f"comparison reference={counts.reference} serial_complete={counts.serial_complete} "
              f"candidate_complete={counts.candidate_complete} shared_complete={counts.shared_complete} "
              f"disagreements={counts.disagreements} serial_censored={str(serial.status == 142).lower()} "
              f"candidate_censored={str(candidate.status == 142).lower()} parity={str(parity).lower()}", flush=True)
    print(f"timing serial_seconds={serial.seconds:.3f} candidate_seconds={candidate.seconds:.3f}", flush=True)
    return int(candidate.status != 0 or not candidate.cleanup_verified)


def main() -> int:
    started = time.monotonic()
    try:
        image = os.environ.get("ImageVersion", "")
        boundary.require(sys.platform == "linux" and hasattr(os, "pidfd_open") and os.getuid() != 0
                         and os.environ.get("GITHUB_ACTIONS") == "true", "unprivileged hosted Linux required")
        boundary.require(os.environ.get("ImageOS") == "ubuntu24" and re.fullmatch(r"[0-9.]+", image) is not None,
                         "Ubuntu 24.04 runner image unavailable")
        boundary.require((boundary.CGROUPS / "cgroup.controllers").is_file(), "cgroup v2 required")
        manager = boundary.manager("show", "--property=ControlGroup", "--value", deadline=started + 10)
        manager_root = Path(os.fsdecode(manager.stdout).strip())
        boundary.require(manager.returncode == 0 and manager_root.is_absolute() and len(manager_root.parts) > 1
                         and ".." not in manager_root.parts, "user service manager unavailable")
        print(f"image=ubuntu24/{image} phase_budget={PHASE_SECONDS} cleanup_reserve={CLEANUP_SECONDS}", flush=True)
        with ExitStack() as stack:
            with tempfile.TemporaryDirectory(prefix="portsnplugs-comparison-") as directory:
                work = Path(directory)
                dependencies = work / "dependencies"
                dependencies.mkdir()
                prepared = subprocess.run(["scripts/check"], check=False, timeout=720, env={
                    **os.environ, "PORTSNPLUGS_HOSTED_HUB_COMPARISON": "prepare",
                    "PORTSNPLUGS_COMPARISON_WORK": str(dependencies),
                })
                boundary.require(prepared.returncode == 0, f"portable preparation exit={prepared.returncode}")
                print(f"comparison_preparation_seconds={time.monotonic() - started:.3f}", flush=True)
                signal_fd, write_fd = os.pipe()
                stack.callback(os.close, signal_fd)
                stack.callback(os.close, write_fd)
                os.set_blocking(write_fd, False)
                stack.callback(signal.set_wakeup_fd, signal.set_wakeup_fd(write_fd))
                for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                    stack.callback(signal.signal, signum, signal.signal(signum, boundary.record_signal))
                control = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import signal; signal.pause()"],
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    handle = boundary.open_pidfd(control.pid)
                    stack.callback(os.close, handle)
                    outside = (control.pid, handle, boundary.cgroup(control.pid))
                    phases = compare(str(dependencies / "venv/bin/python"), work, signal_fd, manager_root, outside)
                finally:
                    control.terminate()
                    control_exit = control.wait(timeout=2)
                    print(f"outside_control_exit={control_exit}", flush=True)
                    boundary.require(control_exit == -signal.SIGTERM, "outside control terminated unexpectedly")
            check_cancellation(signal_fd)
            result = report_comparison(*phases) if phases is not None else 1
            print(f"comparison_exit={result} source_check_seconds={time.monotonic() - started:.3f}", flush=True)
            return result
    except FAILURES as exc:
        label = str(exc) if isinstance(exc, EvidenceError) else boundary.failure_label(exc)
        print(f"comparison_exit=1 error={label} source_check_seconds={time.monotonic() - started:.3f}", flush=True)
        return 1


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] in ("unit", "worker"):
        function = execute_unit if sys.argv[1] == "unit" else execute_worker
        try:
            sys.exit(function(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), float(sys.argv[5])))
        except FAILURES as error:
            print(boundary.failure_label(error), file=sys.stderr)
            sys.exit(1)
    sys.exit(main())
