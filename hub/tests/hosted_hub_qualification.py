import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from hub.tests import hosted_hub_boundary as boundary
from hub.tests import hosted_hub_comparison as comparison
from hub.tests.hosted_hub_evidence import EvidenceError, read_nodeids, selection

REPOSITORY = "simonliu99/portsnplugs"
WORKFLOW = ".github/workflows/hosted-hub-qualification.yml"
BRANCH = "test/91-hosted-qualification"
BASE = "c9dd8ca755cbb1307ef800b0ce3bab2718b41fe9"
FROZEN = ("2d76ae1a250100a1156975ad898621b3dec17dab", "e6256d72d7e37aff2dfc78c262674f2849fb18e3")
IMAGE = "20261129.29.1"
PYTHON = (3, 13, 18)
NODE = "v22.23.5"
PYTEST = "9.0.3"
CASES = (822, 327, 495)
PRIOR_CANDIDATE = 268.837
PRIOR_SERIAL_CUTOFF = 410.030
CHARGED_LIMIT = 360
MINIMUM_SAVING = 30
PREPARE_SECONDS = 240
COLLECTION_SECONDS = 30
FINAL_SECONDS = 15
FAILURES = comparison.FAILURES + (TypeError,)
LOCKS = {
    "hub/requirements-dev.lock": "978c038dd49e5f6125ae7cbf098365ea05129ba34398986748b6f2dece312c8f",
    "hub/requirements.lock": "a2a8e9f42f614d3904adb6988842d4ae3ae06dc3653af9311b1703be686e0bfc",
    "web/package-lock.json": "9d3c9092f84872836d3147cb43bcec2f7fa6fffd7795e889c6e000c88bd7b130",
    "web/playwright-browsers.tsv": "1ea2b27b22ff1a16b3ee27894994087dd18ec2f44be902bd0680ef069a67ff73",
}
PORTABLE_PREPARATION = ("python-env", "python-deps", "web-deps", "hub-lint", "hub-types",
                        "web-lint", "web-types", "api-types", "bash-statements")
PREPARE = """
import os
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

work = Path(sys.argv[1])
signal.setitimer(signal.ITIMER_REAL, max(0.000001, float(sys.argv[2]) - time.monotonic()))
os.write(1, struct.pack("!I", os.getpid()))
if os.read(0, 1) != b"s":
    raise SystemExit(2)
for name in ("home", "tmp", "dependencies"):
    (work / name).mkdir()
os.environ.update(
    HOME=str(work / "home"), TMPDIR=str(work / "tmp"), GITHUB_ACTIONS="true",
    PORTSNPLUGS_HOSTED_HUB_COMPARISON="prepare",
    PORTSNPLUGS_COMPARISON_WORK=str(work / "dependencies"),
    PYTHONDONTWRITEBYTECODE="1",
)
os.close(0)
with (work / "portable.log").open("wb") as output:
    os.dup2(output.fileno(), 1)
    os.dup2(output.fileno(), 2)
    result = subprocess.run(["scripts/check"], stdin=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise SystemExit(result.returncode)
python = work / "dependencies/venv/bin/python"
os.execv(python, [str(python), "-I", "-B", "-c", sys.argv[3], str(python.parent.parent), *sys.argv[4:]])
"""
VERIFY_VENV = """
import json
import sys
from importlib.metadata import version
from pathlib import Path

expected = tuple(map(int, sys.argv[2].split(".")))
if (Path(sys.prefix) != Path(sys.argv[1]) or Path(sys.executable) != Path(sys.argv[1]) / "bin/python"
        or sys.version_info[:3] != expected or version("pytest") != sys.argv[3]):
    raise SystemExit(1)
print("frozen_venv=" + json.dumps({"python": sys.argv[2], "pytest": sys.argv[3]}))
"""


@dataclass(frozen=True)
class Opening:
    driver: Path
    frozen: Path
    driver_identity: tuple[str, str]


def checked_command(root: Path, *argv: str, deadline: float) -> str:
    result = subprocess.run(argv, cwd=root, check=True, capture_output=True, text=True,
                            timeout=min(4, boundary.remaining(deadline)))
    return result.stdout.strip()


def checkout_identity(root: Path, deadline: float) -> tuple[str, str]:
    output = checked_command(root, "git", "rev-parse", "--show-toplevel", "HEAD", "HEAD^{tree}", deadline=deadline)
    top, commit, tree = output.splitlines()
    boundary.require(top == str(root), "checkout root mismatch")
    return commit, tree


def require_clean(root: Path, deadline: float) -> None:
    boundary.require(not checked_command(root, "git", "status", "--porcelain=v1", "--untracked-files=all",
                                         "--ignore-submodules=none", "--ignored=matching", deadline=deadline),
                     "checkout has local artifacts or changes")


def reviewed_field(body: str, field: str) -> str:
    candidates = [line for line in body.splitlines() if line.lstrip().casefold().startswith(field.casefold())]
    boundary.require(len(candidates) == 1, "reviewed field missing or duplicate")
    match = re.fullmatch(field + r"=([0-9a-f]{40})", candidates[0])
    if match is None:
        raise boundary.PreflightFailure("reviewed field malformed")
    return match[1]


def verify_opening(deadline: float) -> Opening:
    env = os.environ
    boundary.require(sys.platform == "linux" and hasattr(os, "pidfd_open") and os.getuid() != 0
                     and env.get("GITHUB_ACTIONS") == "true"
                     and env.get("RUNNER_ENVIRONMENT") == "github-hosted", "unprivileged hosted Linux required")
    boundary.require(env.get("ImageOS") == "ubuntu24" and env.get("ImageVersion") == IMAGE
                     and platform.machine() == "x86_64", "runner image or architecture changed")
    boundary.require(env.get("GITHUB_EVENT_NAME") == "pull_request" and env.get("GITHUB_RUN_ATTEMPT") == "1"
                     and env.get("GITHUB_REPOSITORY") == REPOSITORY
                     and env.get("GITHUB_WORKFLOW_REF", "").partition("@")[0] == f"{REPOSITORY}/{WORKFLOW}",
                     "workflow or attempt mismatch")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pr = event["pull_request"]
    head, base = pr["head"], pr["base"]
    boundary.require(event["action"] == "opened" and event["sender"]["login"] == "simonliu99"
                     and pr["draft"] is True and head["repo"]["full_name"] == REPOSITORY
                     and base["repo"]["full_name"] == REPOSITORY
                     and head["ref"] == BRANCH and base["ref"] == "master" and base["sha"] == BASE,
                     "opening payload mismatch")
    body = pr["body"]
    boundary.require(isinstance(body, str), "opening body missing")
    identity = (reviewed_field(body, "Reviewed-Driver-Commit"), reviewed_field(body, "Reviewed-Driver-Tree"))
    boundary.require(identity[0] == head["sha"], "opening head mismatch")
    workspace = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    driver, frozen = workspace / "driver", workspace / "frozen"
    boundary.require(driver == comparison.ROOT
                     and all(root.resolve(strict=True) == root for root in (driver, frozen)),
                     "checkouts must occupy their designated roots")
    for root, expected in ((driver, identity), (frozen, FROZEN)):
        boundary.require(checkout_identity(root, deadline) == expected, "checkout identity mismatch")
        require_clean(root, deadline)
    for path, digest in LOCKS.items():
        boundary.require(hashlib.sha256((frozen / path).read_bytes()).hexdigest() == digest, "frozen lock mismatch")
        print(f"lock={path} sha256={digest}", flush=True)
    report_identities(identity)
    print(f"image=ubuntu24/{IMAGE} arch=x86_64 cpus={os.cpu_count()} load={os.getloadavg()}", flush=True)
    return Opening(driver, frozen, identity)


def report_identities(identity: tuple[str, str]) -> None:
    print(f"driver_revision={identity[0]} driver_tree={identity[1]} "
          f"frozen_revision={FROZEN[0]} frozen_tree={FROZEN[1]}", flush=True)


def report_preparation(preparation: Path, complete: bool) -> None:
    log = preparation / "portable.log"
    lines = log.read_text(encoding="utf-8", errors="replace").splitlines() if log.is_file() else []
    steps = []
    for line in lines:
        match = re.match(r"([a-z-]+) exit=([0-9]+) last=", line)
        if match and match[1] in PORTABLE_PREPARATION:
            steps.append((match[1], match[2]))
            print(f"preparation_step={match[1]} exit={match[2]}", flush=True)
    expected = "frozen_venv=" + json.dumps({"python": ".".join(map(str, PYTHON)), "pytest": PYTEST})
    if complete:
        boundary.require(steps == [(step, "0") for step in PORTABLE_PREPARATION]
                         and lines[-1:] == [expected], "preparation evidence incomplete")
        print(expected, flush=True)


@dataclass(frozen=True)
class Supervisor:
    root: Path
    work: Path
    signal_fd: int
    manager_root: Path
    control: tuple[int, int, Path]

    def phase(self, name: str, python: str, seconds: int, universe: list[str] | None = None) -> comparison.PhaseResult:
        budget = comparison.Budget(time.monotonic(), clock=time.monotonic, seconds=seconds)
        directory = self.work / name
        reference = self.work / "reference/reference/collection.json"
        if name == "prepare":
            child = [python, "-I", "-B", "-c", PREPARE, str(directory), str(budget.work_deadline),
                     VERIFY_VENV, ".".join(map(str, PYTHON)), PYTEST]
        else:
            child = [python, "-B", "-m", comparison.MODULE, "unit", name, str(directory), str(reference),
                     str(budget.work_deadline)]
        return comparison.run_phase(self.root, child, name, directory, self.signal_fd, self.manager_root,
                                    self.control, budget, universe)

    def measure(self) -> tuple[float, float, comparison.PhaseResult, comparison.PhaseResult, list[str]]:
        prepare = self.phase("prepare", sys.executable, PREPARE_SECONDS)
        report_preparation(self.work / "prepare", phase_passed(prepare))
        require_phase("prepare", prepare)
        python = str(self.work / "prepare/dependencies/venv/bin/python")

        collection_started = time.monotonic()
        require_phase("reference", self.phase("reference", python, COLLECTION_SECONDS))
        reference = self.work / "reference/reference"
        universe = read_nodeids(reference / "collection.json")
        session = json.loads((reference / "session.json").read_text(encoding="utf-8"))
        boundary.require(type(session["exit"]) is int and session["exit"] == 0, "reference session exit invalid")
        counts = (len(universe), len(selection(universe, "first")), len(selection(universe, "second")))
        boundary.require(counts == CASES, "frozen collection counts changed")
        boundary.remaining(collection_started + COLLECTION_SECONDS)
        collection_seconds = time.monotonic() - collection_started
        print(f"reference_cases={counts[0]} first={counts[1]} second={counts[2]} "
              "qualification_order=candidate,serial caches=isolated os_cache=shared", flush=True)
        candidate = self.phase("candidate", python, comparison.PHASE_SECONDS, universe)
        require_phase("candidate", candidate)
        serial = self.phase("serial", python, comparison.PHASE_SECONDS, universe)
        require_phase("serial", serial)
        return prepare.seconds, collection_seconds, candidate, serial, universe


def phase_passed(result: comparison.PhaseResult) -> bool:
    return result.status == 0 and result.cleanup_verified


def require_phase(name: str, result: comparison.PhaseResult) -> None:
    boundary.require(result.cleanup_verified, f"{name} cleanup unproven")
    if result.status == 142:
        raise boundary.Deadline(f"{name} censored")
    boundary.require(result.status == 0, f"{name} failed")


def reconcile(candidate: comparison.PhaseResult, serial: comparison.PhaseResult, universe: list[str]) -> None:
    counts = comparison.reconcile_candidate(candidate.ledgers["first"], candidate.ledgers["second"],
                                            serial.ledgers["serial"], universe)
    print(f"qualification reference={counts.reference} serial_complete={counts.serial_complete} "
          f"candidate_complete={counts.candidate_complete} shared_complete={counts.shared_complete} "
          f"disagreements={counts.disagreements}", flush=True)
    if (counts.reference != counts.serial_complete or counts.reference != counts.candidate_complete
            or counts.reference != counts.shared_complete or counts.disagreements):
        raise EvidenceError("outcome-parity-failed")


def cleanup(opening: Opening, work: Path, deadline: float) -> None:
    try:
        boundary.require(checkout_identity(opening.frozen, deadline) == FROZEN, "frozen checkout changed after execution")
        try:
            boundary.require(checkout_identity(opening.driver, deadline) == opening.driver_identity,
                             "driver checkout changed after execution")
            for root in (opening.driver, opening.frozen):
                checked_command(root, "git", "diff", "--quiet", "HEAD", "--", deadline=deadline)
        finally:
            checked_command(opening.frozen, "git", "clean", "-fdx", "--", deadline=deadline)
            require_clean(opening.frozen, deadline)
    finally:
        shutil.rmtree(work)
    require_clean(opening.driver, deadline)
    boundary.require(not work.exists(), "qualification scratch remains")
    report_identities(opening.driver_identity)


def run(opening: Opening, started: float) -> None:
    boundary.require(sys.version_info[:3] == PYTHON
                     and checked_command(opening.frozen, "node", "--version", deadline=started + 10) == NODE,
                     "host toolchain changed")
    print(f"host_python={'.'.join(map(str, PYTHON))} node={NODE}", flush=True)
    boundary.require((boundary.CGROUPS / "cgroup.controllers").is_file(), "cgroup v2 required")
    manager = boundary.manager("show", "--property=ControlGroup", "--value", deadline=started + 10)
    manager_root = Path(os.fsdecode(manager.stdout).strip())
    boundary.require(manager.returncode == 0 and manager_root.is_absolute() and len(manager_root.parts) > 1
                     and ".." not in manager_root.parts, "user service manager unavailable")

    with ExitStack() as stack:
        signal_fd, write_fd = os.pipe()
        stack.callback(os.close, signal_fd)
        stack.callback(os.close, write_fd)
        os.set_blocking(write_fd, False)
        stack.callback(signal.set_wakeup_fd, signal.set_wakeup_fd(write_fd))
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            stack.callback(signal.signal, signum, signal.signal(signum, boundary.record_signal))
        comparison.check_cancellation(signal_fd)

        work = Path(tempfile.mkdtemp(prefix="portsnplugs-qualification-"))
        finalizing: float | None = None
        try:
            control = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import signal; signal.pause()"],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                handle = boundary.open_pidfd(control.pid)
                stack.callback(os.close, handle)
                supervisor = Supervisor(opening.frozen, work, signal_fd, manager_root,
                                        (control.pid, handle, boundary.cgroup(control.pid)))
                initialization = time.monotonic() - started
                prepare, collection, candidate, serial, universe = supervisor.measure()
                finalizing = time.monotonic()
                reconcile(candidate, serial, universe)
                reconciliation_seconds = time.monotonic() - finalizing
            finally:
                if finalizing is None:
                    finalizing = time.monotonic()
                control.terminate()
                control_exit = control.wait(timeout=2)
                print(f"outside_control_exit={control_exit}", flush=True)
                boundary.require(control_exit == -signal.SIGTERM, "outside control terminated unexpectedly")
        finally:
            deadline = (time.monotonic() if finalizing is None else finalizing) + FINAL_SECONDS
            cleanup(opening, work, deadline)
            print("scratch_cleanup=verified", flush=True)

        charged = candidate.seconds + initialization + collection + reconciliation_seconds
        print(f"timing preparation_seconds={prepare:.3f} initialization_seconds={initialization:.3f} "
              f"collection_seconds={collection:.3f} reconciliation_seconds={reconciliation_seconds:.3f} "
              f"candidate_seconds={candidate.seconds:.3f} charged_seconds={charged:.3f} serial_seconds={serial.seconds:.3f} "
              f"candidate_source_seconds={prepare + charged:.3f} serial_source_seconds={prepare + serial.seconds:.3f} "
              f"prior_order=serial,candidate prior_candidate_seconds={PRIOR_CANDIDATE:.3f} "
              f"prior_serial_censored_seconds={PRIOR_SERIAL_CUTOFF:.3f}", flush=True)
        boundary.require(charged <= CHARGED_LIMIT and serial.seconds - charged >= MINIMUM_SAVING
                         and PRIOR_CANDIDATE <= CHARGED_LIMIT
                         and PRIOR_SERIAL_CUTOFF - PRIOR_CANDIDATE >= MINIMUM_SAVING, "timing margin missed")
        boundary.remaining(deadline)
        comparison.check_cancellation(signal_fd)
        print("qualification_exit=0 parity=true scratch_cleanup=verified", flush=True)


def main(mode: str) -> int:
    started = time.monotonic()
    try:
        opening = verify_opening(started + 10)
        if mode == "precheck":
            print("qualification_precheck=passed", flush=True)
        else:
            run(opening, started)
        return 0
    except FAILURES as exc:
        error = str(exc) if isinstance(exc, EvidenceError) else boundary.failure_label(exc)
        field = "qualification_precheck_exit" if mode == "precheck" else "qualification_exit"
        print(f"{field}=1 error={error}", flush=True)
        return 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("precheck", "run"):
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
