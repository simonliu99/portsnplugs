import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import IO

import pytest

from hub.tests import hosted_hub_boundary as hub_boundary
from hub.tests import hosted_hub_comparison as comparison
from hub.tests import hosted_hub_qualification as qualification
from hub.tests.hosted_hub_evidence import (
    EvidenceError,
    read_ledger,
    read_nodeids,
    report_ledger,
    write_json,
)
from scripts import sequence_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
SHA, TREE = "1" * 40, "2" * 40


def test_hosted_comparison_collection_and_reports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "frozen"
    tests = root / "hub/tests"
    tests.mkdir(parents=True)
    for directory in (tests.parent, tests):
        (directory / "__init__.py").touch()
    for path in (ROOT / "hub/tests").glob("hosted_hub_*.py"):
        shutil.copyfile(path, tests / path.name)
    (tests.parent / "source_sentinel.py").write_text("SOURCE = 'frozen'\n")
    driver_hub = tmp_path / "driver/hub"
    driver_hub.mkdir(parents=True)
    (driver_hub / "source_sentinel.py").write_text("SOURCE = 'driver'\n")
    marker = "synthetic-private-comparison-marker"
    (tests / "test_inventory_http.py").write_text(
        "import pytest\n"
        "from hub.source_sentinel import SOURCE\n\n"
        "@pytest.mark.parametrize('value', (1, 2))\n"
        "def test_added_parameter(value):\n"
        "    assert SOURCE == 'frozen'\n"
        f"    print({marker!r})\n"
        "    assert value == 1\n"
    )
    (tests / "test_inventory_write.py").write_text(
        "import pytest\n\n"
        "@pytest.fixture\n"
        "def teardown():\n"
        "    yield\n"
        "    assert False\n\n"
        "def test_teardown(teardown):\n"
        "    pass\n\n"
        "@pytest.mark.skip\n"
        "def test_skipped():\n"
        "    pass\n"
    )
    (tests / "test_inventory_z_added.py").write_text("def test_added_module():\n    pass\n")
    ref = tmp_path / "reference" / "collection.json"
    ledgers = {}
    for role, expected_exit in (("reference", 0), ("serial", 1), ("first", 1), ("second", 1)):
        workspace = tmp_path / role
        workspace.mkdir()
        args = comparison.worker_command(sys.executable, role, workspace, ref, comparison.time.monotonic() + 45)
        env = {name: os.environ[name] for name in ("HOME", "PATH") if name in os.environ}
        result = run(*args, cwd=root, env=env)
        assert result.returncode == expected_exit, result.stdout + result.stderr
        if role == "reference":
            assert read_nodeids(ref) == [
                "hub/tests/test_inventory_http.py::test_added_parameter[1]",
                "hub/tests/test_inventory_http.py::test_added_parameter[2]",
                "hub/tests/test_inventory_write.py::test_teardown",
                "hub/tests/test_inventory_write.py::test_skipped",
                "hub/tests/test_inventory_z_added.py::test_added_module",
            ]
            continue
        visible = result.stdout + result.stderr
        if role in ("serial", "first"):
            assert marker in visible
        ledgers[role] = read_ledger(workspace, read_nodeids(ref), role, True)
        report_ledger(role, ledgers[role])
    assert ledgers["serial"].completed == ledgers["first"].completed | ledgers["second"].completed
    assert ledgers["first"].phase_counts["call", "failed"] == 1
    assert ledgers["second"].phase_counts["teardown", "failed"] == 1
    assert ledgers["second"].phase_counts["setup", "skipped"] == 1
    assert marker not in capsys.readouterr().out


@pytest.mark.parametrize(("mutation", "failure"), [
    ("missing-id", "collection-order-or-coverage"),
    ("duplicate-id", "collection-duplicate"),
    ("missing-teardown", "protocol-incomplete"),
    ("duplicate-setup", "protocol-phase-invalid"),
    ("replayed-node", "protocol-order-or-duplicate"),
])
def test_hosted_comparison_refuses_invalid_evidence(tmp_path: Path, mutation: str, failure: str) -> None:
    first = "hub/tests/test_inventory_http.py::test_first"
    second = "hub/tests/test_inventory_write.py::test_second"
    nodes = [first, second]
    collection = {"missing-id": [first], "duplicate-id": [first, first]}.get(mutation, nodes)
    write_json(tmp_path / "collection.json", collection)
    write_json(tmp_path / "session.json", {"exit": 0, "ledger_seconds": 0.01})
    phases = ("setup", "call", "teardown")
    records = [(node, phase, "passed", 0.01) for node in nodes for phase in phases]
    if mutation == "missing-teardown":
        records.pop()
    if mutation == "duplicate-setup":
        records.insert(1, records[0])
    if mutation == "replayed-node":
        first_node_end = len(phases)
        records[first_node_end:first_node_end] = records[:first_node_end]
    (tmp_path / "outcomes.jsonl").write_text("".join(json.dumps(record) + "\n" for record in records))
    with pytest.raises(EvidenceError) as rejection:
        read_ledger(tmp_path, nodes, "serial", False)
    assert str(rejection.value) == failure


def test_hosted_comparison_workers_share_cutoff(tmp_path: Path) -> None:
    ticks = iter((102.0, 504.0, 511.0))
    budget = comparison.Budget(100.0, lambda: next(ticks))
    first = comparison.worker_command(sys.executable, "first", tmp_path, tmp_path, budget.work_deadline)
    assert budget.work_remaining() == 408.0
    second = comparison.worker_command(sys.executable, "second", tmp_path, tmp_path, budget.work_deadline)
    assert first[-1] == second[-1] == "510.0"
    assert budget.work_remaining() == 6.0
    with pytest.raises(hub_boundary.Deadline, match="work cutoff reached"):
        budget.work_remaining()
    assert budget.deadline == 520.0


@pytest.mark.parametrize(("reason", "expected"), [("cancel", 143), ("deadline", 142)])
def test_hosted_comparison_stops_and_checks_ready_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    reason: str, expected: int,
) -> None:
    manager_root = Path("/user.slice/user-1001.slice/user@1001.service")
    control_group = Path("/runner.scope")
    cgroups = tmp_path / "cgroups"
    work = tmp_path / "candidate"
    trace: list[str] = []
    cutoffs: list[float] = []
    unit = ""
    group = Path()
    fd = -1
    events = cgroups / "uninitialized"
    stopped = False

    class Launcher:
        pid = 19

        def poll(self) -> None:
            return None

        def kill(self) -> None:
            trace.append("launcher-killed")

        def wait(self, timeout: float) -> int:
            assert timeout > 0
            trace.append("launcher-reaped")
            return -9

    with ExitStack() as stack:
        outside_r, outside_w = os.pipe()
        stack.callback(os.close, outside_r)
        stack.callback(os.close, outside_w)
        member_r, member_w = os.pipe()
        stack.callback(os.close, member_r)
        writer = stack.enter_context(os.fdopen(member_w, "wb"))

        def launch(command: list[str], *, stdin: int, stdout: int, stderr: IO[bytes]) -> Launcher:
            nonlocal unit, group, fd, events
            assert stdin == stdout and command[command.index("--user") + 1] == "--no-ask-password"
            assert "--property=KillMode=control-group" in command
            unit = next(arg.removeprefix("--unit=") for arg in command if arg.startswith("--unit="))
            group = manager_root / hub_boundary.SERVICE_SLICE / unit
            events = cgroups / group.relative_to("/") / "cgroup.events"
            events.parent.mkdir(parents=True)
            events.write_text("populated 1\nfrozen 0\n")
            fd = os.dup(stdout)
            stack.callback(os.close, fd)
            os.write(fd, comparison.LEADER.pack(17))
            os.write(stderr.fileno(), b"unpublished synthetic process data\n")
            return Launcher()

        def inspect(name: str, _deadline: float) -> hub_boundary.UnitState:
            assert name == unit and unit
            return hub_boundary.UnitState(True, stopped, str(group), "unavailable")

        def stop(name: str, _deadline: float) -> str:
            nonlocal stopped
            assert name == unit and not stopped
            trace.append("unit-stopped")
            stopped = True
            writer.close()
            events.write_text("populated 0\nfrozen 0\n")
            return "0"

        def wait_readable(_fd: int, _signal_fd: int, deadline: float) -> None:
            cutoffs.append(deadline)
            if len(cutoffs) == 1:
                return
            assert os.read(fd, 1) == b"s"
            (work / "first").mkdir()
            write_json(work / "first" / "worker.json", {"state": "started"})
            trace.append("first-started")
            if reason == "cancel":
                raise hub_boundary.Cancelled(signal.SIGTERM)
            raise hub_boundary.Deadline("hub work cutoff reached")

        pair = socket.socketpair
        monkeypatch.setattr(socket, "socketpair", lambda **_: pair())
        monkeypatch.setattr(subprocess, "Popen", launch)
        monkeypatch.setattr(hub_boundary, "CGROUPS", cgroups)
        monkeypatch.setattr(hub_boundary, "wait_readable", wait_readable)
        monkeypatch.setattr(hub_boundary, "inspect_unit", inspect)
        monkeypatch.setattr(hub_boundary, "stop_unit", stop)
        monkeypatch.setattr(hub_boundary, "open_pidfd", lambda _pid: os.dup(outside_r))
        monkeypatch.setattr(hub_boundary, "cgroup", lambda _pid: control_group)
        monkeypatch.setattr(comparison, "register_leader", lambda _pid, _group, _stack: member_r)
        result = comparison.run_phase(ROOT, [sys.executable], "candidate", work, outside_r,
                                      manager_root, (8, outside_r, control_group),
                                      comparison.Budget(comparison.time.monotonic()))
    assert cutoffs[0] == cutoffs[1]
    assert trace == ["first-started", "launcher-killed", "launcher-reaped", "unit-stopped"]
    assert result.status == expected and result.cleanup_verified
    output = capsys.readouterr().out
    assert "worker=first state=started raw_exit=unavailable" in output
    assert "worker=second state=never-launched raw_exit=unavailable" in output
    assert "unpublished synthetic process data" not in output


@pytest.fixture
def opening_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, Path, dict[str, object]]:
    driver, frozen = tmp_path / "driver", tmp_path / "frozen"
    for root, marker in ((driver, "driver"), (frozen, "frozen")):
        (root / "hub/tests").mkdir(parents=True)
        (root / "hub/tests/test_inventory_http.py").write_text(f"SOURCE = {marker!r}\n")
    for path in qualification.LOCKS:
        target = frozen / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target)
    receipt = {
        "action": "opened", "sender": {"login": "simonliu99"}, "pull_request": {
            "draft": True,
            "body": f"Reviewed-Driver-Commit={SHA}\nReviewed-Driver-Tree={TREE}\n",
            "head": {"sha": SHA, "ref": "test/91-hosted-qualification", "repo": {"full_name": qualification.REPOSITORY}},
            "base": {"sha": qualification.BASE, "ref": "master", "repo": {"full_name": qualification.REPOSITORY}},
        },
    }
    payload = tmp_path / "opening.json"
    env = {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "ImageOS": "ubuntu24",
        "ImageVersion": "20261129.29.1", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_REPOSITORY": qualification.REPOSITORY, "GITHUB_EVENT_PATH": str(payload),
        "GITHUB_WORKFLOW_REF": f"{qualification.REPOSITORY}/{qualification.WORKFLOW}@refs/pull/99/merge",
        "GITHUB_WORKSPACE": str(tmp_path),
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(qualification, "sys", SimpleNamespace(
        platform="linux", executable=sys.executable, version_info=(3, 13, 18),
    ))
    monkeypatch.setattr(qualification.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(os, "getuid", lambda: 1001)
    monkeypatch.setattr(os, "pidfd_open", lambda _: -1, raising=False)
    monkeypatch.setattr(comparison, "ROOT", driver)
    return driver, frozen, receipt


@pytest.mark.parametrize(("mutation", "diagnostic"), [
    ("missing", "reviewed-field-missing-or-duplicate"),
    ("duplicate", "reviewed-field-missing-or-duplicate"),
    ("malformed", "reviewed-field-malformed"),
    ("changed-head", "opening-head-mismatch"),
    ("changed-tree", "checkout-identity-mismatch"),
    ("wrong-checkout", "checkout-identity-mismatch"),
    ("changed-image", "runner-image-or-architecture-changed"),
    ("wrong-sender", "opening-payload-mismatch"),
    ("reopened", "opening-payload-mismatch"),
])
def test_hosted_qualification_refuses_opening(
    opening_fixture: tuple[Path, Path, dict[str, object]],
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mutation: str, diagnostic: str,
) -> None:
    driver, frozen, receipt = opening_fixture
    pr = receipt["pull_request"]
    assert isinstance(pr, dict)
    if mutation in ("missing", "duplicate", "malformed", "changed-head", "changed-tree"):
        commit = f"Reviewed-Driver-Commit={SHA}"
        tree = f"Reviewed-Driver-Tree={TREE}"
        pr["body"] = {
            "missing": commit, "duplicate": f"{commit}\n{tree}\n{tree}", "malformed": f"{commit}\n {tree}",
            "changed-head": f"Reviewed-Driver-Commit={'3' * 40}\n{tree}",
            "changed-tree": f"{commit}\nReviewed-Driver-Tree={'3' * 40}",
        }[mutation]
    if mutation == "changed-image":
        monkeypatch.setenv("ImageVersion", "20261201.1")
    if mutation == "wrong-sender":
        receipt["sender"] = {"login": "synthetic-other"}
    if mutation == "reopened":
        receipt["action"] = "reopened"
    write_json(driver.parent / "opening.json", receipt)
    identity = frozen if mutation == "wrong-checkout" else driver
    monkeypatch.setattr(qualification, "checkout_identity",
                        lambda root, _: (SHA, TREE) if root == identity else qualification.FROZEN)
    monkeypatch.setattr(qualification, "require_clean", lambda *_: None)
    launches: list[str] = []
    monkeypatch.setattr(qualification, "run", lambda *_: launches.append("preparation"))
    exit_code = qualification.main("run")
    assert exit_code == 1
    assert launches == []
    assert capsys.readouterr().out == f"qualification_exit=1 error={diagnostic}\n"


@pytest.mark.parametrize(("event", "expected_exit", "diagnostic"), [
    ("complete", 0, "parity=true"),
    ("censored-serial", 1, "error=serial-censored"),
    ("session-exit", 1, "error=candidate-failed"),
    ("unterminated-row", 1, "error=candidate-failed"),
    ("opposite-outcome", 1, "error=outcome-parity-failed"),
    ("missing-collection", 1, "error=candidate-failed"),
    ("duplicate-collection", 1, "error=candidate-failed"),
    ("missing-teardown", 1, "error=candidate-failed"),
    ("failed-call", 1, "error=candidate-failed"),
    ("failed-teardown", 1, "error=candidate-failed"),
    ("prep-cancel", 1, "error=prepare-failed"),
    ("ready-cancel", 1, "error=candidate-failed"),
    ("final-cancel", 1, "error=cancellation-signal=15"),
    ("timing", 1, "error=timing-margin-missed"),
])
def test_hosted_qualification_terminal(
    opening_fixture: tuple[Path, Path, dict[str, object]],
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    event: str, expected_exit: int, diagnostic: str,
) -> None:
    driver, frozen, receipt = opening_fixture
    first = "hub/tests/test_inventory_http.py::test_first"
    second = "hub/tests/test_inventory_added.py::test_parameter[new]"
    last = "hub/tests/test_inventory_write.py::test_last"
    universe = [second, first, last]
    selections = {"reference": universe, "serial": universe, "first": [second, first], "second": [last]}
    manager_root = Path("/user.slice/user-1001.slice/user@1001.service")
    outside_group = Path("/runner.scope")
    cgroups = driver.parent / "cgroups"
    cgroups.mkdir()
    (cgroups / "cgroup.controllers").touch()
    write_json(driver.parent / "opening.json", receipt)
    now = 100.0
    signal_write = -1
    peer_fd = -1
    launcher_fd = -1
    phase = ""
    unit_path = Path()
    launch_work = Path()
    events: list[str] = []
    private = "synthetic-private-qualification-marker"

    def wakeup(fd: int) -> int:
        nonlocal signal_write
        old, signal_write = signal_write, fd
        return old

    class Outside:
        pid = 8

        def terminate(self) -> None:
            events.append("outside-stop")

        def wait(self, timeout: float) -> int:
            assert timeout == 2
            return -signal.SIGTERM

    class Launcher:
        pid = 19

        def wait(self, timeout: float) -> int:
            assert timeout > 0
            return 0

    def launch(command: list[str], *, stdin: int, stdout: int, stderr: IO[bytes] | int) -> Launcher | Outside:
        nonlocal phase, unit_path, peer_fd, launch_work
        if command[0] == sys.executable:
            assert command[-1] == "import signal; signal.pause()"
            return Outside()
        root = Path(next(arg.removeprefix("--working-directory=") for arg in command
                         if arg.startswith("--working-directory=")))
        if "-m" in command:
            phase, directory, reference, cutoff = command[-4:]
            assert reference == str(launch_work / "reference/reference/collection.json")
            assert command[command.index("-m") - 2] == str(launch_work / "prepare/dependencies/venv/bin/python")
            assert command[-6] == comparison.MODULE
        else:
            phase, directory, cutoff = "prepare", command[-5], command[-4]
            assert '["scripts/check"]' in command[-6]
            launch_work = Path(directory).parent
        events.append(f"launch:{phase}")
        assert (root / "hub/tests/test_inventory_http.py").read_text() == "SOURCE = 'frozen'\n"
        seconds = {"prepare": 240, "reference": 30}.get(phase, 420)
        assert stdin == stdout and float(cutoff) == now + seconds - 10
        unit = next(arg.removeprefix("--unit=") for arg in command if arg.startswith("--unit="))
        unit_path = manager_root / hub_boundary.SERVICE_SLICE / unit
        peer_fd = os.dup(stdout)
        stack.callback(os.close, peer_fd)
        os.write(peer_fd, comparison.LEADER.pack(17))
        assert not isinstance(stderr, int)
        os.write(stderr.fileno(), private.encode())
        if phase == "prepare":
            (Path(directory) / "portable.log").write_text(
                "".join(f"{name} exit=0 last={private}\n" for name in (
                    "python-env", "python-deps", "web-deps", "hub-lint", "hub-types",
                    "web-lint", "web-types", "api-types", "bash-statements",
                )) + 'frozen_venv={"python": "3.13.18", "pytest": "9.0.3"}\n'
            )
            (frozen / ".ruff_cache").mkdir()
            return Launcher()
        for role in comparison.roles(phase):
            work = Path(directory) / role
            work.mkdir()
            nodes = selections[role]
            if role == "first" and event == "missing-collection":
                nodes = nodes[:1]
            if role == "first" and event == "duplicate-collection":
                nodes = [nodes[0], nodes[0]]
            write_json(work / "worker.json", {"state": "exited", "exit": 0})
            write_json(work / "collection.json", nodes)
            write_json(work / "session.json", {
                "exit": 1 if role == "first" and event == "session-exit" else 0, "ledger_seconds": 0.01,
            })
            rows = [(node, step, outcome, 0.01) for node in nodes for step, outcome in (
                ("setup", "passed"), ("call", "passed"), ("teardown", "passed"),
            )]
            if role == "first" and event == "missing-teardown":
                rows.pop()
            if role == "first" and event in ("failed-call", "failed-teardown"):
                position = -2 if event == "failed-call" else -1
                rows[position] = rows[position][:2] + ("failed", 0.01)
            if role == "serial" and event == "opposite-outcome":
                rows[-2] = rows[-2][:2] + ("skipped", 0.01)
            records = "".join(json.dumps(row) + "\n" for row in rows)
            if role == "first" and event == "unterminated-row":
                records = records.removesuffix("\n")
            (work / "outcomes.jsonl").write_text(records)
        return Launcher()

    def ready(fd: int, signalfd: int, deadline: float) -> None:
        nonlocal now
        assert signalfd >= 0 and deadline > now
        if fd != launcher_fd:
            if event == "ready-cancel" and phase == "candidate":
                raise hub_boundary.Cancelled(signal.SIGTERM)
            return
        assert os.read(peer_fd, 1) == b"s"
        if (event, phase) == ("prep-cancel", "prepare"):
            raise hub_boundary.Cancelled(signal.SIGTERM)
        if (event, phase) == ("censored-serial", "serial"):
            now = deadline
            raise hub_boundary.Deadline("synthetic serial cutoff")
        now += {"prepare": 30, "reference": 3, "candidate": 250, "serial": 400}.get(phase, 0)
        if event == "timing" and phase == "candidate":
            now += 120

    def settle(
        _unit: str, group: Path, _launcher: Launcher, _channel: socket.socket, members: list[int],
        _control: tuple[int, int, Path], proof: hub_boundary.CaseEvidence, deadline: float, failed: bool,
    ) -> list[str]:
        assert group == unit_path and deadline > now
        if event == "ready-cancel" and phase == "candidate":
            assert failed and not members
        else:
            assert proof.owned and members
        events.append(f"empty:{phase}")
        proof.cleanup = "verified"
        return []

    def git(root: Path, *argv: str, deadline: float) -> str:
        assert deadline > now
        if argv[0] == "node":
            assert root == frozen
            return "v22.23.5"
        if argv[1] == "clean":
            assert root == frozen
            shutil.rmtree(frozen / ".ruff_cache")
            events.append("scratch-removed")
            if event == "final-cancel":
                os.write(signal_write, bytes([signal.SIGTERM]))
        return ""

    def pidfd(pid: int) -> int:
        nonlocal launcher_fd
        fd = os.dup(outside_r)
        if pid == Launcher.pid:
            launcher_fd = fd
        return fd

    with ExitStack() as stack:
        outside_r, outside_w = os.pipe()
        stack.callback(os.close, outside_r)
        stack.callback(os.close, outside_w)
        pair = socket.socketpair
        monkeypatch.setattr(socket, "socketpair", lambda **_: pair())
        monkeypatch.setattr(tempfile, "tempdir", str(driver.parent))
        monkeypatch.setattr(signal, "set_wakeup_fd", wakeup)
        monkeypatch.setattr(signal, "signal", lambda *_: hub_boundary.record_signal)
        clock = SimpleNamespace(monotonic=lambda: now)
        monkeypatch.setattr(comparison, "time", clock)
        monkeypatch.setattr(qualification, "time", clock)
        monkeypatch.setattr(hub_boundary, "time", clock)
        monkeypatch.setattr(qualification, "CASES", (3, 2, 1))
        monkeypatch.setattr(qualification, "checkout_identity",
                            lambda root, _: (SHA, TREE) if root == driver else qualification.FROZEN)
        monkeypatch.setattr(qualification, "checked_command", git)
        monkeypatch.setattr(subprocess, "Popen", launch)
        monkeypatch.setattr(hub_boundary, "CGROUPS", cgroups)
        monkeypatch.setattr(hub_boundary, "manager", lambda *args, **_: subprocess.CompletedProcess(
            args, 0, os.fsencode(manager_root), b"",
        ))
        monkeypatch.setattr(hub_boundary, "wait_readable", ready)
        monkeypatch.setattr(hub_boundary, "inspect_unit", lambda *_: hub_boundary.UnitState(
            True, False, str(unit_path), "unavailable",
        ))
        monkeypatch.setattr(hub_boundary, "populated", lambda _: True)
        monkeypatch.setattr(hub_boundary, "cgroup", lambda _: outside_group)
        monkeypatch.setattr(hub_boundary, "open_pidfd", pidfd)
        monkeypatch.setattr(hub_boundary, "settle_case", settle)
        monkeypatch.setattr(comparison, "register_leader", lambda _pid, _group, _: 17)
        exit_code = qualification.main("run")

    output = capsys.readouterr().out
    assert exit_code == expected_exit
    assert diagnostic in output
    assert private not in output
    assert output.count("qualification_exit=") == 1
    assert not launch_work.exists() and not (frozen / ".ruff_cache").exists()
    assert events[-2:] == ["outside-stop", "scratch-removed"]
    if event == "prep-cancel":
        assert events[:2] == ["launch:prepare", "empty:prepare"]
        assert len(events) == 4
    else:
        assert events[:6] == ["launch:prepare", "empty:prepare", "launch:reference", "empty:reference",
                              "launch:candidate", "empty:candidate"]
        if event in ("complete", "censored-serial", "opposite-outcome", "final-cancel", "timing"):
            assert events[6:8] == ["launch:serial", "empty:serial"]
        else:
            assert "launch:serial" not in events
    assert ("parity=true" in output) == (event == "complete")


def executable(file: Path, body: str) -> None:
    file.write_text(body)
    file.chmod(0o755)


def run(*args: str, cwd: Path = ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=45)


@pytest.fixture
def sequence(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    for name in ("sequence", "sequence-cases.sh", "check-steps.sh"):
        shutil.copy(ROOT / "scripts" / name, checkout / "scripts" / name)

    legacy = tmp_path / "Code/agent-workflow/scripts/run-queue"
    legacy.parent.mkdir(parents=True)
    shim = tmp_path / "worker shim"
    shim_program = tmp_path / "sequence-shim.py"
    executable(shim, '#!/bin/sh\nexec "$SEQUENCE_TEST_PYTHON" "$SEQUENCE_TEST_SHIM" "$@"\n')
    shim_program.write_text("""
import json
import sys
from pathlib import Path

with (Path.home() / "calls").open("a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
if sys.argv[1] == "step":
    Path(sys.argv[4]).write_text("Source gitlinks 0\\n" if sys.argv[2] == "checkout" else "")
""")
    shutil.copy(shim, legacy)

    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "RUN_QUEUE_"))}
    env.update(HOME=str(tmp_path), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               RUN_QUEUE_BIN=str(shim), RUN_QUEUE_OUT=str(tmp_path / "out"), SEQUENCE_TEST_PYTHON=sys.executable,
               SEQUENCE_TEST_SHIM=str(shim_program))
    (tmp_path / "out").mkdir()
    for args in (
        ("init", "--quiet", "--template="),
        ("add", "scripts"),
        ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
         "commit", "--quiet", "--no-gpg-sign", "-m", "Snapshot runner"),
    ):
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    tree = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env)
    assert tree.returncode == 0
    env["RUN_QUEUE_TREE"] = tree.stdout.strip()
    return checkout, env


def test_worker_shim_wins(sequence: tuple[Path, dict[str, str]], tmp_path: Path) -> None:
    checkout, env = sequence
    legacy = tmp_path / "Code/agent-workflow/scripts/run-queue"
    executable(
        legacy, '#!/bin/sh\nprintf "%s\\n" "$1" >> "$HOME/legacy-calls"\nexec "$RUN_QUEUE_BIN" "$@"\n',
    )
    if base := os.getenv("PORTSNPLUGS_SEQUENCE_BASELINE"):
        baseline = subprocess.check_output(["git", "show", f"{base}:scripts/sequence"], cwd=ROOT, timeout=10)
        (checkout / "scripts/sequence").write_bytes(baseline)
        for args in (
            ("add", "scripts/sequence"),
            ("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
             "commit", "--quiet", "--no-gpg-sign", "-m", "Use baseline sequence"),
        ):
            result = run("git", *args, cwd=checkout, env=env)
            assert result.returncode == 0, result.stderr
        env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    result = run("scripts/sequence", "--run", str(tmp_path / "test-run"), "--case", "source-check", cwd=checkout, env=env)
    assert (tmp_path / "test-run/checkout.log").read_text() == "Source gitlinks 0\n"
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp_path / "legacy-calls").exists(), "the worker shim was bypassed in favor of the Mac wrapper"


@pytest.mark.parametrize("assertion", ["plan", "platform"])
def test_registered_selector(sequence: tuple[Path, dict[str, str]], tmp_path: Path, assertion: str) -> None:
    checkout, env = sequence
    result = run("scripts/sequence", "--case", "image-metadata", cwd=checkout, env=env)
    calls_file = tmp_path / "calls"
    assert calls_file.is_file(), "the worker shim was bypassed"
    calls = [json.loads(line) for line in calls_file.read_text().splitlines()]
    assert calls[0] == ["inside"]
    assert result.returncode == 0, result.stderr
    revision = run("git", "rev-parse", "HEAD", cwd=checkout, env=env).stdout.strip()
    summary = (tmp_path / "out/sequence/summary.txt").read_text().splitlines()
    assert summary[0] == f"revision {revision} tree {env['RUN_QUEUE_TREE']}"
    if assertion == "plan":
        assert calls[1] == ["plan", "checkout", "image", "image-metadata"]
        assert [call[:3] for call in calls[2:]] == [
            ["step", "checkout", "--log"], ["step", "image", "--log"], ["step", "image-metadata", "--log"],
        ]
        assert summary[-2:] == ["steps: 3/3 completed", "result: ok"]
    else:
        build = calls[3]
        assert "--platform" in build, "staged image used the default build platform"
        flag = build.index("--platform")
        assert build[flag - 2:flag + 2] == ["docker", "build", "--platform", "linux/arm64"]


@pytest.mark.parametrize("condition", ["invalid-binary", "wrong-tree", "dirty", "invalid-case"])
def test_runner_refuses_before_dispatch(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path, condition: str,
) -> None:
    checkout, env = sequence
    case = "source-check"
    if condition == "invalid-binary":
        env["RUN_QUEUE_BIN"] = "relative"
    elif condition == "wrong-tree":
        env["RUN_QUEUE_TREE"] = "0" * 40
    elif condition == "dirty":
        (checkout / "unexpected").touch()
    else:
        case = "full"
    result = run("scripts/sequence", "--case", case, cwd=checkout, env=env)
    assert result.returncode == 2, result.stdout + result.stderr
    assert not (tmp_path / "out/sequence").exists()
    calls = tmp_path / "calls"
    assert not calls.exists() or calls.read_text() == '["inside"]\n'


def test_mac_fallback_preserves_explicit_run(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path,
) -> None:
    checkout, env = sequence
    del env["RUN_QUEUE_BIN"]
    launcher = tmp_path / "bin"
    launcher.mkdir()
    executable(launcher / "uname", "#!/bin/sh\nprintf '%s\\n' Darwin\n")
    env["PATH"] = f"{launcher}:{env['PATH']}"
    run_dir = tmp_path / "explicit"
    result = run("scripts/sequence", "--run", str(run_dir), "--case", "source-check", cwd=checkout, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (run_dir / "checkout.log").read_text() == "Source gitlinks 0\n"
    assert not (tmp_path / "out/sequence").exists()


def test_registered_promotion_failure_keeps_phase_evidence_outside_archive(
    sequence: tuple[Path, dict[str, str]], tmp_path: Path,
) -> None:
    checkout, env = sequence
    promotion = checkout / "deploy/tests/image-promotion.sh"
    promotion.parent.mkdir(parents=True)
    shutil.copy(ROOT / "deploy/tests/image-promotion.sh", promotion)
    shutil.copy(ROOT / "scripts/sequence-python", checkout / "scripts/sequence-python")
    result = run("git", "add", "deploy", "scripts/sequence-python", cwd=checkout, env=env)
    assert result.returncode == 0, result.stderr
    result = run(
        "git", "-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
        "commit", "--quiet", "--no-gpg-sign", "-m", "Add promotion script", cwd=checkout, env=env,
    )
    assert result.returncode == 0, result.stderr
    env["RUN_QUEUE_TREE"] = run("git", "rev-parse", "HEAD^{tree}", cwd=checkout, env=env).stdout.strip()
    shim = Path(env["SEQUENCE_TEST_SHIM"])
    with shim.open("a") as script:
        script.write(
            '\nif sys.argv[1] == "step" and sys.argv[2] in {"host-python", "image-promotion"}:\n'
            '    import subprocess\n'
            '    with Path(sys.argv[4]).open("w") as phase_log:\n'
            '        sys.exit(subprocess.call(sys.argv[6:], stdout=phase_log, stderr=phase_log))\n'
        )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    executable(bin_dir / "docker", """#!/bin/sh
case "$*" in
    'run --detach '*) ;;
    'port '*) printf '127.0.0.1:49152\\n' ;;
    'image inspect '*) printf 'arm64\\n' ;;
    'image save --platform linux/arm64 --output '*)
        printf '%s\\n' "$6" > "$HOME/archive-path"
        printf 'synthetic staged archive\\n' > "$6" ;;
    'container inspect '*|'rm --force --volumes '*|'container ls '*) ;;
    *) exit 78 ;;
esac
""")
    executable(bin_dir / "python3", """#!/bin/sh
if [ "$1" = "-I" ]; then
    printf '%s\\n' 'cpython 3.13.0'
    exit 0
fi
case "$2" in
    http://127.0.0.1:49152/v2/) exit 0 ;;
    */image-promotion-stage.tar)
        test -s "$2" || exit 79
        printf 'controlled promotion consumer refusal\\n' >&2
        exit 86 ;;
    *) exit 80 ;;
esac
""")
    (bin_dir / "python3.13").symlink_to("python3")
    result = run("scripts/sequence", "--case", "image-promotion", cwd=checkout, env=env)
    run_dir = tmp_path / "out/sequence"
    assert "controlled promotion consumer refusal" in (run_dir / "image-promotion.log").read_text()
    assert result.returncode == 1, result.stdout + result.stderr
    summary = (run_dir / "summary.txt").read_text().splitlines()
    assert any(line.startswith("image-promotion exit=86 ") for line in summary)
    assert summary[-1] == "result: failed"
    assert (run_dir / "image-promotion.time").read_text().startswith("real ")
    archive = Path((tmp_path / "archive-path").read_text().strip()).resolve()
    assert not archive.is_relative_to(tmp_path / "out")
    assert not archive.exists()
    assert not tuple((tmp_path / "out").rglob("*.tar"))


@pytest.mark.parametrize(("version", "expected", "distro"), [
    pytest.param("1.47", "incompatible", "canonical", id="1.47-incompatible"),
    pytest.param("1.48", "available", "fallback", id="1.48-available"),
    pytest.param("", "unverified", "missing", id="-unverified"),
    pytest.param("1.48", "available", "malformed", id="malformed"),
])
def test_probe_checks_api_without_mutating_docker(
    tmp_path: Path, version: str, expected: str, distro: str,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("awk", "mkdir", "perl"):
        actual = shutil.which(tool)
        assert actual is not None, f"probe fixture needs {tool}"
        (bin_dir / tool).symlink_to(actual)

    head = shutil.which("head")
    assert head is not None
    executable(bin_dir / "head", """#!/bin/sh
case "$3" in
    /etc/os-release) file=etc-os-release ;;
    /usr/lib/os-release) file=usr-lib-os-release ;;
    *) exit 78 ;;
esac
exec "$PROBE_HEAD" "$1" "$2" "$file"
""")
    executable(bin_dir / "uname", """#!/bin/sh
case "$1" in
    -s) echo Linux ;;
    -m) echo aarch64 ;;
    *) exit 78 ;;
esac
""")
    executable(bin_dir / "node", """#!/bin/sh
case "$1" in
    --version) echo v22.0.0 ;;
    -p)
        exec "$PROBE_PYTHON" -c '
import json
from pathlib import Path

lock = json.loads(Path("web/package-lock.json").read_text())
print(lock["packages"]["node_modules/playwright-core"]["version"])
' ;;
    *) exit 78 ;;
esac
""")
    forbidden = tmp_path / "forbidden"
    executable(bin_dir / "docker", f"""#!/bin/sh
case "$*" in
    --version) echo 'Docker version 28.0.0' ;;
    'compose version --short') echo '2.24.4' ;;
    'buildx version') echo 'buildx 0.20.0' ;;
    'buildx inspect') echo '  Platforms: linux/arm64, linux/amd64' ;;
    'version --format '*)
        test -n '{version}' && printf '%s\\n' '1.48 {version} linux arm64' ;;
    *) printf '%s\\n' "$*" >> '{forbidden}'; exit 77 ;;
esac
""")
    if distro == "canonical":
        (tmp_path / "etc-os-release").write_text('ID="fixture"\nVERSION_ID=12.4\nNAME="Do not report this"\n')
    elif distro == "fallback":
        (tmp_path / "usr-lib-os-release").write_text("ID=fixture\nVERSION_ID='12.4'\n")
    elif distro == "malformed":
        (tmp_path / "etc-os-release").write_text('ID="bad id"\nVERSION_ID="12.4\n')
        (tmp_path / "usr-lib-os-release").write_text("ID=other\nVERSION_ID=99\n")

    web = tmp_path / "web"
    web.mkdir()
    (web / "package-lock.json").write_text(json.dumps({
        "packages": {"node_modules/playwright-core": {"version": "1.72.3"}},
    }))
    pinned_playwright = "1.72.2" if distro == "malformed" else "1.72.3"
    (web / "playwright-browsers.tsv").write_text(
        f"playwright-core\t{pinned_playwright}\nchromium-headless-shell\t123.4.56.7\t1111\nfirefox\t84.2\t2222\n",
    )
    out = tmp_path / "out"
    out.mkdir()
    env = {
        "HOME": str(tmp_path), "RUN_QUEUE_OUT": str(out), "PATH": str(bin_dir),
        "PROBE_HEAD": head, "PROBE_PYTHON": sys.executable,
    }
    result = run(str(ROOT / ".switchboard/probe"), cwd=tmp_path, env=env)
    assert result.returncode == 0, result.stderr
    assert not forbidden.exists()
    report = (out / "probe/capabilities.tsv").read_text()
    assert f"docker-api\t{expected}\t" in report
    assert "builder-linux-arm64\tavailable\t" in report
    assert "builder-linux-amd64\tavailable\t" in report
    assert "runtime-linux-arm64\tunverified\t" in report
    rows = set(report.splitlines())
    assert "host\tavailable\tLinux/aarch64" in rows
    assert any(row.startswith("perl\tavailable\t") for row in rows)
    assert "browser-lock\tavailable\tPlaywright 1.72.3, Chromium headless shell and Firefox" in rows
    assert "browser-launch\tunverified\t" in rows
    assert "Do not report this" not in report
    if distro in ("canonical", "fallback"):
        distro_rows = {"linux-distro-id\tavailable\tfixture", "linux-distro-version\tavailable\t12.4"}
    else:
        distro_rows = {"linux-distro-id\tunverified\t", "linux-distro-version\tunverified\t"}
    if distro == "malformed":
        browser_rows = {"chromium-headless-shell\tunverified\t", "firefox\tunverified\t"}
    else:
        browser_rows = {
            "chromium-headless-shell\tavailable\t123.4.56.7 (build 1111)", "firefox\tavailable\t84.2 (build 2222)",
        }
    expected_rows = distro_rows | browser_rows | {"shasum\tmissing\t"}
    names = {row.split("\t", 1)[0] for row in expected_rows}
    observed = [row for row in report.splitlines() if row.split("\t", 1)[0] in names]
    assert sorted(observed) == sorted(expected_rows), f"expected {sorted(expected_rows)}, observed {observed}"


def make_run(run_dir: Path) -> None:
    run_dir.mkdir()
    phases = ["checkout", "dependency-licenses-arm64", "dependency-licenses-amd64"]
    summary = [f"revision {SHA} tree {TREE}", "load fixture"]
    for phase in phases:
        last = "Source gitlinks 0" if phase == "checkout" else "license report checked"
        (run_dir / f"{phase}.log").write_text(f"{last}\n")
        (run_dir / f"{phase}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
        summary.append(f"{phase} exit=0 wall=1s last={last}")
    (run_dir / "summary.txt").write_text("\n".join([*summary, "steps: 3/3 completed", "result: ok", ""]))
    for platform in ("linux-arm64", "linux-amd64"):
        report = run_dir / "dependency-licenses" / platform
        report.mkdir(parents=True)
        for name in evidence.REPORT_FILES:
            (report / name).write_text(platform.replace("-", "/") + "\n")


@pytest.mark.parametrize(("breakage", "diagnostic"), [
    ("", ""), ("revision", "revision or tree"), ("tree", "revision or tree"),
    ("missing-phase", "ordered plan"), ("missing-log", "checkout.log"), ("last-line", "differs from log"),
    ("missing-time", "checkout.time"), ("no-real", "missing real timing"), ("incomplete", "incomplete"),
    ("phase-failed", "exit 1"), ("arm64-absent", "platform"), ("arm64-mismatch", "incorrect platform"),
])
def test_readback_refuses_incomplete_or_mismatched_evidence(tmp_path: Path, breakage: str, diagnostic: str) -> None:
    run_dir = tmp_path / "sequence"
    make_run(run_dir)
    summary = run_dir / "summary.txt"
    platform = run_dir / "dependency-licenses/linux-arm64/platform"
    if breakage in ("revision", "tree"):
        summary.write_text(summary.read_text().replace(SHA if breakage == "revision" else TREE, "3" * 40))
    elif breakage == "missing-phase":
        summary.write_text(summary.read_text().replace("dependency-licenses-arm64 exit=", "unexpected exit="))
    elif breakage in ("missing-log", "missing-time"):
        (run_dir / ("checkout.log" if breakage == "missing-log" else "checkout.time")).unlink()
    elif breakage == "last-line":
        (run_dir / "checkout.log").write_text("No source check\n")
    elif breakage == "no-real":
        (run_dir / "checkout.time").write_text("user 1.0\nsys 1.0\n")
    elif breakage == "incomplete":
        summary.write_text(summary.read_text().replace("result: ok\n", ""))
    elif breakage == "phase-failed":
        summary.write_text(summary.read_text().replace("checkout exit=0", "checkout exit=1"))
    elif breakage == "arm64-absent":
        platform.unlink()
    elif breakage == "arm64-mismatch":
        platform.write_text("linux/amd64\n")
    phases = ["checkout", "dependency-licenses-arm64", "dependency-licenses-amd64"]
    if diagnostic:
        with pytest.raises((OSError, ValueError), match=diagnostic):
            evidence.check_run(run_dir, SHA, TREE, phases)
    else:
        evidence.check_run(run_dir, SHA, TREE, phases)


def test_raw_archive_cap(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    payload = out / "payload"
    with payload.open("wb") as file:
        file.truncate(evidence.RAW_LIMIT + 1)
    with pytest.raises(ValueError, match="regular files exceed"):
        evidence.artifact_sizes(out)


def test_compressed_archive_cap(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    payload = out / "payload"
    (out / "symlink").symlink_to(tmp_path)
    payload.write_bytes(b"supporting evidence\n")
    raw, compressed = evidence.artifact_sizes(out)
    assert raw == payload.stat().st_size and 0 < compressed < evidence.COMPRESSED_LIMIT

    remaining = evidence.COMPRESSED_LIMIT + (1 << 20)
    with payload.open("wb") as file:
        while remaining:
            size = min(remaining, 1 << 20)
            file.write(os.urandom(size))
            remaining -= size
    assert evidence.COMPRESSED_LIMIT < payload.stat().st_size < evidence.RAW_LIMIT
    with pytest.raises(ValueError, match="compressed archive exceeds"):
        evidence.artifact_sizes(out)


def test_full_license_phases_include_both_architectures() -> None:
    phases = evidence.sequence_phases("full")
    assert phases.index("dependency-licenses-image") < phases.index("dependency-licenses-arm64")
    assert phases.index("dependency-licenses-arm64") < phases.index("dependency-licenses-amd64")


@pytest.mark.parametrize(("case", "task", "argv"), [
    ("full", "sequence", ["scripts/sequence"]),
    ("sequence-validation", "sequence-step", ["scripts/sequence", "--case", "sequence-validation"]),
], ids=["full", "focused"])
@pytest.mark.parametrize("recorded_base", [SHA, "3" * 40, None], ids=["correct-base", "wrong-base", "missing-base"])
def test_head_receipt_checks_base(case: str, task: str, argv: list[str], recorded_base: str | None) -> None:
    code = {"mode": "git", "repo": "simonliu99/portsnplugs", "commit": SHA, "tree": TREE}
    if recorded_base is not None:
        code["base"] = recorded_base
    job = {
        "state": "passed", "last_attempt": {"result": {"rc": 0, "code": SHA}},
        "spec": {"code": code, "head": SHA, "task": task, "argv": argv},
    }
    if recorded_base == SHA:
        evidence.check_job(job, SHA, TREE, case, None, [])
    else:
        with pytest.raises(ValueError, match="job merge inputs differ"):
            evidence.check_job(job, SHA, TREE, case, None, [])


def test_merge_receipt_checks_inputs() -> None:
    base = "3" * 40
    head = "4" * 40
    job = {
        "state": "passed", "last_attempt": {"result": {"rc": 0, "code": SHA}},
        "spec": {"code": {"mode": "git", "repo": "simonliu99/portsnplugs", "commit": SHA,
                          "tree": TREE, "base": base, "merges": [head]},
                 "head": head, "task": "gate", "argv": ["scripts/sequence"]},
    }
    evidence.check_job(job, SHA, TREE, "full", base, [head])
    with pytest.raises(ValueError, match="merge inputs differ"):
        evidence.check_job(job, SHA, TREE, "full", head, [base])


@pytest.mark.parametrize(("subject", "path", "diagnostic"), [
    ("control", "", ""),
    ("hub-mode", "hub/live.py", "hub/live.py has mode 0600, expected 0644"),
    ("fixture-mode", "fixtures/generic/site.json", "fixtures/generic/site.json has mode 0644, expected 0600"),
])
def test_container_context_guard_reads_exact_modes(tmp_path: Path, subject: str, path: str, diagnostic: str) -> None:
    checkout = tmp_path / "checkout"
    deploy = checkout / "deploy/tests"
    deploy.mkdir(parents=True)
    shutil.copy(ROOT / "deploy/tests/container.sh", deploy / "container.sh")
    (deploy / "support.sh").write_text("""
configure_test() { artifact=$3; project=$4; mkdir "$artifact"; }
cleanup_test() { :; }
""")
    for name in ("hub/live.py", "fixtures/generic/site.json"):
        source = checkout / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("synthetic fixture\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable(bin_dir / "tar", """#!/bin/bash
set -eu
/usr/bin/tar "$@"
if [[ "$MODE_SUBJECT" == hub-mode ]]; then
    chmod 0600 "$4/$MODE_FILE"
fi
""")
    executable(bin_dir / "chmod", """#!/bin/bash
set -eu
if [[ "$MODE_SUBJECT" == fixture-mode && "$1" == 0600 && "$2" == */"$MODE_FILE" ]]; then
    exec /bin/chmod 0644 "$2"
fi
exec /bin/chmod "$@"
""")
    executable(bin_dir / "docker", """#!/bin/sh
case "$1 $2" in
    'build --quiet') echo 'reached image build' >&2; exit 81 ;;
    'image inspect') exit 1 ;;
    'image ls') exit 0 ;;
    *) exit 80 ;;
esac
""")
    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "RUN_QUEUE_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, PATH=f"{bin_dir}:{env['PATH']}",
               MODE_SUBJECT=subject, MODE_FILE=path)
    modes = [("init", "--quiet", "--template="), ("add", ".")]
    modes.append(("-c", "user.email=sequence@example.invalid", "-c", "user.name=Sequence tests",
                  "commit", "--quiet", "--no-gpg-sign", "-m", "Snapshot modes"))
    for args in modes:
        result = run("git", *args, cwd=checkout, env=env)
        assert result.returncode == 0, result.stderr
    work = tmp_path / "run"
    work.mkdir()
    result = run("deploy/tests/container.sh", "fixture-image", str(work), "fixture-project", "mode",
                 cwd=checkout, env=env)
    if diagnostic:
        assert result.returncode == 1, result.stderr
        assert diagnostic in result.stderr
        assert "reached image build" not in result.stderr
    else:
        assert result.returncode == 81, result.stderr
        assert "reached image build" in result.stderr
