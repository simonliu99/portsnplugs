import json
import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
from typing import IO

import pytest
import yaml

from hub.tests import hosted_containment_preflight as preflight
from scripts import sequence_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
SHA, TREE = "1" * 40, "2" * 40


@pytest.mark.parametrize(("population", "live", "failure"), [
    ("0", True, "registered member survived"),
    ("1", False, "cgroup still populated"),
    (None, False, "exists without population evidence"),
    ("0", False, None),
])
def test_preflight_requires_cgroup_and_process_cleanup(
    tmp_path: Path, population: str | None, live: bool, failure: str | None,
) -> None:
    group = tmp_path / "unit"
    group.mkdir()
    events = group / "cgroup.events"
    if population is not None:
        events.write_text(f"populated {population}\nfrozen 0\n")
    with ExitStack() as stack:
        read_fd, write_fd = os.pipe()
        stack.callback(os.close, read_fd)
        if live:
            stack.callback(os.close, write_fd)
        else:
            os.close(write_fd)
        if failure is not None:
            with pytest.raises(preflight.PreflightFailure, match=failure):
                preflight.verify_empty(events, [read_fd])
        else:
            preflight.verify_empty(events, [read_fd])
            events.unlink()
            group.rmdir()
            preflight.verify_empty(events, [read_fd])


def test_preflight_extracts_only_the_raw_main_status() -> None:
    diagnostic = BytesIO(b"unrelated diagnostic\nMain processes terminated with: code=killed/status=TERM\n")
    assert preflight.read_main_status(diagnostic) == b"killed/status=TERM"
    invalid = BytesIO(b"Main processes terminated with: code=exited/status=0 extra detail\n")
    with pytest.raises(preflight.PreflightFailure, match="main outcome unavailable"):
        preflight.read_main_status(invalid)


def test_preflight_workflow_checks_actual_history(tmp_path: Path) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/hosted-containment-preflight.yml").read_text())
    job = workflow["jobs"]["preflight"]
    checkout_step, _, guard = job["steps"]
    pinned_base = "c9dd8ca755cbb1307ef800b0ce3bab2718b41fe9"
    assert f"github.event.pull_request.base.sha == '{pinned_base}'" in job["if"].split(" && ")
    assert checkout_step["with"]["ref"] == "${{ github.event.pull_request.head.sha }}"
    assert guard["env"]["PR_HEAD"] == "${{ github.event.pull_request.head.sha }}"
    assert checkout_step["with"]["fetch-depth"] == 0
    body: str = guard["run"]
    lines = body.splitlines()
    ancestry = f'git merge-base --is-ancestor {pinned_base} "$revision" || {{'
    assert lines.count(ancestry) == 1
    assert "status=$(git status --porcelain=v1 --untracked-files=all --ignore-submodules=none)" in lines
    assert lines[-1] == "exec python3.13 -I -B hub/tests/hosted_containment_preflight.py"

    home = tmp_path / "home"
    home.mkdir()
    env = {
        "PATH": os.environ["PATH"], "HOME": str(home), "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "file", "GIT_DEFAULT_HASH": "sha1",
        "GIT_AUTHOR_NAME": "Preflight fixture", "GIT_AUTHOR_EMAIL": "preflight@example.invalid",
        "GIT_COMMITTER_NAME": "Preflight fixture", "GIT_COMMITTER_EMAIL": "preflight@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    }
    checkout = tmp_path / "checkout"
    checkout.mkdir()

    def git(*args: str, cwd: Path = checkout) -> str:
        result = run("git", *args, cwd=cwd, env=env)
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    def commit(label: str) -> str:
        (checkout / "tracked").write_text(label)
        git("add", "tracked")
        git("commit", "--quiet", "--no-gpg-sign", "-m", label)
        return git("rev-parse", "HEAD")

    git("init", "--quiet", "--template=", "--initial-branch=feature")
    root = commit("root")
    base = commit("approved base")
    middle = commit("feature parent")
    candidate = commit("event head")
    tree = git("rev-parse", "HEAD^{tree}")
    git("checkout", "--quiet", "--detach", root)
    wrong = commit("unrelated head")
    assert set(git("rev-list", "--parents", candidate, wrong).splitlines()) == {
        root, f"{base} {root}", f"{middle} {base}", f"{candidate} {middle}", f"{wrong} {root}",
    }
    assert git("rev-parse", "--is-shallow-repository") == "false"
    git("checkout", "--quiet", "--detach", candidate)
    assert git("merge-base", candidate, wrong) == root
    assert git("rev-parse", "HEAD^") == middle
    assert git("rev-list", "--count", f"{base}..{candidate}") == "2"
    assert git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none") == ""

    shallow = tmp_path / "shallow"
    git("clone", "--quiet", "--depth=1", "--branch", "feature", checkout.as_uri(), str(shallow), cwd=tmp_path)
    assert git("rev-parse", "--is-shallow-repository", cwd=shallow) == "true"
    assert git("rev-parse", "HEAD", cwd=shallow) == candidate
    assert git("rev-parse", "HEAD^{tree}", cwd=shallow) == tree
    missing_base = run("git", "cat-file", "-e", base, cwd=shallow, env=env)
    assert missing_base.returncode != 0
    assert git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none", cwd=shallow) == ""

    shim = tmp_path / "bin"
    shim.mkdir()
    marker = "preflight guard dispatch fixture"
    executable(shim / "python3.13", '#!/bin/sh\nset -eu\n'
               'test "$#" -eq 3\n'
               'test "$1" = -I\n'
               'test "$2" = -B\n'
               'test "$3" = hub/tests/hosted_containment_preflight.py\n'
               f"printf '%s\\n' '{marker}'\n")
    script = body.replace(ancestry, ancestry.replace(pinned_base, base), 1)

    def guard_run(cwd: Path, event_head: str) -> subprocess.CompletedProcess[str]:
        guard_env = {**env, "PATH": f"{shim}:{env['PATH']}", "PR_HEAD": event_head}
        return run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script,
                   cwd=cwd, env=guard_env)

    def refuse(cwd: Path, event_head: str, message: str) -> None:
        result = guard_run(cwd, event_head)
        assert result.returncode == 1, result
        assert message in result.stderr.splitlines(), result.stderr
        assert result.stdout == "", result.stdout

    accepted = guard_run(checkout, candidate)
    assert accepted.returncode == 0, accepted.stderr
    assert accepted.stdout.splitlines() == [f"revision {candidate} tree {tree}", marker]
    refuse(checkout, wrong, "Unexpected pull request head")
    git("checkout", "--quiet", "--detach", wrong)
    refuse(checkout, wrong, "Reviewed base is not an ancestor")
    git("checkout", "--quiet", "--detach", candidate)
    untracked = checkout / "untracked-preflight"
    untracked.touch()
    assert git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none") == "?? untracked-preflight"
    refuse(checkout, candidate, "Preflight checkout is dirty")
    untracked.unlink()
    assert git("status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none") == ""
    refuse(shallow, candidate, "Reviewed base is not an ancestor")


@pytest.mark.parametrize(("scenario", "stage", "error", "cleanup", "stop"), [
    ("startup-unacknowledged", "startup", "readiness absent", "unproven", "not-requested"),
    ("startup-delayed", "startup", "readiness absent", "verified", "not-requested"),
    ("startup-delayed-populated", "startup", "readiness absent", "unproven", "not-requested"),
    ("launcher-timeout", "launcher-wait", "TimeoutExpired", "verified", "not-requested"),
    ("launcher-reap-timeout", "launcher-wait", "TimeoutExpired", "verified", "not-requested"),
    ("premature-member", "stop", "worker member exited before outcome", "verified", "not-requested"),
    ("stop-refused", "stop", "unit stop failed", "verified", "7"),
    ("stop-timeout", "stop", "unit stop failed", "verified", "TimeoutExpired"),
    ("missing-main", "service-status", "main outcome unavailable", "verified", "not-requested"),
])
def test_preflight_preserves_failure_and_checks_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    scenario: str, stage: str, error: str, cleanup: str, stop: str,
) -> None:
    manager_root = Path("/user.slice/user-1001.slice/user@1001.service")
    outside_group = Path("/runner.slice/control.scope")
    cgroups = tmp_path / "cgroups"
    unit = ""
    active = False
    ever_started = False
    killed = False
    rc: int | None = None
    launcher_waits = 0
    stops = 0
    diagnostic_fd = -1
    writers: list[int] = []
    close = os.close

    def unit_events() -> Path:
        assert unit, "launcher has not supplied a unit"
        return cgroups / manager_root.relative_to("/") / preflight.SERVICE_SLICE / unit / "cgroup.events"

    def activate() -> None:
        nonlocal active, ever_started
        events = unit_events()
        active = ever_started = True
        events.parent.mkdir(parents=True)
        events.write_text("populated 1\nfrozen 0\n")

    def deactivate() -> None:
        nonlocal active
        events = unit_events()
        active = False
        for fd in writers:
            close(fd)
        writers.clear()
        if scenario != "startup-delayed-populated":
            events.write_text("populated 0\nfrozen 0\n")

    class FakeLauncher:
        def poll(self) -> int | None:
            return rc

        def kill(self) -> None:
            nonlocal killed
            killed = True

        def wait(self, timeout: float) -> int:
            nonlocal rc, launcher_waits
            assert timeout > 0
            launcher_waits += 1
            if scenario == "launcher-reap-timeout":
                raise subprocess.TimeoutExpired("synthetic launcher", timeout)
            if not killed:
                if scenario == "launcher-timeout":
                    raise subprocess.TimeoutExpired("synthetic launcher", timeout)
                if scenario == "missing-main":
                    deactivate()
                else:
                    assert scenario == "premature-member" and not active and stops == 1
                    os.write(diagnostic_fd, b"Finished with result: success\n"
                                            b"Main processes terminated with: code=killed/status=TERM\n")
            elif scenario in ("startup-delayed", "startup-delayed-populated"):
                activate()
            rc = -9 if killed else 0
            return rc

    with ExitStack() as stack:
        outside_read, outside_write = os.pipe()
        stack.callback(close, outside_read)
        stack.callback(close, outside_write)

        def launch(command: list[str], *, stdin: int, stdout: int, stderr: IO[bytes]) -> FakeLauncher:
            nonlocal unit, diagnostic_fd
            assert stdin == stdout
            unit = next(arg.removeprefix("--unit=") for arg in command if arg.startswith("--unit="))
            diagnostic_fd = stderr.fileno()
            stack.callback(close, os.dup(stdout))
            if not scenario.startswith("startup-"):
                activate()
                os.write(stdout, preflight.LEADER.pack(9))
            if scenario == "missing-main":
                os.write(stderr.fileno(), b"private synthetic marker\nFinished with result: success\n")
            return FakeLauncher()

        def manager(*args: str, deadline: float) -> subprocess.CompletedProcess[bytes]:
            nonlocal stops
            assert args[-1] == unit and unit
            if args[0] == "stop":
                stops += 1
                if stops == 1 and scenario == "stop-refused":
                    return subprocess.CompletedProcess(args, 7, b"")
                if stops == 1 and scenario == "stop-timeout":
                    raise subprocess.TimeoutExpired(args, 1)
                deactivate()
                return subprocess.CompletedProcess(args, 0, b"")
            assert args[:2] == ("show", "--all")
            group = str(Path("/") / unit_events().parent.relative_to(cgroups)) if active else ""
            fields = (f"ActiveState={'active' if active else 'inactive'}\nControlGroup={group}\n"
                      f"Job=\nResult=success\nTransient={'yes' if ever_started else 'no'}\n")
            return subprocess.CompletedProcess(args, 0, fields.encode())

        def add_member(_pid: int, _boundary: Path, handles: ExitStack, members: list[int]) -> None:
            read_fd, write_fd = os.pipe()
            handles.callback(close, read_fd)
            members.append(read_fd)
            writers.append(write_fd)

        def readiness(fd: int, _signal_fd: int, _deadline: float) -> None:
            if scenario.startswith("startup-"):
                raise preflight.PreflightFailure("readiness absent")

        def register_worker(_channel: socket.socket, _signal_fd: int, _deadline: float,
                            boundary: Path, handles: ExitStack, members: list[int]) -> int:
            add_member(9, boundary, handles, members)
            return 30000 + len(members)

        def outcome(_case: str, _channel: socket.socket, _signal_fd: int,
                    _deadline: float, members: list[int]) -> tuple[bytes, int]:
            assert len(members) == 2
            if scenario == "premature-member":
                close(writers.pop())
            if scenario in ("premature-member", "stop-refused", "stop-timeout"):
                return b"killed/status=TERM", 0
            return b"exited/status=0", 0

        socketpair = socket.socketpair
        monkeypatch.setattr(socket, "socketpair", lambda **_: socketpair())
        monkeypatch.setattr(preflight, "CGROUPS", cgroups)
        monkeypatch.setattr(subprocess, "Popen", launch)
        monkeypatch.setattr(preflight, "manager", manager)
        monkeypatch.setattr(preflight, "register_pid", add_member)
        monkeypatch.setattr(preflight, "register_worker", register_worker)
        monkeypatch.setattr(preflight, "wait_readable", readiness)
        monkeypatch.setattr(preflight, "check_worker_dirs", lambda *_: None)
        monkeypatch.setattr(preflight, "apply_outcome", outcome)
        monkeypatch.setattr(preflight, "cgroup", lambda _: outside_group)
        try:
            expected = subprocess.TimeoutExpired if error == "TimeoutExpired" else preflight.PreflightFailure
            with pytest.raises(expected, match=None if error == "TimeoutExpired" else error):
                preflight.preflight_case("cancel-first", tmp_path, outside_read, time.monotonic() + 420,
                                        (13, outside_read, outside_group), manager_root)
        finally:
            for fd in writers:
                close(fd)

    output = capsys.readouterr().out
    assert f"case=cancel-first stage={stage} error={error.replace(' ', '-')} " in output
    assert f" stop_exit={stop} " in output
    assert f" cleanup={cleanup} " in output
    assert " main=unavailable " in output
    assert "private synthetic marker" not in output
    if scenario == "startup-unacknowledged":
        assert stops == 0 and "unit-activation-was-not-acknowledged" in output
        assert not unit_events().parent.exists()
    if scenario == "startup-delayed-populated":
        assert stops == 1 and not active and unit_events().read_text() == "populated 1\nfrozen 0\n"
        assert " recovery_stop_exit=0 " in output
        assert " cleanup_detail=kernel:cgroup-still-populated" in output
    if scenario == "launcher-timeout":
        assert killed and launcher_waits == 2 and "launcher_exit=-9" in output
    if scenario == "launcher-reap-timeout":
        assert killed and launcher_waits == 2 and not active and stops == 1
        assert "launcher_exit=unavailable" in output and "launcher-reap:TimeoutExpired" in output
    if scenario in ("premature-member", "stop-refused", "stop-timeout"):
        assert " recovery_stop_exit=0 " in output and not active
    if scenario == "missing-main":
        assert "service=success" in output and stops == 0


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
