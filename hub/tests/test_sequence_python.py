import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

SEQUENCE_INPUTS = (
    "scripts/sequence",
    "scripts/sequence-cases.sh",
    "scripts/check-steps.sh",
    "scripts/check-source",
    "scripts/sequence-python",
    "deploy/tests/docs-smoke.sh",
    "README.md",
    "CONTRIBUTING.md",
    "docs/DEPLOYMENT.md",
    "docs/ENGINEERING.md",
    "fixtures/README.md",
    "deploy/compose.yaml",
)


def executable(file: Path, text: str) -> None:
    file.write_text(text)
    file.chmod(0o755)


@pytest.fixture
def sequence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    queue = home / "Code/agent-workflow/scripts/run-queue"
    queue.parent.mkdir(parents=True)
    commands = tmp_path / "bin"
    commands.mkdir()
    for name in ("awk", "basename", "bash", "cat", "chmod", "cut", "git", "grep", "ln", "mkdir", "mktemp", "perl",
                 "rm", "sort", "tail", "tee", "tr", "uptime"):
        program = shutil.which(name)
        assert program is not None, name
        (commands / name).symlink_to(program)
    for launcher in (queue, commands / "docker"):
        executable(launcher, '#!/bin/sh\nexec "$SEQUENCE_TEST_PYTHON" "$SEQUENCE_TEST_SOURCE" "${0##*/}" "$@"\n')
    executable(commands / "timeout", '#!/bin/sh\nshift 3\nexec "$@"\n')
    executable(commands / "from-env", '#!/usr/bin/env python3\nprint("env shebang reached selected Python")\n')
    monkeypatch.setenv("PATH", str(commands))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SEQUENCE_TEST_PYTHON", sys.executable)
    monkeypatch.setenv("SEQUENCE_TEST_SOURCE", str(Path(__file__).resolve()))
    monkeypatch.setenv("SEQUENCE_TEST_ROOT", str(tmp_path))
    return tmp_path


def candidate(root: Path, name: str, version: str, usable: bool = False) -> Path:
    directory = root / ("preferred tools" if name == "python3.13" else "bin")
    directory.mkdir(exist_ok=True)
    if name == "python3.13":
        os.environ["PATH"] += os.pathsep + str(directory)
    file = directory / name
    executable(file, f'''#!/bin/sh
if [ "$1" = -I ]; then
    printf '%s\\n' '{name}:probe' >> "$SEQUENCE_TEST_ROOT/python.calls"
    printf '%s\\n' '{version}'
    exit 0
fi
printf '%s\\n' '{name}:child' >> "$SEQUENCE_TEST_ROOT/python.calls"
{'exec "$SEQUENCE_TEST_PYTHON" "$@"' if usable else 'exit 91'}
''')
    return file


def git_output(checkout: Path, env: dict[str, str], *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=checkout, env=env, text=True, timeout=5)


def copy_sequence_checkout(checkout: Path, env: dict[str, str]) -> None:
    source = Path(__file__).resolve().parents[2]
    for name in SEQUENCE_INPUTS:
        original = source / name
        assert original.is_file() and not original.is_symlink(), f"Expected a regular sequence input: {original}"
        destination = checkout / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(original, destination)
    guide_commands = "deploy/tests/guide-commands.py"
    (checkout / guide_commands).write_text('print("guide commands reached selected Python")\n')
    git_output(checkout, env, "init", "--quiet", "--template=")
    git_output(checkout, env, "add", "--", *SEQUENCE_INPUTS, guide_commands)
    git_output(
        checkout, env, "-c", "user.name=Sequence tests", "-c", "user.email=sequence@example.invalid",
        "-c", f"core.hooksPath={os.devnull}", "commit", "--quiet", "--no-gpg-sign", "-m", "Snapshot sequence inputs",
    )
    status = git_output(
        checkout, env, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none",
    )
    assert not status, status


def run_sequence(root: Path, case: str | None) -> tuple[subprocess.CompletedProcess[str], Path]:
    env = {name: value for name, value in os.environ.items() if not name.startswith(("GIT_", "RUN_QUEUE_"))}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        RUN_QUEUE_BIN=str(root / "home/Code/agent-workflow/scripts/run-queue"),
    )
    comparison = os.environ.get("PORTSNPLUGS_SEQUENCE_TEST_CHECKOUT")
    if comparison is None:
        checkout = root / "checkout"
        copy_sequence_checkout(checkout, env)
    else:
        checkout = Path(comparison)

    revision, tree = git_output(checkout, env, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    run = root / "run"
    result = subprocess.run(
        ["scripts/sequence", "--run", str(run), *(["--case", case] if case else [])],
        cwd=checkout, env=env, capture_output=True, text=True, timeout=45,
    )
    assert (run / "summary.txt").read_text().splitlines()[0] == f"revision {revision} tree {tree}", result.stderr
    return result, run


def calls(root: Path, name: str) -> list[str]:
    file = root / f"{name}.calls"
    return file.read_text().splitlines() if file.exists() else []


@pytest.mark.parametrize("versioned", [True, False], ids=["preferred", "fallback-name"])
def test_selected_python_reaches_docs_and_child_commands(sequence: Path, versioned: bool) -> None:
    name = "python3.13" if versioned else "python3"
    if versioned:
        candidate(sequence, "python3", "cpython 3.9.6")
    version = f"cpython {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    selected = candidate(sequence, name, version, usable=True)
    result, run = run_sequence(sequence, "docs-smoke")
    assert f"{name}:child" in calls(sequence, "python"), "The docs-smoke child did not use the selected Python"
    if versioned:
        assert "python3:child" not in calls(sequence, "python")
    assert result.returncode == 0, result.stdout + result.stderr
    assert calls(sequence, "phase") == ["checkout", "host-python", "docs-smoke"]
    diagnostics = [] if versioned else ["python3.13: missing from PATH"]
    assert (run / "host-python.log").read_text().splitlines() == [
        *diagnostics, f"Selected host Python {selected} ({version})",
    ]
    docs_log = (run / "docs-smoke.log").read_text().splitlines()
    assert "guide commands reached selected Python" in docs_log
    assert "1 check passed: operator guide" in docs_log
    assert "env shebang reached selected Python" in docs_log
    assert (run / "checked-venv/bin/python").is_file()
    assert (run / "summary.txt").read_text().endswith("steps: 3/3 completed\nresult: ok\n")


@pytest.mark.parametrize(("versions", "diagnostics"), [
    (("pypy 3.13.1", "cpython 3.9.6"), ("found pypy 3.13.1", "found cpython 3.9.6")),
    ((None, None), ("python3.13: missing from PATH", "python3: missing from PATH")),
    (("", None), ("unusable version report", "python3: missing from PATH")),
], ids=["unsupported", "missing", "unusable"])
def test_host_python_refuses_before_docs(sequence: Path, versions: tuple[str | None, ...],
                                         diagnostics: tuple[str, ...]) -> None:
    for name, version in zip(("python3.13", "python3"), versions, strict=True):
        if version is not None:
            candidate(sequence, name, version)
    result, run = run_sequence(sequence, "docs-smoke")
    assert "docs-smoke" not in calls(sequence, "phase"), "Unsupported Python reached the docs-smoke phase"
    assert result.returncode != 0
    output = (run / "host-python.log").read_text()
    assert all(diagnostic in output for diagnostic in diagnostics)
    assert "Install CPython 3.13" in output
    assert (run / "summary.txt").read_text().endswith("steps: 1/3 completed\nresult: failed\n")


def test_source_check_needs_no_python(sequence: Path) -> None:
    result, run = run_sequence(sequence, "source-check")
    assert result.returncode == 0, result.stdout + result.stderr
    assert calls(sequence, "phase") == ["checkout"]
    assert "Source gitlinks 0" in (run / "summary.txt").read_text()


def test_full_preflight_failure_does_no_docker_work(sequence: Path) -> None:
    candidate(sequence, "python3", "cpython 3.9.6")
    result, run = run_sequence(sequence, None)
    assert not calls(sequence, "docker"), "Early preflight failure invoked Docker"
    phases = calls(sequence, "phase")
    assert not set(phases) - {"checkout", "host-python"}, f"Early preflight failure entered later phases: {phases}"
    assert result.returncode != 0
    assert phases == ["checkout", "host-python"]
    summary = (run / "summary.txt").read_text()
    assert "checkout exit=0 " in summary and "Source gitlinks 0\n" in summary
    assert "host-python exit=1 " in summary and summary.endswith("result: failed\n")
    assert "found cpython 3.9.6" in (run / "host-python.log").read_text()


def test_exit_sweeps_deploy_entered_before_start_marker(sequence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEQUENCE_TEST_PARTIAL_DEPLOY", "1")
    candidate(sequence, "python3", "cpython 3.13.0", usable=True)
    result, run = run_sequence(sequence, "deploy")
    assert result.returncode != 0
    assert not (run / "deploy-started").exists()
    project = (sequence / "deploy-ready").read_text()
    assert project.startswith("pn-run-") and project.endswith("-deploy")
    docker = [json.loads(line) for line in calls(sequence, "docker")]
    assert len(docker) == 7
    listings = [argv for argv in docker if argv[1] == "ls"]
    assert [argv[0] for argv in listings] == ["container", "volume", "network"] * 2
    assert all(argv[-2:] == ["--filter", f"label=com.docker.compose.project={project}"] for argv in listings)
    assert docker[1] == ["container", "rm", "--force", "synthetic-container"]
    assert (sequence / "removed").is_file()
    summary = (run / "summary.txt").read_text()
    assert "deploy exit=" not in summary
    assert f"deploy fallback: 1 found, 0 left for {project}" in summary
    assert summary.endswith("result: failed\n")


def dispatch(root: Path, args: list[str]) -> int:
    tool, *argv = args
    partial_deploy = os.environ.get("SEQUENCE_TEST_PARTIAL_DEPLOY") == "1"
    if tool == "docker":
        with (root / "docker.calls").open("a") as output:
            print(json.dumps(argv), file=output)
        if not partial_deploy or not (root / "deploy-ready").exists():
            return 91
        if argv[:2] == ["container", "ls"] and not (root / "removed").exists():
            print("synthetic-container")
        elif argv == ["container", "rm", "--force", "synthetic-container"]:
            (root / "removed").touch()
        return 0
    if argv[0] in {"inside", "plan"}:
        return 0
    action, phase, option, log, separator, *command = argv
    assert (action, option, separator) == ("step", "--log", "--")
    with (root / "phase.calls").open("a") as output:
        print(phase, file=output)
    with Path(log).open("w") as output:
        if phase in {"checkout", "host-python", "docs-smoke"}:
            rc = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, timeout=20).returncode
            if rc == 0 and phase == "docs-smoke":
                venv = Path(log).parent / "checked-venv"
                for invocation in (["python3", "-c", "pass"], ["from-env"],
                                   ["python3.13", "-m", "venv", "--without-pip", str(venv)]):
                    rc = subprocess.run(invocation, stdout=output, stderr=subprocess.STDOUT, timeout=10).returncode
                    if rc:
                        break
            return rc
        if partial_deploy and phase in {"web-deps", "image", "image-metadata", "browser-install"}:
            return 0
        if partial_deploy and phase == "deploy":
            project = command[-1] + "-deploy"
            (root / "deploy-ready").write_text(project)
            os.kill(os.getppid(), signal.SIGTERM)
            return 93
        print(f"Unexpected phase {phase}", file=output)
        return 92


if __name__ == "__main__":
    raise SystemExit(dispatch(Path(os.environ["SEQUENCE_TEST_ROOT"]), sys.argv[1:]))
