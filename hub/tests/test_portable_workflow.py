"""Check hosted source and advisory workflow dispatch and execution."""

import re
from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
ACTION_PIN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}")
ADVISORY_PATHS = {
    ".github/workflows/dependency-advisories.yml",
    "scripts/check_dependency_advisories.py",
    "scripts/dependency-advisories.toml",
    "hub/requirements.lock",
    "hub/requirements-dev.lock",
    "web/package-lock.json",
    "hub/tests/test_dependency_advisories.py",
}


def load_workflow(name: str, inventory: str) -> tuple[Any, list[Any]]:
    path = WORKFLOWS / name
    assert path.is_file(), inventory
    source = path.read_text()
    # BaseLoader preserves the literal 'on' key, which SafeLoader can interpret as a boolean.
    events = yaml.load(source, Loader=yaml.BaseLoader).get("on")
    assert "secrets." not in source, "workflow must not reference secrets"
    workflow = yaml.safe_load(source)
    assert workflow["permissions"] == {"contents": "read"}, "workflow permissions must be contents: read"
    return events, list(workflow["jobs"].values())


def read_only_job(job: Any, **inputs: int) -> list[Any]:
    assert "permissions" not in job, "job must not override workflow permissions"
    assert type(job.get("timeout-minutes")) is int and job["timeout-minutes"] > 0, "job needs an integer timeout"
    assert not {"continue-on-error", "if", "needs"} & job.keys(), "job must run and propagate failures independently"
    steps = job["steps"]
    assert isinstance(steps, list), "job must define an ordered list of steps"
    for step in steps:
        assert "continue-on-error" not in step, "step must propagate failures"
        if "uses" in step:
            assert ACTION_PIN.fullmatch(step["uses"]), "actions must be pinned to full commit IDs"
    checkout = steps[0]
    assert checkout["uses"].startswith("actions/checkout@"), "job must check out the pull request"
    assert checkout["with"] == {"persist-credentials": False, **inputs}, "checkout must use the default ref without retaining credentials"
    return steps


def assert_setup(step: Any, action: str, inputs: dict[str, str]) -> None:
    assert step["uses"].startswith(f"actions/{action}@"), f"job must provision {action}"
    assert "cache" not in step["with"], f"{action} must not enable dependency caching"
    assert step["with"] == inputs, f"unexpected {action} inputs"


def test_portable_pull_request_workflow() -> None:
    events, jobs = load_workflow(
        "portable-checks.yml", "no pull request workflow invokes the documented portable runner"
    )
    assert events == {"pull_request": ""}, "portable checks must run on pull_request only"
    job, = jobs
    assert job["runs-on"] == "ubuntu-24.04", "portable checks require a GitHub-hosted Ubuntu runner"
    checkout, python, node, run = read_only_job(job, **{"fetch-depth": 0})
    assert all("if" not in step for step in (checkout, python, node, run)), "portable steps must run unconditionally"
    assert_setup(python, "setup-python", {"python-version": "3.13"})
    assert_setup(node, "setup-node", {"node-version": "22", "package-manager-cache": "false"})
    assert run.get("shell") == "bash", "portable checks must use the bounded Bash runner"
    assert run.get("env") == {"PR_HEAD": "${{ github.event.pull_request.head.sha }}"}
    assert run["run"].splitlines() == [
        "printf 'pull request head %s\\n' \"$PR_HEAD\"",
        "scripts/check",
    ], "portable job must invoke scripts/check directly and propagate its exit"


def test_linux_advisory_pull_request_workflow() -> None:
    events, jobs = load_workflow("dependency-advisories.yml", "no native Linux advisory workflow")
    assert set(events) == {"pull_request"}, "advisory workflow must run on pull_request only"
    assert set(events["pull_request"]) == {"paths"}, "advisory workflow must use a PR path filter"
    paths = events["pull_request"]["paths"]
    assert len(paths) == len(ADVISORY_PATHS) and set(paths) == ADVISORY_PATHS, "unexpected advisory PR path filter"
    job, = jobs
    assert job["runs-on"] == "${{ matrix.runner }}", "advisory job must use the hosted matrix runner"
    assert job["strategy"] == {
        "fail-fast": False,
        "matrix": {"include": [
            {"runner": "ubuntu-24.04", "machine": "x86_64"},
            {"runner": "ubuntu-24.04-arm", "machine": "aarch64"},
        ]},
    }, "advisory matrix must map each hosted runner to its native machine and run both legs"

    checkout, python, scan, upload = read_only_job(job)
    assert all("if" not in step for step in (checkout, python, scan)), "advisory scan must run unconditionally"
    assert_setup(python, "setup-python", {"python-version": "3.13"})
    assert scan.get("shell") == "bash", "advisory scan must use Bash with failure propagation"
    assert scan.get("env") == {
        "EXPECTED_MACHINE": "${{ matrix.machine }}", "PR_HEAD": "${{ github.event.pull_request.head.sha }}",
    }, "advisory scan must pass the expected architecture through the environment"
    assert "${{" not in scan["run"], "advisory scan must not interpolate Actions expressions into Bash"
    commands = [line.strip() for line in scan["run"].splitlines()]
    scanner = [line for line in commands if "scripts/check_dependency_advisories.py" in line]
    assert scanner == [
        'timeout 220s python3.13 scripts/check_dependency_advisories.py --run "$run" 2>&1 | tee -a "$evidence" || status=$?',
    ] and 'if (( status != 0 )); then exit "$status"; fi' in commands, (
        "advisory scan must invoke the bounded live checker and propagate its exit"
    )

    assert upload["uses"].startswith("actions/upload-artifact@"), "advisory evidence must use a separate upload step"
    assert upload.get("if") == "always()", "advisory evidence must be uploaded even after a failed scan"
    assert upload["with"]["if-no-files-found"] == "error", "missing advisory evidence must fail the upload"
    assert upload["with"]["name"] == "dependency-advisories-${{ matrix.machine }}", "artifacts must be unique per leg"
    assert upload["with"]["path"].splitlines() == [
        "${{ runner.temp }}/dependency-advisories.txt",
        "${{ runner.temp }}/dependency-advisories/report.json",
        "${{ runner.temp }}/dependency-advisories/scanner.stderr",
        "${{ runner.temp }}/dependency-advisories/scanner.exit",
    ], "only the advisory evidence files may be uploaded"
