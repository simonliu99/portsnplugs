"""Check the hosted source workflow's dispatch and execution contract."""

import re
from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
ACTION_PIN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}")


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


def read_only_job(job: Any) -> list[Any]:
    assert "permissions" not in job, "job must not override workflow permissions"
    assert type(job.get("timeout-minutes")) is int and job["timeout-minutes"] > 0, "job needs an integer timeout"
    assert not {"continue-on-error", "if", "needs"} & job.keys(), "job must run and propagate failures independently"
    steps = job["steps"]
    for step in steps:
        assert "continue-on-error" not in step, "step must propagate failures"
        if "uses" in step:
            assert ACTION_PIN.fullmatch(step["uses"]), "actions must be pinned to full commit IDs"
    checkout = steps[0]
    assert checkout["uses"].startswith("actions/checkout@"), "job must check out the pull request"
    assert checkout["with"] == {"persist-credentials": False}, "checkout must use the default ref without retaining credentials"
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
    checkout, python, node, run = read_only_job(job)
    assert all("if" not in step for step in (checkout, python, node, run)), "portable steps must run unconditionally"
    assert_setup(python, "setup-python", {"python-version": "3.13"})
    assert_setup(node, "setup-node", {"node-version": "22", "package-manager-cache": "false"})
    assert run.get("shell") == "bash", "portable checks must use the bounded Bash runner"
    assert run.get("env") == {"PR_HEAD": "${{ github.event.pull_request.head.sha }}"}
    assert run["run"].splitlines() == [
        "printf 'pull request head %s\\n' \"$PR_HEAD\"",
        "scripts/check",
    ], "portable job must invoke scripts/check directly and propagate its exit"
