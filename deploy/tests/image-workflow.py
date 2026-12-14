#!/usr/bin/env python3
"""Check the Actions workflow and replay its shell steps without registry access."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml


BUILD_IMAGE = "portsnplugs:build"
REGISTRY_IMAGE = "ghcr.io/simonliu99/portsnplugs"
REPOSITORY = "https://github.com/simonliu99/portsnplugs.git"
MASTER = "refs/heads/master"
HIGHER = "refs/tags/v10.20.30"
LOWER = "refs/tags/v10.9.99"
REVISION = "f2" * 20
OTHER_OID = "a1" * 20
ACTOR = "synthetic-actor"
TOKEN = "synthetic-workflow-token"

FAKE_TOOL = '''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
call = [tool, *args]
if tool == "docker" and args[0] == "login":
    call.append(sys.stdin.read())
with open(os.environ["CALLS"], "a") as log:
    print(json.dumps(call), file=log)

if tool == "git":
    if args == ["rev-parse", "HEAD"]:
        print(os.environ["TEST_REVISION"])
    elif args[0] == "ls-remote":
        sys.stdout.write(os.environ["TEST_ROWS"])
        sys.exit(int(os.environ["TEST_LOOKUP_EXIT"]))
    else:
        sys.exit("Unexpected Git command")
elif args[0] not in ("build", "login", "tag", "push"):
    sys.exit("Unexpected Docker command")
elif args == ["push", os.environ["TEST_FAIL_PUSH"]]:
    sys.exit(23)
'''


def check_no_merge_keys(node):
    if isinstance(node, dict):
        assert "<<" not in node, "Workflow mappings must use whole-node aliases"
        for value in node.values():
            check_no_merge_keys(value)
    elif isinstance(node, list):
        for value in node:
            check_no_merge_keys(value)


def check_structure(workflow):
    check_no_merge_keys(workflow)
    assert set(workflow) == {"name", "on", "defaults", "env", "jobs"}
    assert workflow["on"] == {
        "pull_request": "",
        "push": {"branches": ["master"], "tags": ["v[0-9]+.[0-9]+.[0-9]+"]},
    }
    assert workflow["defaults"] == {"run": {"shell": "bash"}}
    assert workflow["env"] == {"BUILD_IMAGE": BUILD_IMAGE}
    assert set(workflow["jobs"]) == {"build", "publish"}
    build = workflow["jobs"]["build"]
    publish = workflow["jobs"]["publish"]
    assert set(build) == {"if", "permissions", "runs-on", "steps"}
    assert set(publish) == {*build, "concurrency"}
    assert build["permissions"] == {"contents": "read"}, "PR job must have only contents: read"
    assert publish["permissions"] == {"contents": "read", "packages": "write"}
    assert build["runs-on"] == publish["runs-on"] == "ubuntu-24.04"
    assert build["if"] == "github.event_name == 'pull_request'"
    assert publish["if"] == (
        "github.event_name == 'push' && github.repository == 'simonliu99/portsnplugs'"
        " && !github.event.deleted"
    )
    assert publish["concurrency"] == {
        "group": "${{ github.ref == 'refs/heads/master' && 'image-edge' || 'image-latest' }}",
        "queue": "max",
        "cancel-in-progress": "false",
    }

    checkout, build_step = build["steps"]
    publish_checkout, publish_build, login, push = publish["steps"]
    assert checkout is publish_checkout and build_step is publish_build
    assert checkout == {
        "name": "Check out source",
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "with": {"persist-credentials": "false"},
    }
    assert set(build_step) == set(push) == {"name", "run"}
    assert set(login) == {"name", "env", "run"}
    assert login["env"] == {"GHCR_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}
    return build["steps"], publish["steps"]


def replay(steps, scratch, ref, *, rows="", lookup_exit=0, fail_push=""):
    fake_git = scratch / "git"
    fake_git.write_text(FAKE_TOOL)
    fake_git.chmod(0o700)
    (scratch / "docker").symlink_to(fake_git.name)
    home = scratch / "home"
    home.mkdir(mode=0o700)
    calls = scratch / "calls.jsonl"
    env = {
        "HOME": str(home),
        "PATH": f"{scratch}:{Path(sys.executable).parent}:/usr/bin:/bin",
        "CALLS": str(calls),
        "BUILD_IMAGE": BUILD_IMAGE,
        "GITHUB_ACTOR": ACTOR,
        "GITHUB_REF": ref,
        "TEST_REVISION": REVISION,
        "TEST_ROWS": rows,
        "TEST_LOOKUP_EXIT": str(lookup_exit),
        "TEST_FAIL_PUSH": fail_push,
    }
    output = []
    status = 0
    for index, step in enumerate(steps):
        if "run" not in step:
            continue
        script = scratch / f"step-{index}.sh"
        script.write_text(step["run"])
        step_env = env | {"GHCR_TOKEN": TOKEN} if "env" in step else env
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
            env=step_env, cwd=home, capture_output=True, text=True, timeout=10, check=False,
        )
        output.extend((result.stdout, result.stderr))
        status = result.returncode
        if status:
            break
    transcript = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return status, transcript, "".join(output)


def push_calls(tag):
    target = f"{REGISTRY_IMAGE}:{tag}"
    return [["docker", "tag", BUILD_IMAGE, target], ["docker", "push", target]]


def main(run):
    workflow = yaml.load(Path(".github/workflows/image.yml").read_text(), Loader=yaml.BaseLoader)
    build, publish = check_structure(workflow)

    build_calls = [
        ["git", "rev-parse", "HEAD"],
        ["docker", "build", "--platform", "linux/amd64", "--build-arg", f"VCS_REF={REVISION}",
         "--file", "deploy/Dockerfile", "--tag", BUILD_IMAGE, "."],
    ]
    publish_calls = [*build_calls, ["docker", "login", "ghcr.io", "--username", ACTOR, "--password-stdin", TOKEN + "\n"]]
    master_lookup = ["git", "ls-remote", "--exit-code", REPOSITORY, MASTER]
    version_lookup = ["git", "ls-remote", "--exit-code", "--refs", "--tags", "--sort=-version:refname", REPOSITORY, "v*"]
    master_calls = [*publish_calls, ["git", "rev-parse", "HEAD"], *push_calls(REVISION)]
    higher_calls = [*publish_calls, *push_calls("v10.20.30")]
    lower_calls = [*publish_calls, *push_calls("v10.9.99")]
    master_row = f"{REVISION}\t{MASTER}\n"
    prerelease_row = f"{OTHER_OID}\trefs/tags/v11.0.0-rc.1\n"
    # ls-remote --refs omits peeled rows and Git returns version order, highest first.
    version_rows = prerelease_row + f"{OTHER_OID}\t{HIGHER}\n{REVISION}\t{LOWER}\n"

    checks = 1  # Workflow structure

    def verify(name, steps, ref, expected_calls, *, expected_exit=0, message="", **inputs):
        nonlocal checks
        with tempfile.TemporaryDirectory(dir=run, prefix="image-workflow-") as temp:
            status, transcript, output = replay(steps, Path(temp), ref, **inputs)
        assert transcript == expected_calls, f"{name}: unexpected command transcript: {transcript!r}"
        assert status == expected_exit, f"{name}: expected exit {expected_exit}, got {status}: {output}"
        assert message in output, f"{name}: missing message {message!r}: {output}"
        checks += 1

    verify("pull request build", build, "refs/pull/37/merge", build_calls)
    verify("current master pushes SHA and edge", publish, MASTER,
           [*master_calls, master_lookup, *push_calls("edge")], rows=master_row)
    verify("stale master pushes only SHA", publish, MASTER, [*master_calls, master_lookup],
           rows=f"{OTHER_OID}\t{MASTER}\n", message="Skipping edge")
    verify("highest stable version pushes version and latest", publish, HIGHER,
           [*higher_calls, version_lookup, *push_calls("latest")], rows=version_rows)
    verify("lower version pushes only its version", publish, LOWER, [*lower_calls, version_lookup],
           rows=version_rows, message="Skipping latest")
    verify("master lookup failure", publish, MASTER, [*master_calls, master_lookup],
           lookup_exit=2, expected_exit=2)
    verify("version lookup failure", publish, HIGHER, [*higher_calls, version_lookup],
           lookup_exit=2, expected_exit=2)
    verify("identifying push failure stops before lookup", publish, MASTER, master_calls,
           fail_push=f"{REGISTRY_IMAGE}:{REVISION}", expected_exit=23)
    verify("alias push failure fails publication", publish, HIGHER,
           [*higher_calls, version_lookup, *push_calls("latest")], rows=version_rows,
           fail_push=f"{REGISTRY_IMAGE}:latest", expected_exit=23)
    verify("duplicate master rows", publish, MASTER, [*master_calls, master_lookup],
           rows=master_row * 2, expected_exit=1, message="Expected one valid master ref")
    verify("malformed master row", publish, MASTER, [*master_calls, master_lookup],
           rows=f"short\t{MASTER}\n", expected_exit=1, message="Expected one valid master ref")
    verify("no stable tag", publish, HIGHER, [*higher_calls, version_lookup],
           rows=prerelease_row, expected_exit=1, message="Expected a stable version tag")
    verify("malformed stable tag row", publish, HIGHER, [*higher_calls, version_lookup],
           rows=f"short\t{HIGHER}\n", expected_exit=1, message="Invalid object ID")

    for ref in ("refs/tags/v1x2x3", "refs/tags/v1.2.3-rc.1", "refs/tags/latest", "refs/heads/main", "refs/pull/1/merge"):
        verify(f"ref rejection for {ref}", publish, ref, publish_calls,
               expected_exit=1, message=f"Unsupported publish ref: {ref}")

    print(f"{checks} checks passed: workflow structure and synthetic Git and Docker transcripts")


if __name__ == "__main__":
    os.umask(0o077)
    main(Path(sys.argv[1]))
