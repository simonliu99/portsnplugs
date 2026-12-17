#!/usr/bin/env python3
"""Check the Actions workflow and replay its steps against a synthetic registry, attestation store and verifier.

The structure check and every replay case run independently and each failure is printed, so a broken
structure assertion cannot hide a replay result. Fakes model the tools' output shapes: `imagetools inspect
--raw` prints the registry's manifest bytes, `--format '{{json .Image}}'` prints the image configuration,
and the Buildx metadata file carries `containerimage.digest` and `containerimage.config.digest`.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

import yaml

BUILD_IMAGE = "portsnplugs:build"
REGISTRY_IMAGE = "ghcr.io/simonliu99/portsnplugs"
BUILDKIT_IMAGE = re.compile(r"moby/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}")
REPOSITORY = "https://github.com/simonliu99/portsnplugs.git"
CANONICAL_REPOSITORY = "simonliu99/portsnplugs"
WORKFLOW = Path(".github/workflows/release-image.yml")
LEGACY_WORKFLOW = Path(".github/workflows/image.yml")
MASTER = "refs/heads/master"
HIGHER = "refs/tags/v10.20.30"
LOWER = "refs/tags/v10.9.99"
REVISION = "f2" * 20
OTHER_OID = "a1" * 20
ACTOR = "synthetic-actor"
TOKEN = "synthetic-workflow-token"
SLSA = "https://slsa.dev/provenance/v1"
SIGNER = "simonliu99/portsnplugs/.github/workflows/release-image.yml"
LEGACY_SIGNER = "simonliu99/portsnplugs/.github/workflows/image.yml"
ATTEST = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
# The staged build's manifest and an older published image, with their digests computed independently.
STAGED_RAW = (
    '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":'
    '"application/vnd.oci.image.config.v1+json","digest":"sha256:' + "c0" * 32 + '","size":1514},"layers":'
    '[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:' + "d1" * 32 + '",'
    '"size":29871}]}'
)
STAGED = "sha256:882894108ea867bf31cdf5f9756ff540a5cfd9f2b5d95e9ea522060a4348f74b"
CONFIG = "sha256:" + "c0" * 32
SECOND_RAW = STAGED_RAW.replace("c0", "c2").replace("d1", "d3")
SECOND = "sha256:b63cb193f574f85c9a4633227b741e7f1bb6ebe3098cba7353f0303ccaeb768f"

FAKE_TOOL = r'''#!/usr/bin/env python3
import hashlib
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
state_path = Path(os.environ["STATE"])
state = json.loads(state_path.read_text())
knobs = json.loads(os.environ["KNOBS"])
repository = os.environ["REGISTRY_IMAGE"]


def save():
    state_path.write_text(json.dumps(state))


def digest_of(raw):
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


def resolve(reference):
    """Return the manifest digest a registry reference names, or exit as the registry does."""
    name, _, digest = reference.partition("@")
    if digest:
        if name == repository and digest in state["manifests"]:
            return digest
    elif reference.rpartition(":")[0] == repository and reference in state["tags"]:
        return state["tags"][reference]
    sys.exit(f"ERROR: {reference}: not found")


def option(name):
    return args[args.index(name) + 1] if name in args else None


if tool == "git":
    if args == ["rev-parse", "HEAD"]:
        print(os.environ["TEST_REVISION"])
    elif args[0] == "ls-remote":
        sys.stdout.write(knobs.get("rows", ""))
        sys.exit(knobs.get("lookup_exit", 0))
    else:
        sys.exit("Unexpected Git command")
elif tool == "gh":
    assert args[:2] == ["attestation", "verify"], args
    if knobs.get("verify") == "fail":
        sys.exit("verification service unavailable")
    subject = args[2]
    assert subject.startswith("oci://"), subject
    digest = resolve(subject[len("oci://"):])
    if "--bundle-from-oci" not in args:
        sys.exit("no attestation bundle source")
    checks = {"repo": option("--repo"), "workflow": option("--signer-workflow"),
              "predicate": option("--predicate-type"), "source_digest": option("--source-digest"),
              "source_ref": option("--source-ref")}
    for attestation in state["attestations"]:
        if attestation["subject"] != f"{repository}@{digest}" or attestation["predicate"] != checks["predicate"]:
            continue
        if checks["repo"] is None or checks["workflow"] is None or checks["predicate"] is None:
            continue
        if attestation["repo"] != checks["repo"] or attestation["workflow"] != checks["workflow"]:
            continue
        if checks["source_digest"] is not None and attestation["source_digest"] != checks["source_digest"]:
            continue
        if checks["source_ref"] is not None and attestation["source_ref"] != checks["source_ref"]:
            continue
        if "--deny-self-hosted-runners" in args and attestation["runner"] != "github-hosted":
            continue
        print(f"Loaded 1 attestation from {repository}@{digest}")
        sys.exit(0)
    sys.exit(f"no attestation for {repository}@{digest} matched the policy")
elif args[:2] == ["buildx", "create"] or args[0] == "build":
    pass
elif args[0] == "login":
    pass
elif args[:2] == ["buildx", "build"]:
    stage = knobs.get("stage", "ok")
    if stage == "fail":
        sys.exit("ERROR: failed to solve")
    build_args = dict(value.split("=", 1) for flag, value in zip(args, args[1:]) if flag == "--build-arg")
    raw = os.environ["TEST_STAGED_RAW"]
    config = os.environ["TEST_CONFIG"]
    if "--provenance=false" not in args or stage == "index":
        raw = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                          "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                                         "digest": digest_of(raw), "platform": {"os": "linux", "architecture": "amd64"}},
                                        {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                                         "digest": "sha256:" + "e4" * 32,
                                         "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}]})
    digest = digest_of(raw)
    if stage == "malformed":
        digest = "sha256:" + "Z" * 64
    if stage == "config":
        digest = config
    state["manifests"][digest_of(raw)] = {"raw": raw, "config": {
        "architecture": "amd64", "os": "linux",
        "config": {"Labels": {"org.opencontainers.image.revision": build_args.get("VCS_REF", ""),
                              "org.opencontainers.image.source": "https://github.com/simonliu99/portsnplugs"}}}}
    if knobs.get("active_workflow") and knobs.get("license") != "missing":
        labels = state["manifests"][digest_of(raw)]["config"]["config"]["Labels"]
        labels["org.opencontainers.image.licenses"] = knobs.get("license", "AGPL-3.0-or-later")
    Path(option("--metadata-file")).write_text(json.dumps({
        "buildx.build.ref": "portsnplugs-publish/portsnplugs-publish0/synthetic",
        "containerimage.config.digest": config, "containerimage.digest": digest,
        "containerimage.descriptor": {"mediaType": json.loads(raw)["mediaType"], "digest": digest},
        "image.name": repository,
    }, indent=2))
    save()
elif args[:3] == ["buildx", "imagetools", "inspect"]:
    reference = args[-1]
    digest = resolve(reference)
    entry = state["manifests"][digest]
    raw = entry["raw"]
    if knobs.get("remote") == "different" and reference.endswith("@" + digest):
        raw = raw.replace("29871", "29872")
    if knobs.get("readback") == "repackaged" and "@" not in reference:
        raw = raw.replace("29871", "29873")
    if "--raw" in args:
        sys.stdout.write(raw)
    elif option("--format") == "{{json .Image}}":
        if json.loads(raw)["mediaType"] == "application/vnd.oci.image.index.v1+json":
            print(json.dumps({"linux/amd64": entry["config"]}))
        else:
            print(json.dumps(entry["config"]))
    else:
        sys.exit("Unexpected imagetools inspect form")
elif args[:3] == ["buildx", "imagetools", "create"]:
    target = option("--tag")
    if target == knobs.get("promote_fail"):
        sys.exit("ERROR: failed to push")
    source = args[-1]
    digest = resolve(source)
    raw = state["manifests"][digest]["raw"]
    if "--prefer-index=false" not in args:
        raw = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                          "manifests": [{"mediaType": json.loads(raw)["mediaType"], "digest": digest,
                                         "platform": {"os": "linux", "architecture": "amd64"}}]})
        state["manifests"][digest_of(raw)] = {"raw": raw, "config": state["manifests"][digest]["config"]}
    state["tags"][target] = digest_of(raw)
    state["promotions"].append(target)
    save()
else:
    sys.exit(f"Unexpected Docker command {args}")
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
    assert workflow["name"] == "Release image"
    assert workflow["on"] == {
        "pull_request": "",
        "push": {"tags": ["v*"]},
    }
    assert workflow["defaults"] == {"run": {"shell": "bash"}}
    assert set(workflow["env"]) == {"BUILD_IMAGE", "REGISTRY_IMAGE", "BUILDKIT_IMAGE"}
    assert workflow["env"]["BUILD_IMAGE"] == BUILD_IMAGE and workflow["env"]["REGISTRY_IMAGE"] == REGISTRY_IMAGE
    assert BUILDKIT_IMAGE.fullmatch(workflow["env"]["BUILDKIT_IMAGE"]), (
        f"BuildKit daemon image must be a version tag with its digest: {workflow['env']['BUILDKIT_IMAGE']}")
    assert set(workflow["jobs"]) == {"build", "publish"}
    build = workflow["jobs"]["build"]
    publish = workflow["jobs"]["publish"]
    assert set(build) == {"if", "permissions", "runs-on", "steps"}
    assert set(publish) == {*build, "concurrency"}
    assert build["permissions"] == {"contents": "read"}, "PR job must have only contents: read"
    assert publish["permissions"] == {
        "contents": "read", "packages": "write", "id-token": "write", "attestations": "write",
    }, f"Unexpected publish permissions {publish['permissions']}"
    assert build["runs-on"] == publish["runs-on"] == "ubuntu-24.04"
    assert build["if"] == "github.event_name == 'pull_request'"
    assert publish["if"] == (
        "github.event_name == 'push' && github.ref_type == 'tag' && github.repository == 'simonliu99/portsnplugs'"
        " && !github.event.deleted"
    )
    assert publish["concurrency"] == {
        "group": "image-latest",
        "queue": "max",
        "cancel-in-progress": "false",
    }

    checkout, build_step = build["steps"]
    guard, publish_checkout, builder, login, stage, staged, attest, verify, promote = publish["steps"]
    assert checkout is publish_checkout
    assert checkout == {"name": "Check out source", "uses": CHECKOUT, "with": {"persist-credentials": "false"}}
    assert set(guard) == {"name", "run"}
    assert set(build_step) == {"name", "run"}
    assert set(builder) == {"name", "run"}
    assert re.search(r'--driver docker-container --driver-opt "image=\$BUILDKIT_IMAGE"', builder["run"]), (
        "The publish builder must use the container driver with the pinned BuildKit image")
    assert set(login) == {"name", "env", "run"}
    assert login["env"] == {"GHCR_TOKEN": "${{ secrets.GITHUB_TOKEN }}"}
    assert set(stage) == {"name", "id", "run"} and stage["id"] == "stage"
    for flag in ("--provenance=false", "--sbom=false", "--builder portsnplugs-publish", "--platform linux/amd64",
                 "push-by-digest=true", "--metadata-file"):
        assert flag in stage["run"], f"The staging build must pass {flag}"
    digest = "${{ steps.stage.outputs.digest }}"
    assert staged["env"] == {"DIGEST": digest} and promote["env"] == {"DIGEST": digest}
    assert attest == {
        "name": attest["name"], "uses": ATTEST,
        "with": {"subject-name": "${{ env.REGISTRY_IMAGE }}", "subject-digest": digest,
                 "push-to-registry": "true", "create-storage-record": "false"},
    }, f"Unexpected attestation step {attest}"
    assert verify["env"] == {"DIGEST": digest, "GH_TOKEN": "${{ github.token }}"}
    text = json.dumps(workflow)
    assert re.findall(r"secrets\.\w+", text) == ["secrets.GITHUB_TOKEN"], "Unexpected workflow secret references"


def select_jobs(workflow, event, ref, repository, deleted, fork):
    """Model the event filters and the predicate grammar used by these two workflows."""
    events = workflow["on"]
    if event not in events:
        return []
    ref_type = "tag" if ref.startswith("refs/tags/") else "branch"
    if event == "push":
        filters = events[event]
        key = {"branch": "branches", "tag": "tags"}[ref_type]
        assert set(filters) <= {"branches", "tags"}, f"Unmodeled push filters {filters!r}"
        name = ref.split("/", 2)[2]
        # Both workflows use literal patterns with *, or the legacy repeated digit class.
        patterns = [re.escape(pattern).replace(r"\*", "[^/]*").replace(r"\[0\-9\]\+", "[0-9]+")
                    for pattern in filters.get(key, [])]
        if not any(re.fullmatch(pattern, name) for pattern in patterns):
            return []
    else:
        assert event == "pull_request" and events[event] == "", f"Unmodeled event {event!r}"

    context = {
        "github.event_name": event,
        "github.ref_type": ref_type,
        "github.repository": repository,
        "github.event.deleted": deleted,
        "github.event.pull_request.head.repo.fork": fork,
    }

    def evaluate(atom):
        if atom.startswith("!"):
            value = context[atom[1:]]
            assert isinstance(value, bool), atom
            return not value
        match = re.fullmatch(r"(github\.[\w.]+) == '([^']+)'", atom)
        assert match, f"Unmodeled predicate {atom!r}"
        return context[match[1]] == match[2]

    selected = []
    for name, job in workflow["jobs"].items():
        predicate = job["if"].removeprefix("${{ ").removesuffix(" }}")
        # Evaluate each atom so a short-circuited clause cannot conceal syntax the fixture does not model.
        alternatives = [[evaluate(atom) for atom in group.split(" && ")] for group in predicate.split(" || ")]
        if any(all(group) for group in alternatives):
            selected.append(name)
    return selected


def expression(text, outputs):
    """Evaluate the few workflow expressions the steps use, and fail on any other."""
    values = {
        "secrets.GITHUB_TOKEN": TOKEN, "github.token": TOKEN, "env.REGISTRY_IMAGE": REGISTRY_IMAGE,
        "steps.stage.outputs.digest": outputs.get("stage", {}).get("digest", ""),
    }

    def substitute(match):
        assert match[1] in values, f"Unmodeled expression {match[1]}"
        return values[match[1]]
    return re.sub(r"\$\{\{ ([^}]+) \}\}", substitute, text)


def replay(steps, scratch, ref, workflow_env, signer, knobs):
    fake = scratch / "tool"
    fake.write_text(FAKE_TOOL)
    fake.chmod(0o700)
    for name in ("git", "docker", "gh"):
        (scratch / name).symlink_to(fake.name)
    home = scratch / "home"
    home.mkdir(mode=0o700)
    runner_temp = scratch / "runner-temp"
    runner_temp.mkdir()
    calls = scratch / "calls.jsonl"
    state = scratch / "state.json"
    old_tag = f"{REGISTRY_IMAGE}:edge"
    state.write_text(json.dumps({
        "manifests": {SECOND: {"raw": SECOND_RAW, "config": {"architecture": "amd64", "os": "linux", "config": {
            "Labels": {"org.opencontainers.image.revision": OTHER_OID}}}}},
        "tags": {old_tag: SECOND},
        # An earlier publication's valid attestation for the older image.
        "attestations": [{"subject": f"{REGISTRY_IMAGE}@{SECOND}", "predicate": SLSA,
                          "repo": CANONICAL_REPOSITORY, "workflow": LEGACY_SIGNER, "source_digest": OTHER_OID,
                          "source_ref": MASTER, "runner": "github-hosted"}],
        "promotions": [],
    }))
    env = {
        "HOME": str(home),
        "PATH": f"{scratch}:{Path(sys.executable).parent}:/usr/bin:/bin",
        "CALLS": str(calls),
        "STATE": str(state),
        "KNOBS": json.dumps(knobs),
        "GITHUB_ACTOR": ACTOR,
        "GITHUB_REF": ref,
        "RUNNER_TEMP": str(runner_temp),
        "TEST_REVISION": REVISION,
        "TEST_STAGED_RAW": STAGED_RAW,
        "TEST_CONFIG": CONFIG,
        **workflow_env,
    }
    output = []
    outputs: dict[str, dict[str, str]] = {}
    status = 0
    for index, step in enumerate(steps):
        if step.get("uses", "").startswith("actions/checkout@"):
            with calls.open("a") as log:
                print(json.dumps(["checkout", step["uses"], step["with"]]), file=log)
            continue
        if step.get("uses", "").startswith("actions/attest@"):
            inputs = {key: expression(value, outputs) for key, value in step["with"].items()}
            with calls.open("a") as log:
                print(json.dumps(["attest", inputs]), file=log)
            if knobs.get("attest") == "fail":
                status = 1
                output.append("attestation action failed")
                break
            record = json.loads(state.read_text())
            if knobs.get("attest") != "missing":
                attestation = {
                    "subject": f"{inputs['subject-name']}@{inputs['subject-digest']}", "predicate": SLSA,
                    "repo": CANONICAL_REPOSITORY, "workflow": signer, "source_digest": REVISION,
                    "source_ref": ref, "runner": "github-hosted",
                }
                if knobs.get("attest") in ("source_digest", "source_ref", "repo", "workflow"):
                    attestation[knobs["attest"]] = "wrong-" + attestation[knobs["attest"]]
                if knobs.get("attest") == "self-hosted":
                    attestation["runner"] = "self-hosted"
                if knobs.get("attest") == "subject":
                    attestation["subject"] = f"{REGISTRY_IMAGE}@{SECOND}"
                record["attestations"].append(attestation)
            state.write_text(json.dumps(record))
            continue
        script = scratch / f"step-{index}.sh"
        script.write_text(step["run"])
        github_output = scratch / f"output-{index}"
        github_output.touch()
        step_env = env | {key: expression(value, outputs) for key, value in step.get("env", {}).items()}
        step_env["GITHUB_OUTPUT"] = str(github_output)
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
            env=step_env, cwd=home, capture_output=True, text=True, timeout=20, check=False,
        )
        output.extend((result.stdout, result.stderr))
        if "id" in step:
            outputs[step["id"]] = dict(
                line.split("=", 1) for line in github_output.read_text().splitlines() if "=" in line)
        status = result.returncode
        if status:
            break
    transcript = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return status, transcript, json.loads(state.read_text()), "".join(output)


def replay_checks(run, workflow_path, case):
    workflow = yaml.load(workflow_path.read_text(), Loader=yaml.BaseLoader)
    failures = []
    passed = 0
    signer = f"{CANONICAL_REPOSITORY}/{workflow_path.as_posix()}"
    active = signer == SIGNER
    if active and case in (None, "workflow structure"):
        try:
            check_structure(workflow)
            passed += 1
        except AssertionError as error:
            failures.append(f"workflow structure: {error}")
    workflow_env = workflow["env"]

    staged_ref = f"{REGISTRY_IMAGE}@{STAGED}"
    checkout = ["checkout", CHECKOUT, {"persist-credentials": "false"}]
    builder = ["docker", "buildx", "create", "--name", "portsnplugs-publish", "--driver", "docker-container",
               "--driver-opt", f"image={workflow_env['BUILDKIT_IMAGE']}", "--bootstrap"]
    login = ["docker", "login", "ghcr.io", "--username", ACTOR, "--password-stdin", TOKEN + "\n"]
    stable_versions = {HIGHER: "v10.20.30", LOWER: "v10.9.99"}

    def expected_build_args(ref, staging):
        args = [f"VCS_REF={REVISION}"]
        if staging and active:
            args.insert(0, f"APP_VERSION={stable_versions[ref]}")
        return args

    def stage_command(ref):
        args = [word for value in expected_build_args(ref, staging=True) for word in ("--build-arg", value)]
        return [
            "docker", "buildx", "build", "--builder", "portsnplugs-publish", "--platform", "linux/amd64",
            "--provenance=false", "--sbom=false", *args, "--file", "deploy/Dockerfile",
            "--output", f"type=image,name={REGISTRY_IMAGE},push-by-digest=true,name-canonical=true,push=true",
            "--metadata-file", None, ".",
        ]
    check_calls = [
        ["docker", "buildx", "imagetools", "inspect", "--raw", staged_ref],
        ["docker", "buildx", "imagetools", "inspect", "--format", "{{json .Image}}", staged_ref],
        ["git", "rev-parse", "HEAD"],
    ]
    attest_call = ["attest", {"subject-name": REGISTRY_IMAGE, "subject-digest": STAGED,
                              "push-to-registry": "true", "create-storage-record": "false"}]

    def verify_calls(ref):
        return [["git", "rev-parse", "HEAD"], [
            "gh", "attestation", "verify", f"oci://{staged_ref}", "--bundle-from-oci", "--repo",
            "simonliu99/portsnplugs", "--signer-workflow", signer, "--predicate-type", SLSA,
            "--source-digest", REVISION, "--source-ref", ref, "--deny-self-hosted-runners"]]

    def promote_calls(tag):
        target = f"{REGISTRY_IMAGE}:{tag}"
        return [["docker", "buildx", "imagetools", "create", "--prefer-index=false", "--tag", target, staged_ref],
                ["docker", "buildx", "imagetools", "inspect", "--raw", target]]

    def through_stage(ref):
        return [checkout, builder, login, ["git", "rev-parse", "HEAD"], stage_command(ref)]

    def through_verify(ref):
        return [*through_stage(ref), *check_calls, attest_call, *verify_calls(ref)]

    version_lookup = ["git", "ls-remote", "--exit-code", "--refs", "--tags", "--sort=-version:refname", REPOSITORY, "v*"]
    higher_calls = [*through_verify(HIGHER), *promote_calls("v10.20.30")]
    lower_calls = [*through_verify(LOWER), *promote_calls("v10.9.99")]
    master_row = f"{REVISION}\t{MASTER}\n"
    prerelease_row = f"{OTHER_OID}\trefs/tags/v11.0.0-rc.1\n"
    # ls-remote --refs omits peeled rows and Git returns version order, highest first.
    version_rows = prerelease_row + f"{OTHER_OID}\t{HIGHER}\n{REVISION}\t{LOWER}\n"
    stopped_before_attest = through_stage(HIGHER)
    historical_cases = {"same-repository PR", "fork PR", "highest stable version promotes version and latest",
                        "lower version promotes only its version"}

    def verify(name, ref, expected_calls, *, event="push", repository=CANONICAL_REPOSITORY, deleted=False,
               fork=False, expected_jobs=("publish",), no_writes=False, promoted=(), expected_exit=0,
               message="", attested=None, **knobs):
        nonlocal passed
        if (case is not None and case != name) or (not active and case is None and name not in historical_cases):
            return
        if not active:
            name = f"historical workflow: {name}"
        try:
            selected = select_jobs(workflow, event, ref, repository, deleted, fork)
            steps = [step for job in selected for step in workflow["jobs"][job]["steps"]]
            with tempfile.TemporaryDirectory(dir=run, prefix="image-workflow-") as temp:
                status, transcript, state, output = replay(
                    steps, Path(temp), ref, workflow_env, signer,
                    {**knobs, "active_workflow": active},
                )
            if no_writes:
                staged = sorted(set(state["manifests"]) - {SECOND})
                assert not staged, f"expected zero staged writes, got {staged} from jobs {selected}"
                assert not any(call[:2] == ["docker", "login"] for call in transcript), (
                    "expected zero registry login calls")
            assert tuple(selected) == expected_jobs, f"selected jobs {selected}, expected {list(expected_jobs)}"
            for job in selected:
                permissions = {"contents": "read"}
                if job == "publish":
                    permissions.update({"packages": "write", "id-token": "write", "attestations": "write"})
                actual_permissions = workflow["jobs"][job].get("permissions", workflow.get("permissions"))
                assert actual_permissions == permissions, f"{job} permissions {actual_permissions}, expected {permissions}"
            for call in transcript:
                if call[:3] == ["gh", "attestation", "verify"]:
                    assert call[call.index("--signer-workflow") + 1] == signer, f"unexpected verifier signer: {call}"
            wanted = {f"{REGISTRY_IMAGE}:{tag}": STAGED for tag in promoted}
            actual = {tag: state["tags"][tag] for tag in state["promotions"]}
            if expected_exit == 0:
                assert all(state["tags"][tag] == STAGED for tag in state["promotions"]), (
                    f"promoted tag digest differs from verified {STAGED}: {actual}\n{output}")
            assert actual == wanted, f"{name}: promotions {actual}, expected {wanted or 'none'}"
            assert status == expected_exit, f"{name}: expected exit {expected_exit}, got {status}: {output}"
            assert message in output, f"{name}: missing message {message!r}: {output}"
            if attested is not None:
                subjects = [entry[1]["subject-digest"] for entry in transcript if entry[0] == "attest"]
                assert subjects == attested, f"{name}: attestation requests {subjects}, expected {attested}"
            for call in transcript:
                if call[:2] == ["docker", "build"] or call[:3] == ["docker", "buildx", "build"]:
                    args = [value for flag, value in zip(call, call[1:]) if flag == "--build-arg"]
                    expected = expected_build_args(ref, staging=call[:3] == ["docker", "buildx", "build"])
                    assert args == expected, f"{ref}: explicit build arguments {args}, expected {expected}"
                    unexpected = {"--secret", "--ssh", "--build-context"} & {word.split("=")[0] for word in call}
                    assert not unexpected, f"unexpected build inputs: {sorted(unexpected)}"
                if call[:3] == ["docker", "buildx", "build"] and "--metadata-file" in call:
                    position = call.index("--metadata-file") + 1
                    assert call[position].endswith("/runner-temp/stage-metadata.json"), call
                    call[position] = None
            if expected_calls is None:
                prefix = through_stage(ref)
                before_inspect = len(prefix)
                assert transcript[:before_inspect] == prefix and len(transcript) == before_inspect + 3
                inspected = transcript[before_inspect][-1]
                assert inspected != staged_ref and inspected.startswith(REGISTRY_IMAGE + "@")
            else:
                assert transcript == expected_calls, f"{name}: unexpected command transcript: {transcript!r}"
            passed += 1
            print(f"PASS {name}")
        except (AssertionError, subprocess.SubprocessError, OSError, KeyError, ValueError) as error:
            details = str(error) if isinstance(error, AssertionError) else traceback.format_exc()
            failures.append(f"{name}: {details}")

    pr_calls = [
        checkout,
        ["git", "rev-parse", "HEAD"],
        ["docker", "build", "--platform", "linux/amd64", "--build-arg", f"VCS_REF={REVISION}",
         "--file", "deploy/Dockerfile", "--tag", BUILD_IMAGE, "."],
    ]
    for name, fork in (("same-repository PR", False), ("fork PR", True)):
        verify(name, "refs/pull/37/merge", pr_calls, event="pull_request", fork=fork,
               expected_jobs=("build",), no_writes=True)
    verify("master push", MASTER, [], expected_jobs=(), no_writes=True, rows=master_row)
    verify("other branch push", "refs/heads/topic", [], expected_jobs=(), no_writes=True)
    verify("deleted stable tag", HIGHER, [], expected_jobs=(), no_writes=True, deleted=True)
    verify("wrong repository stable tag", HIGHER, [], expected_jobs=(), no_writes=True,
           repository="example-fork/portsnplugs")
    verify("highest stable version promotes version and latest", HIGHER,
           [*higher_calls, version_lookup, *promote_calls("latest")], promoted=("v10.20.30", "latest"),
           rows=version_rows, attested=[STAGED],
           message=f"Staged manifest {STAGED}: {MANIFEST}, linux/amd64")
    verify("lower version promotes only its version", LOWER, [*lower_calls, version_lookup],
           promoted=("v10.9.99",), rows=version_rows, message="Skipping latest")
    # The index digest comes from the fake build, so this case checks the transcript's prefix and stop point.
    verify("index refusal stops before attestation", HIGHER, None, expected_exit=1, attested=[],
           message=f"is not a single image manifest: {INDEX}", stage="index", rows=version_rows)
    verify("failed staging build", HIGHER, stopped_before_attest, expected_exit=1,
           attested=[], message="failed to solve", stage="fail")
    verify("malformed staged digest", HIGHER, stopped_before_attest, expected_exit=1,
           attested=[], message="Expected a manifest digest distinct from the config digest", stage="malformed")
    verify("staged digest equal to the config digest", HIGHER, stopped_before_attest, expected_exit=1,
           attested=[], message="Expected a manifest digest distinct from the config digest", stage="config")
    verify("different remote digest", HIGHER, [*stopped_before_attest, *check_calls], expected_exit=1, attested=[],
           message=f"The registry resolved {STAGED} to a manifest with digest", remote="different")
    if active:
        for value, observed in (("missing", "None"), ("MIT", "'MIT'")):
            verify(f"{value} license label stops before attestation", HIGHER, [*stopped_before_attest, *check_calls],
                   expected_exit=1, attested=[], license=value, rows=version_rows,
                   message=f"has unexpected OCI license label {observed}")
    for knob, label in (("missing", "missing attestation"), ("subject", "attestation for another image"),
                        ("source_digest", "wrong source commit"), ("source_ref", "wrong source ref"),
                        ("repo", "wrong repository"), ("workflow", "wrong signer workflow"),
                        ("self-hosted", "self-hosted runner")):
        verify(f"{label} stops before promotion", HIGHER, through_verify(HIGHER), expected_exit=1,
               attested=[STAGED], message="matched the policy", attest=knob, rows=version_rows)
    verify("failed verification stops before promotion", HIGHER, through_verify(HIGHER),
           expected_exit=1, attested=[STAGED], message="verification service unavailable", verify="fail")
    verify("repackaged tag readback fails publication", HIGHER, higher_calls, promoted=("v10.20.30",),
           expected_exit=1, message="not the verified", readback="repackaged", rows=version_rows)
    verify("version lookup failure", HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           lookup_exit=2, expected_exit=2)
    verify("identifying promotion failure stops before lookup", HIGHER,
           higher_calls[:-1], expected_exit=1, promote_fail=f"{REGISTRY_IMAGE}:v10.20.30")
    verify("alias promotion failure fails publication", HIGHER,
           [*higher_calls, version_lookup, promote_calls("latest")[0]], promoted=("v10.20.30",),
           rows=version_rows, promote_fail=f"{REGISTRY_IMAGE}:latest", expected_exit=1)
    verify("no stable tag", HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           rows=prerelease_row, expected_exit=1, message="Expected a stable version tag")
    verify("malformed stable tag row", HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           rows=f"short\t{HIGHER}\n", expected_exit=1, message="Invalid object ID")
    for ref in ("refs/tags/v1x2x3", "refs/tags/v1.2.3-rc.1"):
        verify(f"ref rejection for {ref}", ref, [], expected_exit=1, no_writes=True,
               message=f"Unsupported publish ref: {ref}")
    verify("non-v tag", "refs/tags/latest", [], expected_jobs=(), no_writes=True)
    verify("failed attestation action stops before promotion", HIGHER, [*stopped_before_attest, *check_calls, attest_call],
           expected_exit=1, message="attestation action failed", attest="fail", rows=version_rows)

    return passed, failures


def main(run, workflow_path, case):
    passed, failures = replay_checks(run, workflow_path, case)
    if workflow_path == WORKFLOW and case is None:
        historical_passed, historical_failures = replay_checks(run, LEGACY_WORKFLOW, None)
        passed += historical_passed
        failures.extend(historical_failures)
    for failure in failures:
        print(f"FAILED {failure}", file=sys.stderr)
    if failures:
        print(f"{len(failures)} of {passed + len(failures)} checks failed", file=sys.stderr)
        return 1
    if not passed:
        print(f"Unknown case: {case}", file=sys.stderr)
        return 2
    print(f"{passed} checks passed: workflow structure and synthetic registry, attestation and promotion replays")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--workflow", type=Path, default=WORKFLOW)
    parser.add_argument("--case")
    args = parser.parse_args()
    sys.exit(main(args.run, args.workflow, args.case))
