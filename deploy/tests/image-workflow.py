#!/usr/bin/env python3
"""Check the Actions workflow and replay its steps against a synthetic registry, attestation store and verifier.

The structure check and every replay case run independently and each failure is printed, so a broken
structure assertion cannot hide a replay result. Fakes model the tools' output shapes: `imagetools inspect
--raw` prints the registry's manifest bytes, `--format '{{json .Image}}'` prints the image configuration,
and the Buildx metadata file carries `containerimage.digest` and `containerimage.config.digest`.
"""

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
MASTER = "refs/heads/master"
HIGHER = "refs/tags/v10.20.30"
LOWER = "refs/tags/v10.9.99"
REVISION = "f2" * 20
OTHER_OID = "a1" * 20
ACTOR = "synthetic-actor"
TOKEN = "synthetic-workflow-token"
SLSA = "https://slsa.dev/provenance/v1"
SIGNER = "simonliu99/portsnplugs/.github/workflows/image.yml"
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
    build_args = dict(value.split("=", 1) for value in args[1:] if "=" in value and value.startswith("VCS_REF"))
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
    assert workflow["on"] == {
        "pull_request": "",
        "push": {"branches": ["master"], "tags": ["v[0-9]+.[0-9]+.[0-9]+"]},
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
        "github.event_name == 'push' && github.repository == 'simonliu99/portsnplugs'"
        " && !github.event.deleted"
    )
    assert publish["concurrency"] == {
        "group": "${{ github.ref == 'refs/heads/master' && 'image-edge' || 'image-latest' }}",
        "queue": "max",
        "cancel-in-progress": "false",
    }

    checkout, build_step = build["steps"]
    publish_checkout, builder, login, stage, staged, attest, verify, promote = publish["steps"]
    assert checkout is publish_checkout
    assert checkout == {"name": "Check out source", "uses": CHECKOUT, "with": {"persist-credentials": "false"}}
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
    return build["steps"], publish["steps"]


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


def replay(steps, scratch, ref, workflow_env, knobs):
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
                          "repo": "simonliu99/portsnplugs", "workflow": SIGNER, "source_digest": OTHER_OID,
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
            continue
        if step.get("uses", "").startswith("actions/attest@"):
            inputs = {key: expression(value, outputs) for key, value in step["with"].items()}
            with calls.open("a") as log:
                print(json.dumps(["attest", inputs]), file=log)
            record = json.loads(state.read_text())
            if knobs.get("attest") != "missing":
                attestation = {
                    "subject": f"{inputs['subject-name']}@{inputs['subject-digest']}", "predicate": SLSA,
                    "repo": "simonliu99/portsnplugs", "workflow": SIGNER, "source_digest": REVISION,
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


def main(run):
    workflow = yaml.load(Path(".github/workflows/image.yml").read_text(), Loader=yaml.BaseLoader)
    failures = []
    passed = 0
    try:
        check_structure(workflow)
        passed += 1
    except AssertionError as error:
        failures.append(f"workflow structure: {error}")
    jobs = workflow["jobs"]
    build, publish = jobs["build"]["steps"], jobs["publish"]["steps"]
    workflow_env = workflow["env"]

    staged_ref = f"{REGISTRY_IMAGE}@{STAGED}"
    builder = ["docker", "buildx", "create", "--name", "portsnplugs-publish", "--driver", "docker-container",
               "--driver-opt", f"image={workflow_env['BUILDKIT_IMAGE']}", "--bootstrap"]
    login = ["docker", "login", "ghcr.io", "--username", ACTOR, "--password-stdin", TOKEN + "\n"]
    build_command = [
        "docker", "buildx", "build", "--builder", "portsnplugs-publish", "--platform", "linux/amd64",
        "--provenance=false", "--sbom=false", "--build-arg", f"VCS_REF={REVISION}", "--file", "deploy/Dockerfile",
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
            "simonliu99/portsnplugs", "--signer-workflow", SIGNER, "--predicate-type", SLSA,
            "--source-digest", REVISION, "--source-ref", ref, "--deny-self-hosted-runners"]]

    def promote_calls(tag):
        target = f"{REGISTRY_IMAGE}:{tag}"
        return [["docker", "buildx", "imagetools", "create", "--prefer-index=false", "--tag", target, staged_ref],
                ["docker", "buildx", "imagetools", "inspect", "--raw", target]]

    def through_verify(ref):
        return [builder, login, ["git", "rev-parse", "HEAD"], build_command, *check_calls, attest_call,
                *verify_calls(ref)]

    master_lookup = ["git", "ls-remote", "--exit-code", REPOSITORY, MASTER]
    version_lookup = ["git", "ls-remote", "--exit-code", "--refs", "--tags", "--sort=-version:refname", REPOSITORY, "v*"]
    master_calls = [*through_verify(MASTER), ["git", "rev-parse", "HEAD"], *promote_calls(REVISION)]
    higher_calls = [*through_verify(HIGHER), *promote_calls("v10.20.30")]
    lower_calls = [*through_verify(LOWER), *promote_calls("v10.9.99")]
    master_row = f"{REVISION}\t{MASTER}\n"
    prerelease_row = f"{OTHER_OID}\trefs/tags/v11.0.0-rc.1\n"
    # ls-remote --refs omits peeled rows and Git returns version order, highest first.
    version_rows = prerelease_row + f"{OTHER_OID}\t{HIGHER}\n{REVISION}\t{LOWER}\n"
    stopped_before_attest = [builder, login, ["git", "rev-parse", "HEAD"], build_command]

    def verify(name, steps, ref, expected_calls, *, promoted=(), expected_exit=0, message="", attested=None,
               **knobs):
        """Check promotions first, then exit status and message, then the whole command transcript."""
        nonlocal passed
        try:
            with tempfile.TemporaryDirectory(dir=run, prefix="image-workflow-") as temp:
                status, transcript, state, output = replay(steps, Path(temp), ref, workflow_env, knobs)
            wanted = {f"{REGISTRY_IMAGE}:{tag}": STAGED for tag in promoted}
            actual = {tag: state["tags"][tag] for tag in state["promotions"]}
            assert actual == wanted, f"{name}: promotions {actual}, expected {wanted or 'none'}"
            assert status == expected_exit, f"{name}: expected exit {expected_exit}, got {status}: {output}"
            assert message in output, f"{name}: missing message {message!r}: {output}"
            if attested is not None:
                subjects = [entry[1]["subject-digest"] for entry in transcript if entry[0] == "attest"]
                assert subjects == attested, f"{name}: attestation requests {subjects}, expected {attested}"
            for call in transcript:
                if call[:3] == ["docker", "buildx", "build"] and "--metadata-file" in call:
                    position = call.index("--metadata-file") + 1
                    assert call[position].endswith("/runner-temp/stage-metadata.json"), call
                    call[position] = None
            if expected_calls is None:
                assert transcript[:4] == stopped_before_attest and len(transcript) == 7, transcript
                assert transcript[4][-1] != staged_ref and transcript[4][-1].startswith(REGISTRY_IMAGE + "@")
            else:
                assert transcript == expected_calls, f"{name}: unexpected command transcript: {transcript!r}"
            passed += 1
        except (AssertionError, subprocess.SubprocessError, OSError, KeyError, ValueError) as error:
            failures.append(str(error) if isinstance(error, AssertionError) else traceback.format_exc())

    verify("pull request build", build, "refs/pull/37/merge", [
        ["git", "rev-parse", "HEAD"],
        ["docker", "build", "--platform", "linux/amd64", "--build-arg", f"VCS_REF={REVISION}",
         "--file", "deploy/Dockerfile", "--tag", BUILD_IMAGE, "."],
    ])
    verify("current master stages, verifies, then promotes SHA and edge", publish, MASTER,
           [*master_calls, master_lookup, *promote_calls("edge")], promoted=(REVISION, "edge"),
           attested=[STAGED], rows=master_row, message=f"Staged manifest {STAGED}: {MANIFEST}, linux/amd64")
    verify("stale master promotes only SHA", publish, MASTER, [*master_calls, master_lookup],
           promoted=(REVISION,), rows=f"{OTHER_OID}\t{MASTER}\n", message="Skipping edge")
    verify("highest stable version promotes version and latest", publish, HIGHER,
           [*higher_calls, version_lookup, *promote_calls("latest")], promoted=("v10.20.30", "latest"),
           rows=version_rows)
    verify("lower version promotes only its version", publish, LOWER, [*lower_calls, version_lookup],
           promoted=("v10.9.99",), rows=version_rows, message="Skipping latest")
    # The index digest comes from the fake build, so this case checks the transcript's prefix and stop point.
    verify("index refusal stops before attestation", publish, MASTER, None, expected_exit=1, attested=[],
           message=f"is not a single image manifest: {INDEX}", stage="index", rows=master_row)
    verify("failed staging build", publish, MASTER, stopped_before_attest, expected_exit=1,
           attested=[], message="failed to solve", stage="fail")
    verify("malformed staged digest", publish, MASTER, stopped_before_attest, expected_exit=1,
           attested=[], message="Expected a manifest digest distinct from the config digest", stage="malformed")
    verify("staged digest equal to the config digest", publish, MASTER, stopped_before_attest, expected_exit=1,
           attested=[], message="Expected a manifest digest distinct from the config digest", stage="config")
    verify("different remote digest", publish, MASTER, [*stopped_before_attest, check_calls[0], check_calls[1],
                                                        check_calls[2]], expected_exit=1, attested=[],
           message=f"The registry resolved {STAGED} to a manifest with digest", remote="different")
    for knob, label in (("missing", "missing attestation"), ("subject", "attestation for another image"),
                        ("source_digest", "wrong source commit"), ("source_ref", "wrong source ref"),
                        ("repo", "wrong repository"), ("workflow", "wrong signer workflow"),
                        ("self-hosted", "self-hosted runner")):
        verify(f"{label} stops before promotion", publish, MASTER, through_verify(MASTER), expected_exit=1,
               attested=[STAGED], message="matched the policy", attest=knob, rows=master_row)
    verify("failed verification stops before promotion", publish, MASTER, through_verify(MASTER),
           expected_exit=1, attested=[STAGED], message="verification service unavailable", verify="fail")
    verify("repackaged tag readback fails publication", publish, MASTER, master_calls, promoted=(REVISION,),
           expected_exit=1, message="not the verified", readback="repackaged", rows=master_row)
    verify("master lookup failure", publish, MASTER, [*master_calls, master_lookup], promoted=(REVISION,),
           lookup_exit=2, expected_exit=2)
    verify("version lookup failure", publish, HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           lookup_exit=2, expected_exit=2)
    verify("identifying promotion failure stops before lookup", publish, MASTER,
           [*master_calls[:-1]], expected_exit=1, promote_fail=f"{REGISTRY_IMAGE}:{REVISION}")
    verify("alias promotion failure fails publication", publish, HIGHER,
           [*higher_calls, version_lookup, promote_calls("latest")[0]], promoted=("v10.20.30",),
           rows=version_rows, promote_fail=f"{REGISTRY_IMAGE}:latest", expected_exit=1)
    verify("duplicate master rows", publish, MASTER, [*master_calls, master_lookup], promoted=(REVISION,),
           rows=master_row * 2, expected_exit=1, message="Expected one valid master ref")
    verify("malformed master row", publish, MASTER, [*master_calls, master_lookup], promoted=(REVISION,),
           rows=f"short\t{MASTER}\n", expected_exit=1, message="Expected one valid master ref")
    verify("no stable tag", publish, HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           rows=prerelease_row, expected_exit=1, message="Expected a stable version tag")
    verify("malformed stable tag row", publish, HIGHER, [*higher_calls, version_lookup], promoted=("v10.20.30",),
           rows=f"short\t{HIGHER}\n", expected_exit=1, message="Invalid object ID")
    for ref in ("refs/tags/v1x2x3", "refs/tags/v1.2.3-rc.1", "refs/tags/latest", "refs/heads/main", "refs/pull/1/merge"):
        verify(f"ref rejection for {ref}", publish, ref, [builder, login], expected_exit=1, attested=[],
               message=f"Unsupported publish ref: {ref}")

    for failure in failures:
        print(f"FAILED {failure}", file=sys.stderr)
    if failures:
        print(f"{len(failures)} of {passed + len(failures)} checks failed", file=sys.stderr)
        return 1
    print(f"{passed} checks passed: workflow structure and synthetic registry, attestation and promotion replays")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(Path(sys.argv[1])))
