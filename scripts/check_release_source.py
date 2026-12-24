"""Check the public source of a release tag, and record the digest of its published image."""

import argparse
import hashlib
import json
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from scripts import check_published_source as source
from scripts import release_check, sequence_evidence
from scripts.check_published_source import Incomplete, SourceError, require, sha256

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = (source.MANIFEST, source.DEBIAN_MANIFEST, source.LISTED)
INDEX = Path("docs/RELEASE-SOURCE.md")
RECORDS = Path("docs/release-sources")
READINESS = "source-readiness.json"
SCHEMA = 1
REPOSITORY = source.PROJECT.removeprefix("https://github.com/")
IMAGE = f"ghcr.io/{REPOSITORY}"
PLATFORM = "linux/amd64"
WORKFLOW = f"{REPOSITORY}/.github/workflows/release-image.yml"
PROJECT_RECIPES = (
    ".github/workflows/release-image.yml", "LICENSE", "deploy/Dockerfile", "deploy/compose.yaml",
    "deploy/debian/install.py", "deploy/debian/packages", "deploy/debian/snapshot.sources",
    "deploy/image-inputs.json", "deploy/licenses/NATIVE.md", *map(str, MANIFESTS), "hub/requirements.lock",
    "web/package-lock.json", "web/package.json", "web/vite.config.ts",
)
OID = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ARCHIVE_HOST = "codeload.github.com"

type Fetch = Callable[[str, Path], None]
type Files = dict[str, tuple[str, str]]


def git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                              timeout=60).stdout.decode()
    except subprocess.CalledProcessError as error:
        raise Incomplete(f"git {args[0]}: {error.stderr.decode(errors='replace').strip()}") from None


def tracked_files(root: Path, commit: str) -> Files:
    files = {}
    for entry in git(root, "ls-tree", "-rz", commit).split("\0"):
        if entry:
            details, _, path = entry.partition("\t")
            mode, _, oid = details.split()
            files[path] = (mode, oid)
    return files


def export(root: Path, commit: str, into: Path) -> Path:
    archive = into.with_suffix(".tar")
    git(root, "archive", "--format=tar", f"--output={archive}", commit)
    with tarfile.open(archive) as stream:
        stream.extractall(into, filter="data")
    return into


@dataclass(frozen=True)
class ProjectArchive:
    sha256: str
    commit: str | None
    files: Files


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def read_project(path: Path) -> ProjectArchive:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    files: Files = {}
    tops = set()
    try:
        with source.Expanded(path) as expanded, tarfile.open(fileobj=expanded, mode="r|") as archive:
            commit = (archive.pax_headers or {}).get("comment")
            for member in archive:
                top, _, relative = member.name.partition("/")
                tops.add(top)
                if member.isdir():
                    continue
                require(relative and relative not in files, f"repeated or misplaced path {member.name}")
                if member.issym():
                    files[relative] = ("120000", blob_id(member.linkname.encode()))
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    raise SourceError(f"{member.name} is not a file")
                files[relative] = ("100755" if member.mode & 0o111 else "100644", blob_id(handle.read()))
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error) as error:
        raise SourceError(f"unreadable archive: {error}") from error
    require(files and len(tops) == 1, f"expected one top-level folder with files, got {sorted(tops)[:3]}")
    return ProjectArchive(digest, commit, files)


def project_url(commit: str) -> str:
    return source.commit_url(REPOSITORY, commit)


def project_archive(commit: str, work: Path, fetch: Fetch) -> ProjectArchive:
    path = work / f"project-{commit}"
    try:
        fetch(project_url(commit), path)
        return read_project(path)
    except SourceError as error:
        raise Incomplete(f"cannot read the project archive: {error}") from error


def check_candidate(archive: ProjectArchive, commit: str, tracked: Files) -> None:
    require(archive.commit == commit, f"archive revision {archive.commit}, expected {commit}")
    for recipe in PROJECT_RECIPES:
        require(recipe in tracked, f"the candidate has no build recipe {recipe}")
    if differences := sorted(path for path in tracked.keys() | archive.files.keys()
                             if tracked.get(path) != archive.files.get(path)):
        raise SourceError(f"archive differs from the candidate tree at {differences[0]} ({len(differences)} paths)")


def passing_sequence(job: Path, tree: str) -> str:
    try:
        record = json.loads(sequence_evidence.read_regular(job / "job.json"))
        code = record["spec"]["code"]
        revision, merges = str(code["commit"]), code.get("merges", [])
        sequence_evidence.check_job(record, revision, tree, "full", code["base"] if merges else None, merges)
        sequence_evidence.check_run(job / "out/sequence", revision, tree, sequence_evidence.sequence_phases("full"))
    except (KeyError, TypeError, ValueError) as error:
        raise SourceError(f"no passing full sequence for tree {tree}: {error}") from error
    return revision


def check_artifact(url: str, item: dict[str, Any]) -> None:
    address = urlsplit(url)
    archive = source.ARCHIVE.fullmatch(url)
    require(archive or (address.scheme == "https" and address.netloc in source.PUBLIC.hosts - {ARCHIVE_HOST}),
            f"{url} is not a fixed public address")
    name = "tar" if archive else "sha256"
    require(SHA256.fullmatch(str(item.get(name))), f"{url} has no {name} digest")
    require(archive is None or item.get("commit") == archive[2], f"{url} is recorded for commit {item.get('commit')}")


def check_row(need: source.Need, row: source.Row, artifacts: dict[str, dict[str, Any]], project: Files) -> None:
    sources = row.get("sources")
    require(sources and all(item.get("paths") for item in sources), "a source names no path")
    if "path" in need.pin:
        require(sources == [{"url": source.PROJECT, "paths": [need.pin["path"]]}], f"must name only {need.pin['path']}")
        require(need.pin["path"] in project, f"the project archive has no {need.pin['path']}")
        return
    items = [artifacts.get(item["url"], {}) for item in row["sources"]]
    for origin, item in zip(row["sources"], items, strict=True):
        check_artifact(origin["url"], item)
    for name in ("commit", "sha256"):
        require(items[0].get(name) == need.pin.get(name, items[0].get(name)),
                f"the first source has {name} {items[0].get(name)}, but the image ships {need.pin.get(name)}")


def check_sources(needs: dict[str, source.Need], found: source.Manifest, listed: source.Manifest,
                  project: Files) -> None:
    source.check_accounted(needs, found, listed)
    problems = []
    for manifest in (found, listed):
        for key, row in manifest.rows.items():
            try:
                check_row(needs[key], row, manifest.artifacts, project)
            except SourceError as error:
                problems.append(f"{key}: {error}")
    require(not problems, "\n".join(sorted(problems)))


def check_committed(tagged: Path, found: source.Manifest) -> None:
    for path in (source.MANIFEST, source.DEBIAN_MANIFEST):
        committed = (tagged / path).read_bytes()
        fresh = source.render_manifest(found, path == source.DEBIAN_MANIFEST).encode()
        if committed != fresh:
            lines = set(committed.decode().splitlines()) ^ set(fresh.decode().splitlines())
            names = sorted({line.strip().partition('": ')[0].strip('"') for line in lines})
            raise SourceError(f"{path} differs from this generation at {', '.join(names[:5]) or 'its layout'}")


def describe_release(root: Path, tag: str, tag_object: str, commit: str, sequence: str,
                     project_sha256: str, parent_sha256: str) -> dict[str, Any]:
    parent = git(root, "rev-parse", "--verify", f"{commit}^1").strip()
    tree = git(root, "rev-parse", "--verify", f"{commit}^{{tree}}").strip()
    texts = {str(path): git(root, "show", f"{commit}:{path}") for path in MANIFESTS}
    documents = [json.loads(text) for text in texts.values()]
    rows, artifacts = (len({key for document in documents for key in document[name]}) for name in ("rows", "artifacts"))
    return {
        "schema": SCHEMA, "tag": tag, "tag_object": tag_object, "commit": commit, "tree": tree, "platform": PLATFORM,
        "project": {"url": project_url(commit), "sha256": project_sha256, "files": len(tracked_files(root, commit))},
        "negative_control": {"url": project_url(parent), "sha256": parent_sha256,
                             "refused": f"archive revision {parent}, expected {commit}"},
        "sequence": {"revision": sequence, "tree": tree},
        "manifests": {path: sha256(text.encode()) for path, text in texts.items()},
        "expected": rows, "verified": rows, "artifacts": artifacts, "result": "pass",
    }


def release(root: Path, tag: str, job: Path, run: Path, fetch: Fetch = source.download) -> dict[str, Any]:
    require(re.fullmatch(release_check.TAG, tag), f"unsupported release tag {tag}")
    tag_object = git(root, "rev-parse", "--verify", f"refs/tags/{tag}").strip()
    require(git(root, "cat-file", "-t", tag_object).strip() == "tag", f"{tag} is not an annotated tag")
    commit = git(root, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").strip()
    require(git(root, "rev-parse", "HEAD").strip() == commit, f"the checkout is not at {tag}")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "the checkout is not clean")
    sequence = passing_sequence(job, git(root, "rev-parse", "--verify", f"{commit}^{{tree}}").strip())

    with tempfile.TemporaryDirectory(dir=run, prefix="downloads-") as directory:
        work = Path(directory)
        tracked = tracked_files(root, commit)
        archive = project_archive(commit, work, fetch)
        check_candidate(archive, commit, tracked)
        parent = git(root, "rev-parse", "--verify", f"{commit}^1").strip()
        wrong = project_archive(parent, work, fetch)
        if wrong.commit != parent or wrong.files != tracked_files(root, parent):
            raise Incomplete("the negative control is not a healthy archive of the parent commit")
        try:
            check_candidate(wrong, commit, tracked)
        except SourceError as error:
            refusal = str(error)
        else:
            raise SourceError("the candidate check accepted the parent commit's archive")

        tagged = export(root, commit, work / "tagged")
        needs, listed = source.required(tagged), source.load_manifest(tagged / source.LISTED)
        found = source.Resolver(needs, listed, work, fetch).resolve()
        check_sources(needs, found, listed, archive.files)
        check_committed(tagged, found)

    readiness = describe_release(root, tag, tag_object, commit, sequence, archive.sha256, wrong.sha256)
    require((readiness["negative_control"]["refused"], readiness["verified"], readiness["artifacts"])
            == (refusal, len(needs), len(found.artifacts.keys() | listed.artifacts.keys())),
            "the run differs from the committed manifests")
    (run / READINESS).write_text(json.dumps(readiness, indent=1) + "\n")
    return readiness


def approved_readiness(root: Path, readiness: dict[str, Any], receipt: dict[str, str]) -> dict[str, Any]:
    for name, key in (("tag", "tag"), ("tag_object", "tag_oid"), ("commit", "commit"), ("tree", "tree")):
        require(readiness.get(name) == receipt[key],
                f"source readiness {name} {readiness.get(name)} differs from the release check's {receipt[key]}")
    observed = []
    for section, name, form in (("sequence", "revision", OID), ("project", "sha256", SHA256),
                                ("negative_control", "sha256", SHA256)):
        value = readiness[section].get(name) if isinstance(readiness.get(section), dict) else None
        require(isinstance(value, str) and form.fullmatch(value), f"source readiness {section} has no {name}")
        observed.append(str(value))
    tag, tag_object, commit = (str(readiness[name]) for name in ("tag", "tag_object", "commit"))
    approved = describe_release(root, tag, tag_object, commit, *observed)
    if wrong := sorted(name for name in approved.keys() | readiness.keys()
                       if name not in approved or readiness.get(name) != approved[name]):
        raise SourceError(f"source readiness {wrong[0]} differs from what the candidate commit requires")
    return approved


def command(*args: str) -> bytes:
    try:
        return subprocess.run(args, check=True, capture_output=True, timeout=120).stdout
    except subprocess.CalledProcessError as error:
        raise SourceError(f"{args[0]} {args[1]}: {error.stderr.decode(errors='replace').strip()}") from None


def approved_receipt(run: Path, approved: str) -> dict[str, str]:
    data = (run / "receipt.txt").read_bytes()
    require(sha256(data) == approved, "the release check receipt has another digest")
    try:
        receipt = release_check.parse_receipt(data, "receipt-format")
        release_check.check_invariants(receipt, "receipt-invariant")
    except release_check.Refusal as error:
        raise SourceError(f"release check receipt refused: {error}") from error
    require((receipt["mode"], receipt["result"], receipt["terms_mode"]) == ("production", "clean", "owner"),
            "the release check receipt is not a clean owner receipt")
    lines = (run / "confirm.txt").read_text().splitlines()
    require(len(lines) == 2, "the release check needs both confirmations")
    for stage, line in zip(("pre", "post"), lines, strict=True):
        require(line.startswith(f"confirm {stage} receipt-sha256 {approved} tag-object {receipt['tag_oid']} ")
                and " result ok exit 0 " in line, f"the release check has no {stage} confirmation")
    return receipt


def published_manifest(digest: str, tag: str, commit: str) -> None:
    image = f"{IMAGE}@{digest}"
    raw = command("docker", "buildx", "imagetools", "inspect", "--raw", image)
    require("sha256:" + sha256(raw) == digest, f"the registry returned another manifest for {digest}")
    alias = command("docker", "buildx", "imagetools", "inspect", "--raw", f"{IMAGE}:{tag}")
    require("sha256:" + sha256(alias) == digest, f"tag {tag} does not resolve to {digest}")
    config = json.loads(command("docker", "buildx", "imagetools", "inspect", "--format", "{{json .Image}}", image))
    labels = config.get("config", {}).get("Labels") or {}
    require(f"{config.get('os')}/{config.get('architecture')}" == PLATFORM, f"{digest} is not a {PLATFORM} image")
    revision = labels.get("org.opencontainers.image.revision")
    require(revision == commit, f"image revision {revision}, expected {commit}")
    command("gh", "attestation", "verify", f"oci://{image}", "--bundle-from-oci", "--repo", REPOSITORY,
            "--signer-workflow", WORKFLOW, "--predicate-type", "https://slsa.dev/provenance/v1",
            "--source-digest", commit, "--source-ref", f"refs/tags/{tag}", "--deny-self-hosted-runners")


def index_row(digest: str, tag: str, commit: str) -> str:
    links = [f"[project]({project_url(commit)})"]
    links += [f"[{name}]({source.PROJECT}/blob/{commit}/{path})"
              for name, path in zip(("components", "Debian", "listed"), MANIFESTS, strict=True)]
    return (f"| `{IMAGE}@{digest}` | `{tag}` | `{PLATFORM}` | [`{commit}`]({source.PROJECT}/tree/{commit}) "
            f"| {', '.join(links)} | [{tag}.json]({RECORDS.name}/{tag}.json) |")


def record(root: Path, readiness_file: Path, receipt_run: Path, approved: str, digest: str) -> bool:
    require(DIGEST.fullmatch(digest), f"unsupported image digest {digest}")
    readiness = approved_readiness(root, source.load_json(readiness_file), approved_receipt(receipt_run, approved))
    tag, commit = readiness["tag"], readiness["commit"]
    published_manifest(digest, tag, commit)

    document = json.dumps({
        "schema": SCHEMA, "image": f"{IMAGE}@{digest}", "release_check_receipt_sha256": approved,
        "source_readiness": readiness,
    }, indent=1) + "\n"
    row = index_row(digest, tag, commit)
    target = root / RECORDS / f"{tag}.json"
    index = root / INDEX
    lines = index.read_text().splitlines()
    present = [line for line in lines if line.startswith("|") and (f"@{digest}`" in line or f"| `{tag}` |" in line)]
    require(present in ([], [row]), f"{INDEX} already has another row for {tag} or {digest}")
    require(not target.exists() or target.read_text() == document, f"{RECORDS}/{tag}.json has another record")
    if present and target.exists():
        return False
    if not present:
        last = max(number for number, line in enumerate(lines) if line.startswith("|"))
        lines.insert(last + 1, row)
        index.write_text("\n".join(lines) + "\n")
    target.parent.mkdir(exist_ok=True)
    target.write_text(document)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    checking = modes.add_parser("release", help="check a local release tag against public source")
    checking.add_argument("--tag", required=True)
    checking.add_argument("--sequence", type=Path, required=True,
                          help="directory that run-queue artifacts wrote for the full sequence or merge gate")
    checking.add_argument("--run", type=Path, required=True, help=f"new directory for {READINESS}")
    checking.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    recording = modes.add_parser("record", help="record a published image digest")
    recording.add_argument("--readiness", type=Path, required=True)
    recording.add_argument("--release-check", type=Path, required=True)
    recording.add_argument("--receipt-sha256", required=True)
    recording.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "record":
            changed = record(ROOT, args.readiness, args.release_check, args.receipt_sha256, args.digest)
            print("Recorded the image digest" if changed else "The image digest is already recorded")
        elif args.worker is None:
            for number in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(number, source.stop)
            worker = [sys.executable, "-m", "scripts.check_release_source", *sys.argv[1:], "--worker"]
            return source.supervise(worker, args.run, [READINESS])
        else:
            result = release(ROOT, args.tag, args.sequence, args.worker)
            print(f"{result['tag']} {result['commit']}: {result['verified']}/{result['expected']} components verified "
                  f"from {result['artifacts']} artifacts, parent archive refused")
    except SourceError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except (Incomplete, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"incomplete: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
