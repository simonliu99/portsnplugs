"""Offline controls for the release source check, the digest records and the public source page."""

import copy
import dataclasses
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from hub.tests.test_published_source import (
    ADDRESS,
    BOTH,
    COMMIT,
    INTEGRITY,
    LIBRARY,
    OTHER,
    RECIPE,
    SDIST,
    Pages,
    debian_pages,
    entry,
    npm_pages,
    pypi_pages,
    tar,
    widget,
)
from scripts import check_published_source as source
from scripts import check_release_source as releases
from scripts import release_check, sequence_evidence

ROOT = Path(__file__).resolve().parents[2]
TAG = "v1.2.3"
DIGEST = "sha256:" + "d" * 64
COPY = "web/src/components/ui/LICENSE-shadcn-ui.md"
ENGINEERING = ROOT / "docs/ENGINEERING.md"

NPM = "npm example==1.2.3"
CRATE = "native shared==1.0"
DISTRIBUTION = "PyPI example-dep==1.2.3"
SHADCN = "vendored shadcn/ui==copied components"
WIDGETS = source.commit_url("example/widgets", COMMIT)
SHARED = "https://static.crates.io/crates/shared/shared-1.0.crate"
SDIST_URL = "https://files.pythonhosted.org/packages/example-dep-1.2.3.tar.gz"

type Defect = Callable[[source.Manifest], object]


def git(root: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    identity = ["-c", "user.name=Example", "-c", "user.email=example@example.test", "-c", "commit.gpgsign=false"]
    return subprocess.run(["git", "-C", str(root), *identity, *args], check=True, capture_output=True,
                          text=True, env=env, timeout=60).stdout.strip()


def archive_of(root: Path, commit: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), "archive", "--format=tar.gz", f"--prefix=portsnplugs-{commit}/",
                           commit], check=True, capture_output=True, timeout=60).stdout


def fetcher(pages: Pages) -> releases.Fetch:
    def fetch(url: str, into: Path) -> None:
        if url not in pages:
            raise source.SourceError(f"{url}: not available (HTTP 404)")
        into.write_bytes(pages[url])
    return fetch


def component_pages() -> Pages:
    return {**debian_pages()[1], **pypi_pages("example-dep", "1.2.3", SDIST), **npm_pages(gitHead=COMMIT), **widget(),
            **entry()[1], SHARED: tar({"Cargo.toml": b"[package]\n"})}


def inventories(crate: str) -> dict[str, str]:
    files = {"deploy/Dockerfile": f"FROM python:3.13-slim@sha256:{'e' * 64} AS runtime\n"}
    for platform in BOTH:
        files[f"deploy/licenses/base-image-{platform.removeprefix('linux/')}.json"] = json.dumps({"platforms": {platform: {
            "debian": {"packages": [{"package": ["example", "all", "1:2.0-1", "example", "1:2.0-1"]}]}, "layer_only": [],
            "cpython": {"version": "3.13.0", "binaries": {}},
            "pip": {"version": "26.0", "vendors": {}, "vendor_manifest": {"sha256": "f" * 64}}}}})
    rows = [f"PyPI | example-dep | 1.2.3 | {platform} | example_dep.whl" for platform in BOTH]
    rows += [f"native | shared | 1.0 | {platform} | {wheel} · Cargo.lock SHA-256 {crate}"
             for wheel in ("first==1.0", "second==1.0") for platform in BOTH]
    rows += [f"native | widget | 1.0 | linux/amd64 | example==2.0 · https://github.com/example/widget/tree/{COMMIT}",
             f"npm | example | 1.2.3 | browser | node_modules/example (modules), {INTEGRITY}",
             f"vendored | shadcn/ui | copied components | browser | shadcn/ui · {COPY}"]
    return files | {
        str(source.AUDIT): "".join(f"| {row} |\n" for row in rows),
        "hub/requirements.lock": "example-dep==1.2.3 \\\n    --hash=sha256:" + "1" * 64 + "\n",
        "web/package-lock.json": json.dumps({"packages": {
            "node_modules/example": {"version": "1.2.3", "integrity": INTEGRITY}}}),
    }


def reviewed_list(needs: dict[str, source.Need]) -> source.Manifest:
    listed = entry()[0]
    for key, need in needs.items():
        if need.kind in ("CPython", "pip"):
            listed.rows[key] = {"platforms": list(need.platforms), "pin": need.pin, "reason": "It is the recipe.",
                                "sources": [{"url": RECIPE, "paths": ["build.sh"]}]}
    listed.rows[SHADCN] = {"platforms": ["browser"], "pin": {"path": COPY}, "reason": "This project edits its copies.",
                           "sources": [{"url": source.PROJECT, "paths": [COPY]}]}
    return listed


def sequence_job(job: Path, commit: str, tree: str) -> None:
    run = job / "out/sequence"
    phases = sequence_evidence.sequence_phases("full")
    summary = [f"revision {commit} tree {tree}", "load fixture"]
    (run / "osv").mkdir(parents=True)
    for name in ("report.json", "scanner.stderr", "scanner.exit"):
        (run / "osv" / name).write_text("0\n")
    for platform in ("arm64", "amd64"):
        report = run / "dependency-licenses" / f"linux-{platform}"
        report.mkdir(parents=True)
        for name in sequence_evidence.REPORT_FILES:
            (report / name).write_text(f"linux/{platform}\n")
    for phase in phases:
        last = "Source gitlinks 0" if phase == "checkout" else "3 passed"
        (run / f"{phase}.log").write_text(f"{last}\n")
        (run / f"{phase}.time").write_text("real 1.0\nuser 1.0\nsys 0.0\n")
        summary.append(f"{phase} exit=0 wall=1s last={last}")
    (run / "summary.txt").write_text("\n".join(
        [*summary, f"steps: {len(phases)}/{len(phases)} completed", "result: ok", ""]))
    code = {"mode": "git", "repo": releases.REPOSITORY, "base": OTHER, "merges": [COMMIT], "commit": commit, "tree": tree}
    (job / "job.json").write_text(json.dumps({
        "state": "passed", "spec": {"task": "gate", "argv": ["scripts/sequence"], "code": code, "head": COMMIT},
        "last_attempt": {"result": {"rc": 0, "code": commit}}}))


@dataclasses.dataclass
class Candidate:
    root: Path
    commit: str
    parent: str
    tag_object: str
    tree: str
    pages: Pages
    job: Path

    def release(self, run: Path) -> dict[str, Any]:
        run.mkdir()
        try:
            readiness = releases.release(self.root, TAG, self.job, run, fetcher(self.pages))
        except (source.SourceError, source.Incomplete) as error:
            pytest.fail(str(error))
        assert [path.name for path in run.iterdir()] == [releases.READINESS]
        return readiness

    def refusal(self, run: Path, kind: type[Exception] = source.SourceError) -> str:
        run.mkdir()
        with pytest.raises((source.SourceError, source.Incomplete)) as caught:
            releases.release(self.root, TAG, self.job, run, fetcher(self.pages))
        assert (caught.type, list(run.iterdir())) == (kind, []), str(caught.value)
        return str(caught.value)


def make_candidate(root: Path, omit: str = "") -> Candidate:
    pages = component_pages()
    for name in releases.PROJECT_RECIPES:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(f"synthetic {name}\n")
    for name, text in inventories(hashlib.sha256(pages[SHARED]).hexdigest()).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    (root / COPY).parent.mkdir(parents=True)
    (root / COPY).write_text("MIT\n")
    (root / "run.sh").write_text("#!/bin/sh\n")
    (root / "run.sh").chmod(0o755)
    (root / "link").symlink_to("run.sh")
    needs = source.required(root)
    listed = reviewed_list(needs)
    work = root.parent / f"{root.name}-work"
    work.mkdir()
    found = source.Resolver(needs, listed, work, fetcher(pages)).resolve()
    for path in (source.MANIFEST, source.DEBIAN_MANIFEST):
        (root / path).write_text(source.render_manifest(found, path == source.DEBIAN_MANIFEST))
    (root / source.LISTED).write_text(json.dumps(
        {"schema": source.SCHEMA, "artifacts": listed.artifacts, "rows": listed.rows}))
    if omit:
        (root / omit).unlink()
    git(root, "init", "-q", "-b", "master")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first")
    parent = git(root, "rev-parse", "HEAD")
    git(root, "commit", "-q", "--allow-empty", "-m", "second")
    git(root, "tag", "-a", TAG, "-m", TAG)
    commit, tree = git(root, "rev-parse", "HEAD"), git(root, "rev-parse", "HEAD^{tree}")
    for revision in (commit, parent):
        pages[releases.project_url(revision)] = archive_of(root, revision)
    job = root.parent / f"{root.name}-job"
    sequence_job(job, "9" * 40, tree)
    return Candidate(root, commit, parent, git(root, "rev-parse", f"refs/tags/{TAG}"), tree, pages, job)


@pytest.fixture
def candidate(tmp_path: Path) -> Candidate:
    root = tmp_path / "candidate"
    root.mkdir()
    return make_candidate(root)


def test_release_accepts_the_candidate_and_describes_it(tmp_path: Path, candidate: Candidate) -> None:
    readiness = candidate.release(tmp_path / "pass")
    assert json.loads((tmp_path / "pass" / releases.READINESS).read_text()) == readiness
    assert (readiness["tag_object"], readiness["commit"], readiness["tree"]) == (
        candidate.tag_object, candidate.commit, candidate.tree)
    assert (readiness["expected"], readiness["verified"], readiness["artifacts"], readiness["result"]) == (8, 8, 6, "pass")
    assert readiness["sequence"] == {"revision": "9" * 40, "tree": candidate.tree}
    assert readiness["manifests"] == {
        f"deploy/licenses/{name}.json": hashlib.sha256((candidate.root / f"deploy/licenses/{name}.json").read_bytes()).hexdigest()
        for name in ("release-sources", "release-sources-debian", "release-sources-listed")}
    project = candidate.pages[releases.project_url(candidate.commit)]
    assert readiness["project"] == {
        "url": f"https://codeload.github.com/simonliu99/portsnplugs/tar.gz/{candidate.commit}",
        "sha256": hashlib.sha256(project).hexdigest(), "files": len(git(candidate.root, "ls-files").splitlines())}
    assert readiness["negative_control"]["refused"] == (
        f"archive revision {candidate.parent}, expected {candidate.commit}")


def test_project_archive_must_be_the_tagged_commit(tmp_path: Path, candidate: Candidate) -> None:
    tracked = releases.tracked_files(candidate.root, candidate.commit)
    assert tracked == releases.tracked_files(candidate.root, candidate.parent)
    assert (tracked["run.sh"][0], tracked["link"][0], tracked["LICENSE"][0]) == ("100755", "120000", "100644")
    project, parent = releases.project_url(candidate.commit), releases.project_url(candidate.parent)
    good = candidate.pages[project]
    candidate.pages[project] = candidate.pages[parent]
    assert candidate.refusal(tmp_path / "parent") == (
        f"archive revision {candidate.parent}, expected {candidate.commit}")
    candidate.pages[project] = good
    candidate.pages[parent] = good
    assert candidate.refusal(tmp_path / "unhealthy", source.Incomplete) == (
        "the negative control is not a healthy archive of the parent commit")
    del candidate.pages[parent]
    assert candidate.refusal(tmp_path / "no-parent", source.Incomplete).startswith("cannot read the project archive: ")


@pytest.mark.parametrize("change", ["content", "mode", "missing", "extra"])
def test_project_archive_must_hold_the_tagged_files(tmp_path: Path, candidate: Candidate, change: str) -> None:
    path = tmp_path / "archive"
    path.write_bytes(candidate.pages[releases.project_url(candidate.commit)])
    archive = releases.read_project(path)
    tracked = releases.tracked_files(candidate.root, candidate.commit)
    assert archive.files == tracked
    releases.check_candidate(archive, candidate.commit, tracked)
    mode, oid = tracked["run.sh"]
    if change == "missing":
        del archive.files["run.sh"]
    else:
        archive.files["run.sh" if change != "extra" else "unknown"] = (
            "100644" if change == "mode" else mode, "0" * 40 if change == "content" else oid)
    name = "unknown" if change == "extra" else "run.sh"
    with pytest.raises(source.SourceError, match=rf"^archive differs from the candidate tree at {name} \(1 paths\)$"):
        releases.check_candidate(archive, candidate.commit, tracked)


def test_a_repeated_path_in_the_project_archive_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "archive"
    once = gzip.decompress(tar({"a": b"1"}, commit=COMMIT))
    path.write_bytes(once)
    assert releases.read_project(path).files == {"a": ("100644", releases.blob_id(b"1"))}
    second = gzip.decompress(tar({"a": b"2"}, commit=COMMIT))
    path.write_bytes(once.rstrip(b"\0").ljust(2048, b"\0") + second)
    with pytest.raises(source.SourceError, match="repeated or misplaced path source/a"):
        releases.read_project(path)


def test_release_refuses_a_candidate_without_a_build_recipe(tmp_path: Path) -> None:
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root, omit="deploy/debian/install.py")
    assert candidate.refusal(tmp_path / "run") == "the candidate has no build recipe deploy/debian/install.py"


@pytest.mark.parametrize(("state", "reason"), [
    ("lightweight", f"{TAG} is not an annotated tag"), ("dirty", "the checkout is not clean"),
    ("untracked", "the checkout is not clean"), ("moved", f"the checkout is not at {TAG}"),
], ids=["lightweight", "dirty", "untracked", "moved"])
def test_release_needs_an_annotated_tag_at_a_clean_checkout(
    tmp_path: Path, candidate: Candidate, state: str, reason: str,
) -> None:
    if state == "lightweight":
        git(candidate.root, "tag", "-f", TAG, candidate.commit)
    elif state == "moved":
        git(candidate.root, "checkout", "-q", candidate.parent)
    else:
        (candidate.root / ("LICENSE" if state == "dirty" else "new")).write_text("changed\n")
    assert candidate.refusal(tmp_path / "run") == reason


@pytest.mark.parametrize(("change", "reason"), [
    (lambda job, candidate: sequence_job(job, "9" * 40, "8" * 40), "revision or tree differs"),
    (lambda job, candidate: rewrite(job / "job.json", '"state": "passed"', '"state": "failed"'), "did not pass"),
    (lambda job, candidate: rewrite(job / "job.json", '["scripts/sequence"]',
                                    '["scripts/sequence", "--case", "docs-smoke"]'), "job task or case differs"),
    (lambda job, candidate: rewrite(job / "out/sequence/summary.txt", "\ndependency-licenses-amd64 exit=0",
                                    "\ndependency-licenses-amd64 exit=1"), "dependency-licenses-amd64: exit 1"),
    (lambda job, candidate: rewrite(job / "out/sequence/summary.txt", candidate.tree, "8" * 40),
     "summary revision or tree differs"),
], ids=["another-tree", "failed-job", "focused-case", "failed-step", "another-run"])
def test_release_needs_a_passing_full_sequence_of_the_tagged_tree(
    tmp_path: Path, candidate: Candidate, change: Callable[[Path, Candidate], object], reason: str,
) -> None:
    job = tmp_path / "job"
    if reason != "revision or tree differs":
        shutil.copytree(candidate.job, job)
    change(job, candidate)
    candidate.job = job
    refused = candidate.refusal(tmp_path / "run")
    assert refused.startswith(f"no passing full sequence for tree {candidate.tree}: ") and reason in refused


def rewrite(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert text.count(old) == 1
    path.write_text(text.replace(old, new))


def test_release_stops_on_every_component_without_a_checked_source(tmp_path: Path, candidate: Candidate) -> None:
    pages = dict(candidate.pages)
    del candidate.pages[WIDGETS], candidate.pages[SDIST_URL]
    summary, *failures = candidate.refusal(tmp_path / "gone").splitlines()
    assert summary == "2 components without a checked source"
    assert sorted(line.partition(": ")[0] for line in failures) == [DISTRIBUTION, NPM]
    assert all("not available (HTTP 404)" in line for line in failures)
    candidate.pages = pages
    candidate.release(tmp_path / "restored")


def test_release_compares_a_new_generation_with_the_tagged_files(tmp_path: Path, candidate: Candidate) -> None:
    package = json.dumps({"name": "example", "version": "1.2.3"}).encode()
    changed = tar({"lib/package.json": package, "lib/index.ts": b"export {}\n"}, commit=COMMIT)
    good, candidate.pages[WIDGETS] = candidate.pages[WIDGETS], changed
    assert candidate.refusal(tmp_path / "changed") == (
        f"deploy/licenses/release-sources.json differs from this generation at {WIDGETS}")
    candidate.pages[WIDGETS] = good

    control, = [url for url, data in candidate.pages.items() if b"BEGIN PGP SIGNED" in data]
    candidate.pages[control] += b"\n"
    assert candidate.refusal(tmp_path / "debian") == (
        f"deploy/licenses/release-sources-debian.json differs from this generation at {control}")


def test_release_reads_its_inputs_from_the_tag(tmp_path: Path, candidate: Candidate) -> None:
    paths = [*map(str, releases.MANIFESTS), str(source.AUDIT)]
    git(candidate.root, "update-index", "--assume-unchanged", *paths)
    for path in paths:
        (candidate.root / path).write_text("{}")
    assert git(candidate.root, "status", "--porcelain") == ""
    assert candidate.release(tmp_path / "run")["verified"] == 8


def drop_wheel_platform(found: source.Manifest) -> None:
    row, = [row for key, row in found.rows.items() if key.startswith(CRATE)]
    assert row["pin"]["in"] == {"first==1.0": list(BOTH), "second==1.0": list(BOTH)}
    row["pin"]["in"]["first==1.0"] = ["linux/amd64"]


def drop_source(found: source.Manifest) -> None:
    found.rows[DISTRIBUTION]["sources"] = []
    del found.artifacts[SDIST_URL]


def move_to_tag(found: source.Manifest) -> None:
    address = WIDGETS.replace(COMMIT, "refs/tags/v1.2.3")
    found.rows[NPM]["sources"][0]["url"] = address
    found.artifacts[address] = found.artifacts.pop(WIDGETS)


REPEATED_DEFECTS: list[tuple[str, Defect, str]] = [
    ("no-path", lambda found: found.rows[NPM]["sources"][0].update(paths=[]), f"{NPM}: a source names no path"),
    ("no-paths-field", lambda found: found.rows[NPM]["sources"][0].pop("paths"), f"{NPM}: a source names no path"),
    ("no-source", drop_source, f"{DISTRIBUTION}: a source names no path"),
    ("no-tar", lambda found: found.artifacts[WIDGETS].pop("tar"), f"{NPM}: {WIDGETS} has no tar digest"),
    ("no-sha256", lambda found: found.artifacts[SDIST_URL].pop("sha256"),
     f"{DISTRIBUTION}: {SDIST_URL} has no sha256 digest"),
    ("short-sha256", lambda found: found.artifacts[SDIST_URL].update(sha256="0" * 63),
     f"{DISTRIBUTION}: {SDIST_URL} has no sha256 digest"),
    ("another-commit", lambda found: found.artifacts[WIDGETS].update(commit=OTHER),
     f"{NPM}: {WIDGETS} is recorded for commit {OTHER}"),
    ("primary-pin", lambda found: found.artifacts[SHARED].update(sha256="0" * 64),
     f"{CRATE}: the first source has sha256 {'0' * 64}, but the image ships "),
    ("tag-address", move_to_tag, f"{NPM}: {WIDGETS.replace(COMMIT, 'refs/tags/v1.2.3')} is not a fixed public address"),
    ("wheel-platform", drop_wheel_platform, f"{CRATE}: the source entry is not for the shipped component"),
]


@pytest.mark.parametrize(("defect", "reason"), [case[1:] for case in REPEATED_DEFECTS],
                         ids=[case[0] for case in REPEATED_DEFECTS])
def test_a_defect_repeated_in_both_generations_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: Defect, reason: str,
) -> None:
    resolve = source.Resolver.resolve

    def defective(self: source.Resolver) -> source.Manifest:
        found = copy.deepcopy(resolve(self))
        defect(found)
        return found

    monkeypatch.setattr(source.Resolver, "resolve", defective)
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root)
    refused = candidate.refusal(tmp_path / "refused")
    assert refused.startswith(reason), refused
    monkeypatch.setattr(releases, "check_sources", lambda *_: None)
    assert candidate.release(tmp_path / "unchecked")["result"] == "pass"


def test_release_refuses_a_source_that_no_component_uses(
    tmp_path: Path, candidate: Candidate, monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolve = source.Resolver.resolve

    def extra(self: source.Resolver) -> source.Manifest:
        found = resolve(self)
        found.artifacts["https://www.python.org/unused.tar.gz"] = {"sha256": "0" * 64}
        return found

    monkeypatch.setattr(source.Resolver, "resolve", extra)
    assert candidate.refusal(tmp_path / "run") == "the run differs from the committed manifests"


def test_every_shipped_component_needs_one_source(tmp_path: Path, candidate: Candidate) -> None:
    needs, listed, found, project = loaded(candidate)
    releases.check_sources(needs, found, listed, project)
    for manifest in (found, listed):
        for key in list(manifest.rows):
            row = manifest.rows.pop(key)
            with pytest.raises(source.SourceError, match=f"^{re.escape(key)}: the image ships it, but it has no source"):
                releases.check_sources(needs, found, listed, project)
            manifest.rows[key] = row


def loaded(candidate: Candidate) -> tuple[dict[str, source.Need], source.Manifest, source.Manifest, releases.Files]:
    generated, debian, listed = (source.load_manifest(candidate.root / path) for path in releases.MANIFESTS)
    found = source.Manifest(generated.artifacts | debian.artifacts, generated.rows | debian.rows)
    return (source.required(candidate.root), listed, found,
            releases.tracked_files(candidate.root, candidate.commit))


def replace_commit(listed: source.Manifest) -> None:
    address = ADDRESS.replace(COMMIT, OTHER)
    listed.artifacts[address] = listed.artifacts[ADDRESS] | {"commit": OTHER}
    listed.rows[LIBRARY.key]["sources"][0]["url"] = address


@pytest.mark.parametrize(("defect", "reason"), [
    (lambda listed: listed.rows[LIBRARY.key]["sources"][1].update(paths=[]), f"{LIBRARY.key}: a source names no path"),
    (lambda listed: listed.artifacts[ADDRESS].pop("tar"), f"{LIBRARY.key}: {ADDRESS} has no tar digest"),
    (replace_commit, f"{LIBRARY.key}: the first source has commit {OTHER}, but the image ships {COMMIT}"),
    (lambda listed: listed.rows[LIBRARY.key]["sources"].reverse(),
     f"{LIBRARY.key}: the first source has commit None, but the image ships {COMMIT}"),
    (lambda listed: listed.rows[LIBRARY.key]["sources"][0].update(url=source.PROJECT),
     f"{LIBRARY.key}: {source.PROJECT} is not a fixed public address"),
    (lambda listed: listed.rows[SHADCN]["sources"][0].update(paths=["LICENSE"]), f"{SHADCN}: must name only {COPY}"),
], ids=["no-path", "no-digest", "commit", "order", "project-address", "project-path"])
def test_the_reviewed_list_gets_the_same_checks(candidate: Candidate, defect: Defect, reason: str) -> None:
    needs, listed, found, project = loaded(candidate)
    releases.check_sources(needs, found, listed, project)
    defect(listed)
    with pytest.raises(source.SourceError, match=f"^{re.escape(reason)}$"):
        releases.check_sources(needs, found, listed, project)


def test_a_project_copy_must_be_in_the_public_archive(tmp_path: Path) -> None:
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root, omit=COPY)
    assert candidate.refusal(tmp_path / "run") == f"{SHADCN}: the project archive has no {COPY}"


FAKE_TOOL = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_ROOT/calls"
case "$(basename "$0") $*" in
    *"--format"*) cat "$FAKE_ROOT/config" ;;
    docker*":v"*) cat "$FAKE_ROOT/alias" ;;
    docker*) cat "$FAKE_ROOT/manifest" ;;
    gh*) exit "$(cat "$FAKE_ROOT/gh-exit")" ;;
esac
"""


@dataclasses.dataclass
class Publication:
    root: Path
    readiness: Path
    check: Path
    fake: Path
    digest: str
    identity: dict[str, str]

    def receipt(self, **changes: str) -> str:
        values = self.identity | changes
        receipt = release_check.Receipt(
            release_check.PUBLIC_URL, True, "owner", values["commit"], values["tree"], values["tag"],
            values["tag_object"], terms=release_check.count_fields(release_check.TERM_FIELDS) | {"lines": 1},
        ).render("clean", "none", 0)
        approved = hashlib.sha256(receipt).hexdigest()
        clock = "time 2026-12-23 09:00:00 PST"
        head = f"receipt-sha256 {approved} tag-object {values['tag_object']}"
        (self.check / "receipt.txt").write_bytes(receipt)
        (self.check / "confirm.txt").write_text(
            f"confirm pre {head} result ok exit 0 {clock}\n"
            f"confirm post {head} case fresh drift 0 result ok exit 0 {clock}\n")
        return approved

    def record(self, approved: str, digest: str | None = None) -> bool:
        return releases.record(self.root, self.readiness, self.check, approved, digest or self.digest)

    def documents(self) -> dict[str, bytes]:
        return {str(path.relative_to(self.root)): path.read_bytes()
                for path in (self.root / "docs").rglob("*") if path.is_file()}

    def refusal(self, approved: str, digest: str | None = None) -> str:
        documents = self.documents()
        with pytest.raises(source.SourceError) as caught:
            self.record(approved, digest)
        assert self.documents() == documents
        return str(caught.value)


@pytest.fixture
def publication(tmp_path: Path, candidate: Candidate, monkeypatch: pytest.MonkeyPatch) -> Publication:
    check, fake = tmp_path / "check", tmp_path / "fake"
    check.mkdir()
    (fake / "bin").mkdir(parents=True)
    candidate.release(tmp_path / "release")
    shutil.copyfile(ROOT / releases.INDEX, candidate.root / releases.INDEX)
    identity = {"tag": TAG, "tag_object": candidate.tag_object, "commit": candidate.commit, "tree": candidate.tree}
    manifest = b'{"mediaType": "application/vnd.oci.image.manifest.v1+json"}'
    for name in ("manifest", "alias"):
        (fake / name).write_bytes(manifest)
    (fake / "config").write_text(json.dumps({"os": "linux", "architecture": "amd64", "config": {
        "Labels": {"org.opencontainers.image.revision": candidate.commit}}}))
    (fake / "gh-exit").write_text("0")
    for tool in ("docker", "gh"):
        (fake / "bin" / tool).write_text(FAKE_TOOL)
        (fake / "bin" / tool).chmod(0o755)
    monkeypatch.setenv("FAKE_ROOT", str(fake))
    monkeypatch.setenv("PATH", f"{fake / 'bin'}:{os.environ['PATH']}")
    return Publication(candidate.root, tmp_path / "release" / releases.READINESS, check, fake,
                       "sha256:" + hashlib.sha256(manifest).hexdigest(), identity)


def test_record_writes_one_linked_row_and_is_repeatable(publication: Publication) -> None:
    approved = publication.receipt()
    commit = publication.identity["commit"]
    before = (publication.root / releases.INDEX).read_text()
    assert publication.record(approved)
    after = (publication.root / releases.INDEX).read_text()
    added, = [line for line in after.splitlines() if line not in before.splitlines()]
    cells = [cell.strip() for cell in added.strip("|").split("|")]
    assert cells[:3] == [f"`ghcr.io/simonliu99/portsnplugs@{publication.digest}`", f"`{TAG}`", "`linux/amd64`"]
    project = "https://github.com/simonliu99/portsnplugs"
    assert re.findall(r"\]\(([^)]+)\)", added) == [
        f"{project}/tree/{commit}", f"https://codeload.github.com/simonliu99/portsnplugs/tar.gz/{commit}",
        f"{project}/blob/{commit}/deploy/licenses/release-sources.json",
        f"{project}/blob/{commit}/deploy/licenses/release-sources-debian.json",
        f"{project}/blob/{commit}/deploy/licenses/release-sources-listed.json", f"release-sources/{TAG}.json",
    ]
    document = json.loads((publication.root / f"docs/release-sources/{TAG}.json").read_text())
    assert document["image"] == f"ghcr.io/simonliu99/portsnplugs@{publication.digest}"
    assert document["release_check_receipt_sha256"] == approved
    assert document["source_readiness"] == json.loads(publication.readiness.read_text())
    calls = (publication.fake / "calls").read_text().splitlines()
    attested, = [call for call in calls if call.startswith("gh attestation verify")]
    assert f"--source-digest {commit} --source-ref refs/tags/{TAG}" in attested

    documents = publication.documents()
    assert not publication.record(approved)
    assert publication.documents() == documents


@pytest.mark.parametrize("field", ["tag", "tag_object", "commit", "tree"])
def test_record_refuses_a_release_check_for_another_candidate(publication: Publication, field: str) -> None:
    approved = publication.receipt(**{field: "v1.2.4" if field == "tag" else "f" * 40})
    refused = publication.refusal(approved)
    assert re.match(f"source readiness {field} .* differs from the release check's", refused), refused


CHANGED_READINESS: list[tuple[str, str, Any, str]] = [
    ("project", "sha256", None, "project has no sha256"), ("sequence", "revision", "private", "sequence has no revision"),
    ("sequence", "tree", "0" * 40, "sequence differs"), ("manifests", str(source.LISTED), "0" * 64, "manifests differs"),
    ("manifests", str(source.LISTED), None, "manifests differs"), ("", "artifacts", 7, "artifacts differs"),
    ("", "verified", 7, "verified differs"), ("", "host", "private.example.test", "host differs"),
    ("project", "host", "private.example.test", "project differs"),
    ("project", "url", "https://example.test/source", "project differs"),
    ("negative_control", "refused", "yes", "negative_control differs"),
]


def test_record_refuses_readiness_that_release_did_not_write(publication: Publication) -> None:
    approved = publication.receipt()
    written = publication.readiness.read_text()
    for section, name, value, reason in CHANGED_READINESS:
        readiness = json.loads(written)
        target = readiness[section] if section else readiness
        if value is None:
            del target[name]
        else:
            target[name] = value
        publication.readiness.write_text(json.dumps(readiness))
        assert publication.refusal(approved).startswith(f"source readiness {reason}"), (section, name)
    publication.readiness.write_text(written)
    assert publication.record(approved)


def test_record_refuses_an_unpublished_unattested_or_mislabeled_image(publication: Publication) -> None:
    approved = publication.receipt()
    assert "the registry returned another manifest" in publication.refusal(approved, DIGEST)
    alias = publication.fake / "alias"
    good = alias.read_bytes()
    alias.write_bytes(b"{}")
    assert publication.refusal(approved) == f"tag {TAG} does not resolve to {publication.digest}"
    alias.write_bytes(good)
    (publication.fake / "gh-exit").write_text("1")
    assert publication.refusal(approved).startswith("gh attestation")
    (publication.fake / "gh-exit").write_text("0")
    config = publication.fake / "config"
    text, commit = config.read_text(), publication.identity["commit"]
    config.write_text(text.replace(commit, OTHER))
    assert publication.refusal(approved) == f"image revision {OTHER}, expected {commit}"
    config.write_text(text.replace("amd64", "arm64"))
    assert publication.refusal(approved) == f"{publication.digest} is not a linux/amd64 image"
    config.write_text(text)
    assert publication.record(approved)


def test_record_needs_the_approved_receipt_and_both_confirmations(publication: Publication) -> None:
    approved = publication.receipt()
    assert "another digest" in publication.refusal("0" * 64)
    confirmation = publication.check / "confirm.txt"
    pre, post = confirmation.read_text().splitlines(keepends=True)
    for lines, reason in (((pre,), "needs both confirmations"), ((post,), "needs both confirmations"),
                          ((pre, pre), "has no post confirmation"), ((post, post), "has no pre confirmation"),
                          ((pre, post.replace("result ok exit 0", "result refused exit 2")), "has no post confirmation")):
        confirmation.write_text("".join(lines))
        assert reason in publication.refusal(approved)
    confirmation.write_text(pre + post)
    assert publication.record(approved)


def test_record_refuses_a_conflicting_record(publication: Publication) -> None:
    approved = publication.receipt()
    assert publication.record(approved)
    for name in ("manifest", "alias"):
        (publication.fake / name).write_bytes(b"{}")
    assert "already has another row" in publication.refusal(approved, "sha256:" + hashlib.sha256(b"{}").hexdigest())


LOOKUP_TOOL = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_ROOT/calls"
case "$(basename "$0") $*" in
    "docker "*"--raw"*":latest") printf latest ;;
    "docker "*"--format"*"@$STAGED") printf '%s\\n' "$LABEL" ;;
    "docker "*"--format"*"@$LATEST" | "docker "*"--format"*":latest") printf '%s\\n' "$SIGNED" ;;
    "gh attestation verify "*"--source-digest $SIGNED "*) ;;
    *) exit 1 ;;
esac
"""


def test_lookup_instructions_follow_one_digest(tmp_path: Path) -> None:
    resolve_tag, find_source = re.findall(r"```sh\n(.*?)```", (ROOT / releases.INDEX).read_text(), re.S)
    (tmp_path / "bin").mkdir()
    for tool in ("docker", "gh"):
        (tmp_path / "bin" / tool).write_text(LOOKUP_TOOL)
        (tmp_path / "bin" / tool).chmod(0o755)
    latest = "sha256:" + hashlib.sha256(b"latest").hexdigest()

    def run(script: str, **env: str) -> tuple[int, list[str], list[str]]:
        (tmp_path / "calls").write_text("")
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, env={
            "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "FAKE_ROOT": str(tmp_path), "STAGED": DIGEST,
            "LATEST": latest, "LABEL": COMMIT, "SIGNED": COMMIT} | env)
        return result.returncode, result.stdout.splitlines(), (tmp_path / "calls").read_text().splitlines()

    links = [f"https://github.com/simonliu99/portsnplugs/tree/{COMMIT}",
             f"https://codeload.github.com/simonliu99/portsnplugs/tar.gz/{COMMIT}"]
    code, output, calls = run(find_source, IMAGE_DIGEST=DIGEST)
    assert (code, output) == (0, links)
    assert len(calls) == 2 and all(DIGEST in call and "latest" not in call for call in calls)

    code, output, _ = run(find_source, IMAGE_DIGEST=DIGEST, LABEL=OTHER)
    assert code != 0 and output == []
    code, output, calls = run(find_source)
    assert code != 0 and output == [] and calls == []

    code, output, calls = run(resolve_tag + find_source)
    assert (code, output) == (0, [latest, *links])
    assert sum(":latest" in call for call in calls) == 1 and len(calls) == 3


def test_the_source_page_explains_every_file_of_a_row() -> None:
    page = (ROOT / releases.INDEX).read_text()
    header, = [line for line in page.splitlines() if line.startswith("| Image")]
    assert header.count("|") == releases.index_row(DIGEST, TAG, COMMIT).count("|")
    section = page.split("## Read the source manifests\n", 1)[1].split("\n## ", 1)[0]
    for path in releases.MANIFESTS:
        assert f"- `{path}` " in section
    listed, = [line for line in section.splitlines() if line.startswith(f"- `{source.LISTED}` ")]
    assert "a person's statements" in listed
    fields = {name for path in releases.MANIFESTS for item in source.load_manifest(ROOT / path).artifacts.values()
              for name in item}
    assert fields == {"commit", "tar", "sha256", "parts", "from"}
    for name in fields:
        assert f"`{name}`" in section


def test_the_source_page_is_linked_and_replaces_the_tracker_link() -> None:
    assert "](docs/RELEASE-SOURCE.md)" in (ROOT / "README.md").read_text()
    guide = (ROOT / "docs/DEPLOYMENT.md").read_text()
    for heading in ("### Verify an image\n", "## Offer the Corresponding Source\n"):
        section = re.split(r"\n#{2,3} ", guide.split(heading, 1)[1], maxsplit=1)[0]
        assert "](RELEASE-SOURCE.md" in section, heading

    token = "/".join(("issues", "67"))
    search = subprocess.run(["git", "-C", str(ROOT), "grep", "-lF", "-e", token, "--", ":!CHANGELOG.md"],
                            capture_output=True, text=True, timeout=60)
    assert search.returncode in (0, 1), search.stderr
    assert search.stdout.splitlines() == []


def documented(mode: str) -> str:
    blocks: list[str] = re.findall(r"```sh\n(.*?)```", ENGINEERING.read_text(), re.S)
    block, = [block for block in blocks if f"scripts.check_release_source {mode} " in block]
    return block


def run_documented(mode: str, **env: str) -> subprocess.CompletedProcess[str]:
    script = documented(mode).replace("python3.13 ", '"$PROBE_PYTHON" ')
    command, = script.splitlines()
    assert command.startswith('"$PROBE_PYTHON" -m scripts.check_release_source ')
    return subprocess.run(["bash", "-c", command], cwd=ROOT, capture_output=True, text=True, timeout=120,
                          env={"PATH": os.environ["PATH"], "PROBE_PYTHON": sys.executable} | env)


def test_documented_release_command_runs_under_the_supervisor(tmp_path: Path) -> None:
    run = tmp_path / "run"
    result = run_documented("release", VERSION="v9999.0.0", SOURCE_RUN=str(run), SEQUENCE_JOB=str(tmp_path))
    assert result.returncode == 2 and "incomplete: Incomplete: git rev-parse" in result.stderr
    assert list(run.iterdir()) == []


def test_documented_record_command_reaches_the_record(tmp_path: Path) -> None:
    result = run_documented("record", SOURCE_RUN=str(tmp_path), RUN=str(tmp_path), RECEIPT_SHA256="0" * 64,
                            IMAGE_DIGEST="latest")
    assert (result.returncode, result.stderr) == (1, "refused: unsupported image digest latest\n")


def test_the_release_guide_checks_the_source_before_the_push() -> None:
    guide = ENGINEERING.read_text().split("\n## Release check\n", 1)[1]
    publish = guide.index("\n### Publish the approved tag\n")
    assert guide.index("scripts.check_release_source release ") < publish < guide.index("scripts.check_release_source record ")
    before_push = guide[publish:].split("```sh\n", 1)[0]
    assert "Nothing technical stops a tag that skipped the source check" in before_push


def test_every_required_recipe_exists() -> None:
    assert [name for name in releases.PROJECT_RECIPES if not (ROOT / name).is_file()] == []
