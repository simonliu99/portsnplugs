"""Offline controls for the source manifests, the list of reviewed sources and the resolver."""

import base64
import bz2
import contextlib
import dataclasses
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from scripts import check_published_source as source
from scripts import release_check

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
OTHER = "b" * 40
MANIFESTS = (source.MANIFEST, source.DEBIAN_MANIFEST, source.LISTED)

type Files = dict[str, bytes]
type Pages = dict[str, bytes]


def tar(files: Files, top: str = "source/", commit: str | None = None) -> bytes:
    stream = io.BytesIO()
    headers = {"comment": commit} if commit else {}
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT, pax_headers=headers) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(top + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return gzip.compress(stream.getvalue(), mtime=0)


def resolve(tmp_path: Path, need: source.Need, pages: Pages, listed: source.Manifest | None = None) -> source.Manifest:
    def fetch(url: str, into: Path) -> None:
        if url not in pages:
            raise source.SourceError(f"{url}: not available (HTTP 404)")
        into.write_bytes(pages[url])

    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return source.Resolver({need.key: need}, listed or source.Manifest(), work, fetch).resolve()


def accepted(tmp_path: Path, need: source.Need, pages: Pages, listed: source.Manifest | None = None) -> source.Manifest:
    try:
        return resolve(tmp_path, need, pages, listed)
    except source.SourceError as error:
        pytest.fail(str(error))


def refusal(tmp_path: Path, need: source.Need, pages: Pages, listed: source.Manifest | None = None) -> str:
    with pytest.raises(source.SourceError) as caught:
        resolve(tmp_path, need, pages, listed)
    assert need.key in str(caught.value) or source.LISTED.name in str(caught.value)
    return str(caught.value)


def pypi_pages(name: str, version: str, files: Files) -> Pages:
    archive = tar({"PKG-INFO": f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n".encode(), **files})
    url = f"https://files.pythonhosted.org/packages/{name}-{version}.tar.gz"
    metadata = {"urls": [
        {"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/w.whl", "digests": {"sha256": "0" * 64}},
        {"packagetype": "sdist", "url": url, "digests": {"sha256": hashlib.sha256(archive).hexdigest()}},
    ]}
    return {f"https://pypi.org/pypi/{name}/{version}/json": json.dumps(metadata).encode(), url: archive}


SDIST: Files = {"pyproject.toml": b"[build-system]\n", "widget/__init__.py": b"value = 1\n"}


def committed(root: Path = ROOT) -> tuple[source.Manifest, ...]:
    return tuple(source.load_manifest(root / path) for path in MANIFESTS)


def coverage(needs: dict[str, source.Need], *manifests: source.Manifest) -> list[str]:
    with pytest.raises(source.SourceError) as caught:
        source.check_accounted(needs, *manifests)
    *problems, repair = str(caught.value).splitlines()
    assert repair == ("Update the reviewed list if needed, regenerate both manifests, and follow Refresh the source "
                      "manifests in docs/ENGINEERING.md.")
    return problems


def test_every_shipped_component_has_one_entry() -> None:
    needs = source.required(ROOT)
    kinds = {need.kind for need in needs.values()}
    assert kinds == {"CPython", "Debian", "PyPI", "native", "npm", "pip", "pip vendor", "vendored"}
    assert len(needs) >= 200
    generated, debian, listed = committed()
    source.check_accounted(needs, generated, debian, listed)
    for manifest in (generated, debian, listed):
        key = min(manifest.rows)
        row = manifest.rows.pop(key)
        assert coverage(needs, generated, debian, listed) == [f"{key}: the image ships it, but it has no source entry"]
        manifest.rows[key] = row
    key = min(generated.rows)
    listed.rows[key] = generated.rows[key]
    assert coverage(needs, generated, debian, listed) == [f"{key}: has more than one source entry"]


def test_manifests_fit_the_release_check() -> None:
    for path in MANIFESTS:
        assert (ROOT / path).stat().st_size < release_check.MAX_EXPORT - 1000, path


def test_an_upgrade_names_both_versions_of_each_listed_component() -> None:
    needs, manifests = source.required(ROOT), committed()
    assert len(manifests[2].rows) >= 20
    for key in manifests[2].rows:
        need = dataclasses.replace(needs[key], version=needs[key].version + ".1")
        rest = {name: value for name, value in needs.items() if name != key}
        old = f"{key}: has a source entry, but the image does not ship it"
        new = f"{need.key}: the image ships it, but it has no source entry"
        assert coverage(rest | {need.key: need}, *manifests) == sorted([old, new])
        assert coverage(rest, *manifests) == [old]
        assert coverage(needs | {need.key: need}, *manifests) == [new]


def copy_inputs(root: Path) -> None:
    for relative in (
        "deploy/Dockerfile", "deploy/licenses/base-image-amd64.json", "deploy/licenses/base-image-arm64.json",
        *map(str, MANIFESTS), str(source.AUDIT), "hub/requirements.lock", "web/package-lock.json",
    ):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, root / relative)


BOTH = ("linux/amd64", "linux/arm64")


def example_audit(root: Path, rows: list[tuple[str, str, str]]) -> dict[str, source.Need]:
    copy_inputs(root)
    with (root / source.AUDIT).open("a") as audit:
        for platform, wheel, commit in rows:
            audit.write(f"| native | example | 0.1 | {platform} | {wheel} · https://github.com/rust-lang/rust/tree/{commit} |\n")
    return source.required(root)


def entries(needs: dict[str, source.Need]) -> dict[str, source.Row]:
    return {key: {"platforms": list(need.platforms), "pin": need.pin, "sources": []}
            for key, need in needs.items() if need.name == "example"}


@pytest.mark.parametrize("swapped", [BOTH, ("linux/amd64",)], ids=["both", "one-platform"])
def test_two_rust_releases_cannot_trade_wheels(tmp_path: Path, swapped: tuple[str, ...]) -> None:
    def shipped(traded: tuple[str, ...]) -> dict[str, source.Need]:
        return example_audit(tmp_path, [
            (platform, wheel, commit) for platform in BOTH for wheel, commit in zip(
                ("first==1.0", "second==1.0"), (OTHER, COMMIT) if platform in traded else (COMMIT, OTHER), strict=True)])

    rows = entries(shipped(()))
    assert len(rows) == 2 and source.mismatches(shipped(()), rows) == []
    problems = source.mismatches(shipped(swapped), rows)
    assert [problem.partition(": the source entry is not for the shipped")[0] for problem in problems] == list(rows)


def test_a_shared_component_keeps_the_platforms_of_each_wheel(tmp_path: Path) -> None:
    lines = [(platform, wheel, COMMIT) for wheel in ("first==1.0", "second==1.0") for platform in BOTH]
    needs = example_audit(tmp_path, lines)
    (key, row), = entries(needs).items()
    generated, debian, listed = committed()
    listed.rows[key] = row
    source.check_accounted(needs, generated, debian, listed)
    changed = example_audit(tmp_path, lines[1:])
    assert changed[key].platforms == BOTH
    problem, = coverage(changed, generated, debian, listed)
    assert problem.startswith(f"{key}: the source entry is not for the shipped component")
    with pytest.raises(source.SourceError, match=f"^{re.escape(problem)}\nUpdate the reviewed list"):
        source.Resolver(changed, listed, tmp_path)
    source.check_accounted(example_audit(tmp_path, lines), generated, debian, listed)


def test_a_listed_native_component_belongs_to_its_wheel(tmp_path: Path) -> None:
    copy_inputs(tmp_path)
    audit = (tmp_path / source.AUDIT).read_text()
    rows = {key: row for key, row in committed()[2].rows.items() if key.startswith("native ")}
    assert len(rows) >= 5
    assert source.mismatches(source.required(tmp_path), rows) == []
    for key, row in rows.items():
        name, owner = key.removeprefix("native ").partition("==")[0], min(row["pin"]["in"])
        locator = f"/{row['pin']['repository']}/tree/{row['pin']['commit']} |"
        for wheel in ("other==1.0", owner.upper()):
            changed = "".join(
                line.replace(f"| {owner} · ", f"| {wheel} · ") if f"| native | {name} |" in line and locator in line
                else line for line in audit.splitlines(keepends=True))
            assert changed != audit
            (tmp_path / source.AUDIT).write_text(changed)
            problems = source.mismatches(source.required(tmp_path), rows)
            assert [problem.partition(": ")[0] for problem in problems] == [key]


def test_added_lock_pin_is_missing_until_its_proposed_row_is_committed(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    copy_inputs(root)
    source.check_accounted(source.required(root), *committed(root))
    with (root / "hub/requirements.lock").open("a") as lock:
        lock.write("example-dep==1.2.3 \\\n    --hash=sha256:" + "1" * 64 + "\n")
    with pytest.raises(source.SourceError, match=r"PyPI example-dep==1\.2\.3: lock and dependency audit differ"):
        source.required(root)
    with (root / source.AUDIT).open("a") as audit:
        for arch in ("amd64", "arm64"):
            audit.write(f"| PyPI | example-dep | 1.2.3 | linux/{arch} | example_dep.whl | MIT | MIT | compatible. |\n")

    needs = source.required(root)
    key = "PyPI example-dep==1.2.3"
    assert coverage(needs, *committed(root)) == [f"{key}: the image ships it, but it has no source entry"]

    pages = pypi_pages("example-dep", "1.2.3", SDIST)
    proposed = resolve(tmp_path, needs[key], pages)
    url = "https://files.pythonhosted.org/packages/example-dep-1.2.3.tar.gz"
    assert proposed.rows == {key: {
        "platforms": ["linux/amd64", "linux/arm64"], "pin": {},
        "sources": [{"url": url, "paths": ["PKG-INFO", "pyproject.toml"]}],
    }}
    assert proposed.artifacts == {url: {"sha256": hashlib.sha256(pages[url]).hexdigest()}}
    generated = committed(root)[0]
    generated.rows |= proposed.rows
    generated.artifacts |= proposed.artifacts
    (root / source.MANIFEST).write_text(source.render_manifest(generated, debian=False))
    source.check_accounted(needs, *committed(root))


LIBRARY = source.Need("native", "widget", "1.0", ("linux/amd64",),
                      {"repository": "example/widget", "commit": COMMIT, "in": {"example==2.0": ["linux/amd64"]}})
ADDRESS = source.commit_url("example/widget", COMMIT)
RECIPE = "https://www.python.org/recipe.tar.gz"


def entry() -> tuple[source.Manifest, Pages]:
    library, recipe = tar({"configure.ac": b"", "widget.c": b""}, commit=COMMIT), tar({"build.sh": b""})
    manifest = source.Manifest({
        ADDRESS: {"commit": COMMIT, "tar": hashlib.sha256(gzip.decompress(library)).hexdigest(), "from": "Computed."},
        RECIPE: {"sha256": hashlib.sha256(recipe).hexdigest(), "from": "Computed."},
    }, {LIBRARY.key: {"platforms": ["linux/amd64"], "pin": LIBRARY.pin, "reason": "The audit names it.", "sources": [
        {"url": ADDRESS, "paths": ["configure.ac"]}, {"url": RECIPE, "paths": ["build.sh"]}]}})
    return manifest, {ADDRESS: library, RECIPE: recipe}


def test_a_listed_source_is_downloaded_and_compared(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    listed, pages = entry()
    assert accepted(tmp_path, LIBRARY, pages, listed) == source.Manifest()
    assert capsys.readouterr().out == f"listed {LIBRARY.key}: it is not a crates.io crate\n"
    recompressed = gzip.compress(gzip.decompress(pages[ADDRESS]), compresslevel=1, mtime=7)
    assert recompressed != pages[ADDRESS]
    assert accepted(tmp_path, LIBRARY, pages | {ADDRESS: recompressed}, listed) == source.Manifest()
    altered = {ADDRESS: tar({"configure.ac": b"altered", "widget.c": b""}, commit=COMMIT), RECIPE: tar({"build.sh": b"x"})}
    for url, name in ((ADDRESS, "tar"), (RECIPE, "sha256")):
        assert f"{url} has " in (text := refusal(tmp_path, LIBRARY, pages | {url: altered[url]}, listed)) and name in text
        assert f"{url}: not available" in refusal(tmp_path, LIBRARY, {k: v for k, v in pages.items() if k != url}, listed)


def drop_entry(listed: source.Manifest, row: source.Row) -> None:
    del listed.rows[LIBRARY.key], listed.artifacts[ADDRESS], listed.artifacts[RECIPE]


def move(listed: source.Manifest, row: source.Row, url: str, **item: str) -> None:
    row["sources"][0]["url"] = url
    listed.artifacts[url] = listed.artifacts.pop(ADDRESS) | item


TAG = ADDRESS.replace(COMMIT, "refs/tags/v1.0")
FULL_TAG = ADDRESS.replace(COMMIT, f"refs/tags/{COMMIT}")
CAPITAL_TAG = TAG.replace("codeload", "CODELOAD")


@pytest.mark.parametrize(("change", "reason"), [
    (drop_entry, "it is not a crates.io crate, and release-sources-listed.json has no entry for it"),
    (lambda listed, row: row.pop("reason"), "needs a reason and a source"),
    (lambda listed, row: row.update(reason=" "), "needs a reason and a source"),
    (lambda listed, row: row.update(reason={"why": ""}), "needs a reason and a source"),
    (lambda listed, row: row["sources"][1].update(paths=[]), f"{RECIPE} needs a digest and a path"),
    (lambda listed, row: row["sources"][0].update(paths=["missing.c"]), "missing missing.c"),
    (lambda listed, row: row["sources"].reverse(), f"the first source is not commit {COMMIT}"),
    (lambda listed, row: listed.artifacts[ADDRESS].pop("tar"), f"{ADDRESS} has "),
    (lambda listed, row: listed.artifacts[ADDRESS].update(commit=OTHER), f"{ADDRESS} has "),
    (lambda listed, row: listed.artifacts.pop(RECIPE), f"{RECIPE} needs a digest and a path"),
    (lambda listed, row: move(listed, row, TAG), f"{TAG} is not the address of a full commit"),
    (lambda listed, row: move(listed, row, FULL_TAG), f"{FULL_TAG} is not the address of a full commit"),
    (lambda listed, row: move(listed, row, CAPITAL_TAG, sha256=hashlib.sha256(entry()[1][ADDRESS]).hexdigest()),
     f"{CAPITAL_TAG} is not the address of a full commit"),
    (lambda listed, row: row["sources"].pop(), f"no entry uses {RECIPE}"),
    (lambda listed, row: row.update(pin={}), "the source entry is not for the shipped component"),
], ids=["none", "no-reason", "blank-reason", "object-reason", "no-path", "missing-path", "order", "no-digest",
        "stated-commit", "no-artifact", "tag", "full-tag", "capital-tag", "unused-artifact", "pin"])
def test_an_incomplete_list_entry_is_refused(
    tmp_path: Path, change: Callable[[source.Manifest, source.Row], object], reason: str,
) -> None:
    listed, pages = entry()
    pages |= dict.fromkeys((TAG, FULL_TAG, CAPITAL_TAG), pages[ADDRESS])
    accepted(tmp_path, LIBRARY, pages, listed)
    change(listed, listed.rows[LIBRARY.key])
    assert reason in refusal(tmp_path, LIBRARY, pages, listed)


def test_a_listed_archive_must_be_for_its_commit(tmp_path: Path) -> None:
    listed, pages = entry()
    pages[ADDRESS] = tar({"configure.ac": b"", "widget.c": b""}, commit=OTHER)
    listed.artifacts[ADDRESS]["tar"] = hashlib.sha256(gzip.decompress(pages[ADDRESS])).hexdigest()
    assert f"{ADDRESS} is for commit {OTHER}" in refusal(tmp_path, LIBRARY, pages, listed)


def test_only_an_inventoried_project_copy_needs_no_digest(tmp_path: Path) -> None:
    needs, listed = source.required(ROOT), committed()[2]
    copy, = [need for need in needs.values() if "path" in need.pin]
    version, = [need.version for need in needs.values() if need.name == "CPython"]
    assert accepted(tmp_path, copy, {}, source.Manifest({}, {copy.key: listed.rows[copy.key]})) == source.Manifest()
    for need, path in ((copy, "README.md"), (needs["CPython BLAKE2==" + version], copy.pin["path"])):
        row = listed.rows[need.key] | {"sources": [{"url": source.PROJECT, "paths": [path]}]}
        reason = f"must name only {copy.pin['path']}" if need is copy else f"{source.PROJECT} needs a digest and a path"
        assert f"{need.key}: {source.LISTED.name}: {reason}" in refusal(
            tmp_path, need, {}, source.Manifest({}, {need.key: row}))


def test_the_list_cannot_replace_a_rule(tmp_path: Path) -> None:
    archive = tar({"Cargo.toml": b""})
    crate = source.Need("native", "serde", "1.0.0", ("linux/amd64",),
                        {"sha256": hashlib.sha256(archive).hexdigest(), "in": {"example==2.0": ["linux/amd64"]}})
    pages = {"https://static.crates.io/crates/serde/serde-1.0.0.crate": archive}
    assert crate.key in resolve(tmp_path, crate, pages).rows
    listed, more = entry()
    listed.rows = {crate.key: listed.rows[LIBRARY.key] | {"pin": crate.pin}}
    assert "is ordinary, so remove its entry" in refusal(tmp_path, crate, pages | more, listed)
    changed = {url: tar({"Cargo.toml": b"altered"}) for url in pages}
    assert "crate differs from the recorded Cargo.lock SHA-256" in refusal(tmp_path, crate, changed)


@pytest.mark.parametrize("need", [
    source.Need("vendored", "unknown", COMMIT, ("browser",), {"repository": "rust-lang/rust", "commit": COMMIT}),
    source.Need("native", "zlib", "1.3", ("linux/amd64",), {"repository": "openssl/openssl", "commit": COMMIT}),
    source.Need("CPython", "new part", "3.13.18", ("linux/amd64",)),
    source.Need("npm", "example", "1.2.3", ("browser",), {"integrity": ""}, ("commonjsHelpers.js",)),
], ids=lambda need: need.kind)
def test_an_unknown_component_is_refused_before_any_download(tmp_path: Path, need: source.Need) -> None:
    def fetch(url: str, into: Path) -> None:
        pytest.fail(f"downloaded {url}")

    with pytest.raises(source.SourceError, match=f"1 components without.*\n{re.escape(need.key)}: .* has no entry for it$"):
        source.Resolver({need.key: need}, source.Manifest(), tmp_path, fetch).resolve()


def test_every_failure_is_named_in_one_run(tmp_path: Path) -> None:
    needs = {need.key: need for need in (source.Need("CPython", name, "3.13.18", ("linux/amd64",)) for name in "ab")}
    with pytest.raises(source.SourceError, match=r"2 components.*\nCPython a==3\.13\.18: .*\nCPython b==3\.13\.18: "):
        source.Resolver(needs, source.Manifest(), tmp_path).resolve()


@pytest.mark.parametrize(("files", "digest", "reason"), [
    ({"widget/__init__.py": b""}, None, "missing pyproject.toml or setup.py"),
    ({**SDIST, "PKG-INFO": b"Name: other\nVersion: 1.0\n"}, None, "PKG-INFO names another package"),
    (SDIST, "0" * 64, "source distribution differs from PyPI's SHA-256"),
])
def test_python_source_is_the_named_distribution(
    tmp_path: Path, files: Files, digest: str | None, reason: str,
) -> None:
    need = source.Need("PyPI", "example", "1.0", ("linux/amd64",))
    assert need.key in resolve(tmp_path, need, pypi_pages("example", "1.0", SDIST)).rows
    pages = pypi_pages("example", "1.0", files)
    if digest:
        record = "https://pypi.org/pypi/example/1.0/json"
        metadata = json.loads(pages[record])
        metadata["urls"][1]["digests"]["sha256"] = digest
        pages[record] = json.dumps(metadata).encode()
    assert reason in refusal(tmp_path, need, pages)


def debian_pages() -> tuple[source.Need, Pages]:
    parts = {"example_2.0.orig.tar.gz": tar({"configure.ac": b"AC_INIT\n"}, "example-2.0/"),
             "example_2.0-1.debian.tar.gz": tar({"debian/rules": b""}, "")}
    lines = {name: "".join(f"\n {hashlib.new(name, data).hexdigest()} {len(data)} {part}"
                           for part, data in parts.items()) for name in ("sha1", "sha256")}
    control = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
               "Format: 3.0 (quilt)\nSource: example\nBinary: example\nVersion: 1:2.0-1\n"
               f"Checksums-Sha1:{lines['sha1']}\nChecksums-Sha256:{lines['sha256']}\n"
               "\n-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n").encode()
    locator = hashlib.sha1(control).hexdigest()
    listing = {"fileinfo": {locator: [{"name": "example_2.0-1.dsc"}]}}
    pages = {f"https://snapshot.debian.org/file/{hashlib.sha1(data).hexdigest()}": data
             for data in (*parts.values(), control)}
    pages["https://snapshot.debian.org/mr/package/example/1%3A2.0-1/srcfiles?fileinfo=1"] = json.dumps(listing).encode()
    return source.Need("Debian", "example", "1:2.0-1", ("linux/amd64",)), pages


def test_debian_files_match_their_source_control_file(tmp_path: Path) -> None:
    need, pages = debian_pages()
    result = resolve(tmp_path, need, pages)
    item, = result.artifacts.values()
    names = ["example_2.0-1.debian.tar.gz", "example_2.0.orig.tar.gz"]
    assert sorted(item["parts"]) == names
    assert result.rows[need.key]["sources"][0]["paths"] == ["example_2.0-1.dsc", *names]
    changed = f"https://snapshot.debian.org/file/{item['parts'][names[0]]['sha1']}"
    assert f"{names[0]}: checksum differs" in refusal(tmp_path, need, pages | {changed: b"altered"})
    other = dataclasses.replace(need, version="1:2.0-2")
    listing = "https://snapshot.debian.org/mr/package/example/1%3A2.0-{}/srcfiles?fileinfo=1"
    moved = {listing.format(2): pages[listing.format(1)].replace(b"2.0-1", b"2.0-2")}
    assert "describes another source" in refusal(tmp_path, other, pages | moved)


INTEGRITY = "sha512-" + base64.b64encode(bytes.fromhex("01" * 64)).decode()
PACKAGE = source.Need("npm", "example", "1.2.3", ("browser",), {"integrity": INTEGRITY})


def npm_pages(signed: str = "", origin: str = "git+https://github.com/example/widgets@refs/heads/main",
              digest: str = "01" * 64, **extra: Any) -> Pages:
    attestations = "https://registry.npmjs.org/-/npm/v1/attestations/example@1.2.3"
    metadata = {"name": "example", "version": "1.2.3",
                "repository": {"type": "git", "url": "git+https://github.com/example/widgets.git", "directory": "lib"},
                "dist": {"integrity": INTEGRITY} | ({"attestations": {"url": attestations}} if signed else {})} | extra
    statement = {"subject": [{"digest": {"sha512": digest}}], "predicate": {"buildDefinition": {
        "resolvedDependencies": [{"uri": origin, "digest": {"gitCommit": signed}}]}}}
    bundle = {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}}
    return {"https://registry.npmjs.org/example/1.2.3": json.dumps(metadata).encode(), attestations: json.dumps(
        {"attestations": [{"predicateType": "https://slsa.dev/provenance/v1", "bundle": bundle}]}).encode()}


def widget(commit: str = COMMIT, version: str = "1.2.3", inside: str = "") -> Pages:
    package = json.dumps({"name": "example", "version": version}).encode()
    return {source.commit_url("example/widgets", commit): tar({"lib/package.json": package}, commit=inside or commit)}


WRONG_HOSTS = ("notgithub.com", "example.test/github.com")


def test_npm_source_is_the_commit_its_record_names(tmp_path: Path) -> None:
    pages = widget() | widget(OTHER)
    records = [(npm_pages(gitHead=OTHER), OTHER), (npm_pages(COMMIT, gitHead=OTHER), COMMIT)]
    for prefix in ("https://github.com", "git+ssh://git@github.com"):
        address = {"url": f"{prefix}/example/widgets.git", "directory": "lib"}
        records.append((npm_pages(COMMIT, gitHead=OTHER, repository=address), COMMIT))
    for record, commit in records:
        found = accepted(tmp_path, PACKAGE, record | pages)
        assert found.rows[PACKAGE.key]["sources"] == [
            {"url": source.commit_url("example/widgets", commit), "paths": ["lib/package.json"]}]


@pytest.mark.parametrize(("pages", "reason"), [
    (npm_pages() | widget(), "npm names no full commit"),
    (npm_pages(gitHead=COMMIT, repository=None) | widget(), "npm names no supported GitHub repository"),
    *[(npm_pages(gitHead=COMMIT, repository={"url": f"git+https://{host}/example/widgets.git", "directory": "lib"})
       | widget(), "npm names no supported GitHub repository") for host in WRONG_HOSTS],
    *[(npm_pages(COMMIT, origin=f"git+https://{host}/example/widgets@refs/heads/main", gitHead=COMMIT) | widget(),
       "provenance names another repository") for host in WRONG_HOSTS],
    (npm_pages(gitHead=COMMIT), "not available"),
    (npm_pages(gitHead=COMMIT) | widget(version="1.2.2"), "is example 1.2.2"),
    (npm_pages(gitHead=COMMIT) | widget(inside=OTHER), f"is for commit {OTHER}"),
    (npm_pages(gitHead=COMMIT, version="1.2.4") | widget(), "npm's record is not for the locked package"),
    (npm_pages(COMMIT, digest="02" * 64) | widget(), "provenance describes another package archive"),
    (npm_pages(COMMIT, origin="git+https://github.com/example/fork@refs/heads/main", gitHead=COMMIT)
     | widget(), "provenance names another repository"),
], ids=["no-commit", "no-repository", "host", "embedded", "provenance-host", "provenance-embedded", "private", "version", "commit", "record", "archive", "fork"])
def test_npm_record_that_names_no_matching_commit_is_refused(tmp_path: Path, pages: Pages, reason: str) -> None:
    assert reason in refusal(tmp_path, PACKAGE, pages)


@dataclasses.dataclass
class Server:
    port: int
    requests: list[tuple[str, str | None]]
    reached: threading.Event
    closed: threading.Event


@contextlib.contextmanager
def capture_server() -> Iterator[Server]:
    requests: list[tuple[str, str | None]] = []
    reached, closed = threading.Event(), threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requests.append((self.path, self.headers.get("Authorization")))
            if self.path == "/silent":
                reached.set()
                self.connection.recv(1)
                closed.set()
            elif self.path.startswith("/start"):
                target = "/silent" if self.path == "/start-silent" else "/file"
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.connection.getsockname()[1]}{target}")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"source")

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield Server(server.server_port, requests, reached, closed)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


@contextlib.contextmanager
def netrc_sentinel(home: Path) -> Iterator[threading.Event]:
    fifo = home / ".netrc"
    os.mkfifo(fifo)
    opened = threading.Event()
    finished = threading.Event()

    def serve() -> None:
        while not finished.is_set():
            with contextlib.suppress(BrokenPipeError), fifo.open("wb") as stream:
                if not finished.is_set():
                    opened.set()
                    stream.write(b"machine 127.0.0.1 login reader password synthetic\n")

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        yield opened
    finally:
        finished.set()
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        thread.join()
        os.close(reader)


def local(transport: source.Transport) -> source.Transport:
    return dataclasses.replace(transport, hosts=frozenset({"127.0.0.1"}), schemes=("http",))


@pytest.fixture
def account(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    (home / ".curlrc").write_text('header = "Authorization: Bearer synthetic"\n')
    monkeypatch.setenv("HOME", str(home))
    for name in ("CURL_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    return home


def test_downloads_ignore_ambient_curl_authorization(tmp_path: Path, account: Path) -> None:
    with capture_server() as server:
        url = f"http://127.0.0.1:{server.port}/start"
        source.download(url, tmp_path / "public", local(source.PUBLIC), seconds=60)
        assert (tmp_path / "public").read_bytes() == b"source"
        assert server.requests == [("/start", None), ("/file", None)]
        server.requests.clear()
        ambient = dataclasses.replace(source.PUBLIC, curl=("curl",), env=dict(os.environ))
        source.download(url, tmp_path / "ambient", local(ambient), seconds=60)
        assert server.requests == [("/start", "Bearer synthetic"), ("/file", "Bearer synthetic")]


def test_downloads_never_open_the_ambient_netrc(tmp_path: Path, account: Path) -> None:
    (account / ".curlrc").unlink()
    with capture_server() as server:
        url = f"http://127.0.0.1:{server.port}/start"
        with netrc_sentinel(account) as opened:
            source.download(url, tmp_path / "public", local(source.PUBLIC), seconds=60)
            assert not opened.is_set()
        assert server.requests == [("/start", None), ("/file", None)]
        (account / ".netrc").unlink()
        server.requests.clear()
        ambient = dataclasses.replace(source.PUBLIC, curl=("curl", "-q", "--netrc"), env=dict(os.environ))
        with netrc_sentinel(account) as opened:
            source.download(f"http://127.0.0.1:{server.port}/file", tmp_path / "ambient", local(ambient), seconds=60)
            assert opened.is_set()
        assert server.requests == [("/file", "Basic " + base64.b64encode(b"reader:synthetic").decode())]


def test_public_downloads_require_https_and_a_known_host(tmp_path: Path) -> None:
    assert source.PUBLIC.schemes == ("https",)
    for url in ("http://pypi.org/x", "https://example.test/x", "https://user@pypi.org/x", "file:///etc/hosts"):
        with pytest.raises(source.SourceError, match="refused location"):
            source.download(url, tmp_path / "file")
    with capture_server() as server:
        transport = dataclasses.replace(local(source.PUBLIC), hosts=frozenset({"localhost"}))
        with pytest.raises(source.SourceError, match=r"refused location http://127\.0\.0\.1"):
            source.download(f"http://localhost:{server.port}/start", tmp_path / "file", transport, seconds=60)
        assert [path for path, _ in server.requests] == ["/start"]


DOWNLOADING = """
import dataclasses, sys
from pathlib import Path
from scripts import check_published_source as source
work = Path(sys.argv[2])
(work / source.MANIFEST.name).write_text("{}")
source.download(sys.argv[1], work / "file", dataclasses.replace(
    source.PUBLIC, hosts=frozenset({"127.0.0.1"}), schemes=("http",)))
"""
READING = """
import signal, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from scripts import check_published_source as source
work = Path(sys.argv[3])
(work / source.MANIFEST.name).write_text("{}")
stream = open(sys.argv[1], "wb")
def held(*_):
    stream.write(b"x")
    stream.flush()
    signal.pause()
source.Expanded.read = held
with ThreadPoolExecutor() as pool:
    pool.submit(source.read_archive, Path(sys.argv[2])).result()
"""


def expired(process: subprocess.Popen[bytes]) -> int:
    raise subprocess.TimeoutExpired("worker", 0)


def test_deadline_stops_a_download_after_a_redirect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    with capture_server() as server:
        def wait(process: subprocess.Popen[bytes]) -> int:
            assert server.reached.wait(60)
            return expired(process)

        worker = [sys.executable, "-c", DOWNLOADING, f"http://127.0.0.1:{server.port}/start-silent"]
        with pytest.raises(source.Incomplete, match="stopped at the 5400 second limit"):
            source.supervise(worker, tmp_path / "run", [source.MANIFEST.name], wait)
        assert server.closed.wait(60)
        assert [path for path, _ in server.requests] == ["/start-silent", "/silent"]
    assert list((tmp_path / "run").iterdir()) == []


def test_deadline_stops_archive_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    archive, signals = tmp_path / "archive", tmp_path / "signals"
    archive.write_bytes(tar(SDIST))
    os.mkfifo(signals)
    streams = []

    def wait(process: subprocess.Popen[bytes]) -> int:
        streams.append(signals.open("rb"))
        assert streams[0].read(1) == b"x"
        return expired(process)

    worker = [sys.executable, "-c", READING, str(signals), str(archive)]
    with pytest.raises(source.Incomplete, match="stopped at the 5400 second limit"):
        source.supervise(worker, tmp_path / "run", [source.MANIFEST.name], wait)
    with streams[0] as stream:
        assert stream.read() == b""
    assert list((tmp_path / "run").iterdir()) == []


def test_run_has_one_deadline_and_publishes_only_a_passing_result(tmp_path: Path) -> None:
    class Worker:
        timeout = 0.0

        def wait(self, timeout: float) -> int:
            self.timeout = timeout
            return 0

    process: Any = Worker()
    assert source.wait_for_deadline(process) == 0 and process.timeout == 5400

    code = "import sys; open(sys.argv[2] + '/result', 'w').write('x'); sys.exit(int(sys.argv[1]))"
    for exit_code, files in ((0, ["result"]), (1, []), (2, [])):
        run = tmp_path / str(exit_code)
        assert source.supervise([sys.executable, "-c", code, str(exit_code)], run, ["result"]) == exit_code
        assert [path.name for path in run.iterdir()] == files


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress, bytes])
def test_archive_headers_count_toward_the_expansion_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compress: Callable[[bytes], bytes],
) -> None:
    def archive(comment: str) -> Path:
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as output:
            member = tarfile.TarInfo("source/empty")
            member.pax_headers = {"comment": comment}
            output.addfile(member)
        path = tmp_path / "archive"
        path.write_bytes(compress(stream.getvalue()))
        return path

    monkeypatch.setattr(source, "EXPANDED_LIMIT", 100_000)
    assert list(source.read_archive(archive("x")).files) == ["empty"]
    with pytest.raises(source.Incomplete, match="expands past 100000 bytes"):
        source.read_archive(archive("x" * 200_000))
