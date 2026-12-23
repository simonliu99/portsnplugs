"""Offline controls for the published source resolver, release readiness and digest records."""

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
GITHUB = "https://codeload.github.com/"
DIGEST = "sha256:" + "d" * 64
MANIFEST_PATHS = {str(source.MANIFEST), str(source.DEBIAN_MANIFEST)}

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


def fetcher(pages: Pages) -> Callable[[str, Path], None]:
    def fetch(url: str, into: Path) -> None:
        if url not in pages:
            raise source.SourceError(f"{url}: not available (HTTP 404)")
        into.write_bytes(pages[url])
    return fetch


def resolver(tmp_path: Path, need: source.Need, pages: Pages, **overrides: Any) -> source.Resolver:
    root = tmp_path / "root"
    (root / source.LICENSES).mkdir(parents=True, exist_ok=True)
    document = {"bases": {}, "binaries": {}, "npm": {}, "pip-patches": {}, "recipes": {}} | overrides
    (root / source.OVERRIDES).write_text(json.dumps(document))
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return source.Resolver(root, {need.key: need}, work, fetcher(pages))


def pypi_pages(name: str, version: str, files: Files) -> Pages:
    archive = tar({"PKG-INFO": f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n".encode(), **files})
    url = f"https://files.pythonhosted.org/packages/{name}-{version}.tar.gz"
    metadata = {"urls": [
        {"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/w.whl", "digests": {"sha256": "0" * 64}},
        {"packagetype": "sdist", "url": url, "digests": {"sha256": hashlib.sha256(archive).hexdigest()}},
    ]}
    return {f"https://pypi.org/pypi/{name}/{version}/json": json.dumps(metadata).encode(), url: archive}


SDIST: Files = {"pyproject.toml": b"[build-system]\n", "widget/__init__.py": b"value = 1\n"}


def test_committed_manifest_accounts_for_every_shipped_identity() -> None:
    needs = source.required(ROOT)
    kinds = {need.kind for need in needs.values()}
    assert kinds == {"CPython", "Debian", "PyPI", "native", "npm", "pip", "pip vendor", "vendored"}
    assert len(needs) >= 200
    source.check_accounted(needs, source.load_manifest(ROOT))


def test_committed_manifests_fit_the_release_check() -> None:
    for path in (source.MANIFEST, source.DEBIAN_MANIFEST, source.OVERRIDES):
        assert (ROOT / path).stat().st_size < release_check.MAX_EXPORT - 1000, path


def copy_inputs(root: Path) -> None:
    for relative in (
        "deploy/Dockerfile", "deploy/licenses/base-image-amd64.json", "deploy/licenses/base-image-arm64.json",
        str(source.OVERRIDES), *MANIFEST_PATHS, "docs/DEPENDENCY-LICENSES.md", "hub/requirements.lock",
        "web/package-lock.json",
    ):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, root / relative)
    shutil.copytree(ROOT / "web/src/components/ui", root / "web/src/components/ui")


def test_added_lock_pin_is_missing_until_its_proposed_row_is_committed(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    copy_inputs(root)
    source.check_accounted(source.required(root), source.load_manifest(root))
    with (root / "hub/requirements.lock").open("a") as lock:
        lock.write("example-dep==1.2.3 \\\n    --hash=sha256:" + "1" * 64 + "\n")
    with pytest.raises(source.SourceError, match=r"PyPI example-dep==1\.2\.3: lock and dependency audit differ"):
        source.required(root)
    with (root / source.AUDIT).open("a") as audit:
        for arch in ("amd64", "arm64"):
            audit.write(f"| PyPI | example-dep | 1.2.3 | linux/{arch} | example_dep.whl | MIT | MIT | compatible. |\n")

    needs = source.required(root)
    committed = source.load_manifest(root)
    key = "PyPI example-dep==1.2.3"
    with pytest.raises(source.SourceError, match=r"no source row for PyPI example-dep==1\.2\.3 \(1 missing\)"):
        source.check_accounted(needs, committed)

    work = tmp_path / "work"
    work.mkdir()
    pages = pypi_pages("example-dep", "1.2.3", SDIST)
    proposed = source.Resolver(root, {key: needs[key]}, work, fetcher(pages)).resolve()
    url = "https://files.pythonhosted.org/packages/example-dep-1.2.3.tar.gz"
    assert proposed.unresolved == {}
    assert proposed.rows == {key: {
        "platforms": ["linux/amd64", "linux/arm64"], "pin": {},
        "sources": [{"url": url, "paths": ["PKG-INFO", "pyproject.toml"]}],
    }}
    assert proposed.artifacts == {
        url: {"sha256": hashlib.sha256(pages[url]).hexdigest(), "size": len(pages[url])},
    }
    committed.rows |= proposed.rows
    committed.artifacts |= proposed.artifacts
    source.write_manifest(committed, root / source.LICENSES)
    source.check_accounted(needs, source.load_manifest(root))


def test_unresolved_identity_is_accounted_for_and_fails_readiness_by_name() -> None:
    need = source.Need("PyPI", "example-dep", "1.2.3", ("linux/amd64",))
    manifest = source.Manifest(unresolved={need.key: "no source"})
    source.check_accounted({need.key: need}, manifest)
    with pytest.raises(source.SourceError, match=r"1 unresolved source identities\n  PyPI example-dep==1\.2\.3: no"):
        source.check_ready({need.key: need}, manifest)


def test_row_must_match_the_committed_pin() -> None:
    need = source.Need("native", "example", "1.0.0", ("linux/amd64",), {"sha256": "1" * 64})
    row = {"platforms": ["linux/amd64"], "pin": need.pin,
           "sources": [{"url": "https://static.crates.io/x", "paths": ["Cargo.toml"]}]}
    manifest = source.Manifest({"https://static.crates.io/x": {"sha256": "1" * 64}}, {need.key: row})
    source.check_accounted({need.key: need}, manifest)
    manifest.artifacts["https://static.crates.io/x"] = {"sha256": "2" * 64}
    with pytest.raises(source.SourceError, match="source sha256 differs from the committed pin"):
        source.check_accounted({need.key: need}, manifest)
    moved = dataclasses.replace(need, pin={"sha256": "2" * 64})
    with pytest.raises(source.SourceError, match="source row differs from the committed pin"):
        source.check_accounted({need.key: moved}, manifest)
    with pytest.raises(source.SourceError, match="which the image does not ship"):
        source.check_accounted({}, manifest)


@pytest.mark.parametrize(("files", "reason"), [
    ({"widget/__init__.py": b""}, "missing pyproject.toml or setup.py"),
    ({"pyproject.toml": b"", "tests/test_x.py": b""}, "no source files"),
    ({**SDIST, "widget/helper.dll": b"MZ"}, "prebuilt widget/helper.dll without reviewed source"),
])
def test_python_source_must_hold_its_recipe_and_code(tmp_path: Path, files: Files, reason: str) -> None:
    need = source.Need("PyPI", "example", "1.0", ("linux/amd64",))
    control = resolver(tmp_path, need, pypi_pages("example", "1.0", SDIST)).resolve()
    assert control.unresolved == {} and need.key in control.rows
    result = resolver(tmp_path, need, pypi_pages("example", "1.0", files)).resolve()
    assert result.rows == {}
    assert result.unresolved == {need.key: reason}


def debian_pages(packaging: Files, *, form: str = "3.0 (quilt)") -> tuple[source.Need, Pages]:
    parts = {"example_2.0.orig.tar.gz": tar({"configure.ac": b"AC_INIT\n"}, "example-2.0/"),
             "example_2.0-1.debian.tar.gz": tar(packaging, "")}
    lines = {name: "".join(f"\n {hashlib.new(name, data).hexdigest()} {len(data)} {part}"
                           for part, data in parts.items()) for name in ("sha1", "sha256")}
    control = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
               f"Format: {form}\nSource: example\nBinary: example\nVersion: 1:2.0-1\n"
               f"Checksums-Sha1:{lines['sha1']}\nChecksums-Sha256:{lines['sha256']}\n"
               "\n-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n").encode()
    locator = hashlib.sha1(control).hexdigest()
    listing = {"fileinfo": {locator: [{"name": "example_2.0-1.dsc"}]}}
    pages = {f"https://snapshot.debian.org/file/{hashlib.sha1(data).hexdigest()}": data
             for data in (*parts.values(), control)}
    pages["https://snapshot.debian.org/mr/package/example/1%3A2.0-1/srcfiles?fileinfo=1"] = json.dumps(listing).encode()
    return source.Need("Debian", "example", "1:2.0-1", ("linux/amd64",)), pages


PACKAGING: Files = {
    "debian/rules": b"#!/usr/bin/make -f\n", "debian/copyright": b"Files: *\n",
    "debian/patches/series": b"# local changes\nfix.patch -p1\n", "debian/patches/fix.patch": b"--- a\n+++ b\n",
}


def test_debian_source_set_and_its_patches_are_checked(tmp_path: Path) -> None:
    need, pages = debian_pages(PACKAGING)
    result = resolver(tmp_path, need, pages).resolve()
    assert result.unresolved == {}
    item, = result.artifacts.values()
    assert sorted(item["parts"]) == ["example_2.0-1.debian.tar.gz", "example_2.0.orig.tar.gz"]
    assert result.rows[need.key]["sources"][0]["paths"] == [
        "debian/rules", "debian/copyright", "debian/patches/series"]

    for missing in ("debian/rules", "debian/patches/fix.patch"):
        need, pages = debian_pages({name: data for name, data in PACKAGING.items() if name != missing})
        assert resolver(tmp_path, need, pages).resolve().unresolved == {need.key: f"missing {missing}"}
    need, pages = debian_pages({name: data for name, data in PACKAGING.items() if name != "debian/patches/series"})
    assert resolver(tmp_path, need, pages).resolve().unresolved == {need.key: "patches without a series file"}

    generated = {
        "debian/rules": b"\tcat debian/copyright.in LICENSING > debian/copyright\n", "debian/copyright.in": b"",
        "debian/rules.patch": b"patch: ; echo fix > $(series_file)\n", "debian/patches/fix.diff": b"",
    }
    need, pages = debian_pages(generated)
    assert resolver(tmp_path, need, pages).resolve().rows[need.key]["sources"][0]["paths"] == [
        "debian/rules", "debian/copyright.in", "debian/rules.patch"]

    need, pages = debian_pages(PACKAGING)
    changed = next(url for url, data in pages.items() if data == tar(PACKAGING, ""))
    pages[changed] = tar({**PACKAGING, "debian/rules": b"altered\n"}, "")
    assert resolver(tmp_path, need, pages).resolve().unresolved == {
        need.key: "example_2.0-1.debian.tar.gz: checksum differs"}


BUILT = tar({"package.json": b'{"name": "example", "version": "1.2.3"}', "dist/index.js": b"export{e as x};\n"},
            "package/")
BUILT_SHA512 = hashlib.sha512(BUILT).hexdigest()
INTEGRITY = "sha512-" + base64.b64encode(bytes.fromhex(BUILT_SHA512)).decode()


def npm_need(name: str = "example") -> source.Need:
    return source.Need("npm", name, "1.2.3", ("browser",), {"integrity": INTEGRITY})


def npm_pages(**extra: Any) -> Pages:
    tarball = "https://registry.npmjs.org/example/-/example-1.2.3.tgz"
    metadata = {"name": "example", "version": "1.2.3",
                "repository": {"type": "git", "url": "git+https://github.com/example/widgets.git"},
                "dist": {"integrity": INTEGRITY, "tarball": tarball}} | extra
    return {
        "https://registry.npmjs.org/example/1.2.3": json.dumps(metadata).encode(),
        tarball: BUILT,
    }


def widget(files: Files | None = None, commit: str = COMMIT, version: str = "1.2.3") -> Pages:
    package = {"name": "example", "version": version, "scripts": {"build": "tsc"}}
    contents = {"package.json": json.dumps(package).encode(), "src/index.ts": b"export const x = 1;\n"}
    return {f"{GITHUB}example/widgets/tar.gz/{commit}": tar(contents if files is None else files, commit=commit)}


def test_built_npm_package_without_a_source_commit_is_unresolved(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    copy_inputs(root)
    lock = json.loads((root / "web/package-lock.json").read_text())
    lock["packages"]["node_modules/example"] = {"version": "1.2.3", "integrity": INTEGRITY}
    (root / "web/package-lock.json").write_text(json.dumps(lock))
    with (root / source.AUDIT).open("a") as audit:
        audit.write(f"| npm | example | 1.2.3 | browser | node_modules/example (modules), {INTEGRITY} | MIT | MIT | x |\n")
    need = source.required(root)["npm example==1.2.3"]
    assert need == npm_need()

    result = resolver(tmp_path, need, npm_pages()).resolve()
    assert result.rows == {}
    assert result.unresolved == {
        "npm example==1.2.3": "the registry package is build output and names no source commit"}
    with pytest.raises(source.SourceError, match=r"unresolved source identities\n  npm example==1\.2\.3: "):
        source.check_ready({need.key: need}, result)

    found = resolver(tmp_path, need, npm_pages(gitHead=COMMIT) | widget()).resolve()
    assert found.unresolved == {}
    assert found.rows[need.key]["sources"] == [
        {"url": f"{GITHUB}example/widgets/tar.gz/{COMMIT}", "paths": ["package.json", "src/index.ts"]}]
    source.check_ready({need.key: need}, found)


@pytest.mark.parametrize(("pages", "reason"), [
    ({}, "not available"),
    (widget({"package.json": b'{"name":"example","version":"1.2.3","scripts":{"build":"x"}}', "dist/index.js": b"",
             "lib/index.js": b"", "lib/index.min.js": b"", "src/bundle.min.js": b"", "bin/run.js": b"", "scripts/build.mjs": b"", "src/index.d.ts": b"", "vite.config.ts": b""}),
     "no authored source under the repository root"),
    (widget({"package.json": b'{"name":"example","version":"1.2.3"}', "src/index.ts": b""}), "no build recipe"),
    (widget(version="1.2.2"), "is example 1.2.2, not 1.2.3"),
    ({f"{GITHUB}example/widgets/tar.gz/{COMMIT}": next(iter(widget(commit=OTHER).values()))}, "archive is for commit"),
])
def test_npm_commit_must_hold_the_authored_package(tmp_path: Path, pages: Pages, reason: str) -> None:
    need = npm_need()
    result = resolver(tmp_path, need, npm_pages(gitHead=COMMIT) | pages).resolve()
    assert result.rows == {}
    assert reason in result.unresolved[need.key]


def provenance(digest: str, repository: str = "example/widgets") -> Pages:
    statement = {"subject": [{"digest": {"sha512": digest}}], "predicate": {"buildDefinition": {
        "resolvedDependencies": [{"uri": f"git+https://github.com/{repository}@refs/heads/main",
                                  "digest": {"gitCommit": COMMIT}}]}}}
    bundle = {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(statement).encode()).decode()}}
    url = "https://registry.npmjs.org/-/npm/v1/attestations/example@1.2.3"
    return {url: json.dumps({"attestations": [
        {"predicateType": "https://slsa.dev/provenance/v1", "bundle": bundle}]}).encode()}


def test_npm_provenance_is_bound_to_the_locked_archive_and_repository(tmp_path: Path) -> None:
    need = npm_need()
    dist = json.loads(npm_pages()["https://registry.npmjs.org/example/1.2.3"])["dist"]
    dist["attestations"] = {"url": "https://registry.npmjs.org/-/npm/v1/attestations/example@1.2.3"}
    pages = npm_pages(dist=dist, gitHead=OTHER) | widget()
    good = resolver(tmp_path, need, pages | provenance(BUILT_SHA512)).resolve()
    assert good.unresolved == {} and COMMIT in good.rows[need.key]["sources"][0]["url"]
    wrong = resolver(tmp_path, need, pages | provenance("02" * 64)).resolve()
    assert wrong.unresolved == {need.key: "provenance describes another package archive"}
    elsewhere = resolver(tmp_path, need, pages | provenance(BUILT_SHA512, "example/fork")).resolve()
    assert elsewhere.unresolved == {need.key: "provenance names another repository"}


def reviewed(**entry: Any) -> dict[str, Any]:
    return {"example==1.2.3": entry | {"reason": "reviewed"}}


def test_another_source_version_needs_a_checked_mapping(tmp_path: Path) -> None:
    need = npm_need()
    package = b'{"name":"example","version":"1.2.2","scripts":{"build":"tsc"}}'
    release = b"# publishes example\n  run: set-version $TAG\n"
    contents = {"package.json": package, "src/index.ts": b"", "release.yml": release,
                "versions.js": b"  example: '1.2.3',\n  other: '1.2.3',\n  example: '1.2.2',\n"}
    pages = npm_pages(gitHead=COMMIT) | widget(contents)

    def outcome(pages: Pages, **entry: Any) -> source.Manifest:
        return resolver(tmp_path, need, pages, npm=reviewed(**entry)).resolve()

    refused = {need.key: f"package.json at {COMMIT} is example 1.2.2, not 1.2.3"}
    minified = npm_pages(gitHead=COMMIT) | widget({"package.json": package, "lib/index.min.js": b""})
    assert outcome(minified, source_version="1.2.2").unresolved == refused
    assert outcome(pages, source_version="1.2.2").unresolved == refused
    assert outcome(pages, paths=["versions.js"]).unresolved == refused

    mapped = outcome(pages, version_source={"path": "versions.js", "line": "example: '1.2.3',"})
    assert mapped.unresolved == {}
    assert mapped.rows[need.key]["sources"][0]["paths"] == ["package.json", "src/index.ts", "versions.js"]
    for line, reason in (
        ("example: '1.2.2',", "versions.js does not map example to 1.2.3"),
        ("other: '1.2.3',", "versions.js does not map example to 1.2.3"),
        ("example: '1.2.4',", 'versions.js has no line "example: \'1.2.4\',"'),
    ):
        assert outcome(pages, version_source={"path": "versions.js", "line": line}).unresolved == {need.key: reason}

    workflow = {"path": "release.yml", "line": "run: set-version $TAG"}
    archive = pages[f"{GITHUB}example/widgets/tar.gz/{COMMIT}"]
    for tag, unresolved in (("v1.2.3", {}), ("v1.2.2", {need.key: "release.yml does not map example to 1.2.3"})):
        tagged = pages | {f"{GITHUB}example/widgets/tar.gz/refs/tags/{tag}": archive}
        assert outcome(tagged, tag=tag, version_source=workflow).unresolved == unresolved


def test_handwritten_script_outside_src_must_be_named(tmp_path: Path) -> None:
    need = npm_need()
    pages = npm_pages(gitHead=COMMIT) | widget({
        "package.json": b'{"name":"example","version":"1.2.3"}', "example.js": b"exports.x = 1;\n"})
    unnamed = resolver(tmp_path, need, pages).resolve()
    assert unnamed.unresolved == {need.key: f"no authored source under the repository root at {COMMIT}"}
    named = resolver(tmp_path, need, pages, npm=reviewed(handwritten=["example.js"])).resolve()
    assert named.rows[need.key]["sources"][0]["paths"] == ["example.js", "package.json"]
    absent = resolver(tmp_path, need, pages, npm=reviewed(handwritten=["other.js"])).resolve()
    assert absent.unresolved == {need.key: "missing other.js"}


@pytest.mark.parametrize(("change", "reason"), [
    ({}, None),
    ({"dist/index.js": b"new"}, "1.2.3 and 1.2.2 also differ in ['dist/index.js', 'package.json']"),
    ({"scripts": {"build": "other"}}, "1.2.3 and 1.2.2 differ in package.json ['scripts', 'version'], reviewed ['version']"),
    ({"main": "other.js"}, "1.2.3 and 1.2.2 differ in package.json ['main', 'version'], reviewed ['version']"),
])
def test_neighboring_npm_release_counts_only_when_its_build_is_identical(
    tmp_path: Path, change: dict[str, Any], reason: str | None,
) -> None:
    pages = widget(version="1.2.2")
    pages[f"{GITHUB}example/widgets/tar.gz/refs/tags/v1.2.2"] = next(iter(pages.values()))
    integrity = {}
    for version in ("1.2.3", "1.2.2"):
        package: dict[str, Any] = {"name": "example", "version": version, "main": "dist/index.js", "scripts": {"build": "tsc"}}
        code = b"same"
        if version == "1.2.3":
            code = change.get("dist/index.js", code)
            package |= {name: value for name, value in change.items() if name in package}
        data = tar({"package.json": json.dumps(package).encode(), "dist/index.js": code}, "package/")
        url = f"https://registry.npmjs.org/example/-/example-{version}.tgz"
        integrity[version] = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
        pages[url] = data
        pages[f"https://registry.npmjs.org/example/{version}"] = json.dumps({
            "name": "example", "version": version, "repository": "https://github.com/example/widgets",
            "dist": {"integrity": integrity[version], "tarball": url}}).encode()
    need = dataclasses.replace(npm_need(), pin={"integrity": integrity["1.2.3"]})
    unproven = resolver(tmp_path, need, pages, npm=reviewed(tag="v1.2.2")).resolve()
    assert unproven.unresolved == {need.key: f"package.json at {COMMIT} is example 1.2.2, not 1.2.3"}
    same = {"version": "1.2.2", "package_fields": ["version"]}
    result = resolver(tmp_path, need, pages, npm=reviewed(tag="v1.2.2", same_build=same)).resolve()
    assert result.unresolved == ({need.key: reason} if reason else {})
    if reason is None:
        assert len(result.rows[need.key]["sources"]) == 3


def test_reviewed_entries_name_a_version_and_a_reason(tmp_path: Path) -> None:
    overrides = source.load_overrides(ROOT)
    assert set(overrides) == {"bases", "binaries", "npm", "pip-patches", "recipes"} and all(overrides.values())
    need = npm_need()
    for entry, reason in (({"example==1.2.3": {"tag": "v1.2.3"}}, "npm entry example==1.2.3 has no reason"),
                          ({"example": {"reason": "reviewed"}}, "npm entry example names no version")):
        with pytest.raises(source.SourceError, match=reason):
            resolver(tmp_path, need, {}, npm=entry)


@pytest.mark.parametrize(("version", "pip", "present", "reason"), [
    ("70.3.0", "26.2.2", True, None),
    ("70.3.1", "26.2.2", True, "the reviewed patch is for setuptools==70.3.0 in pip==26.2.2, not setuptools==70.3.1"),
    ("70.3.0", "26.3", True, "the reviewed patch is for setuptools==70.3.0 in pip==26.2.2, not setuptools==70.3.0 in pip==26.3"),
    ("70.3.0", "26.2.2", False, "missing tools/vendoring/patches/pkg_resources.patch"),
])
def test_renamed_pip_patch_applies_to_the_reviewed_versions_only(
    tmp_path: Path, version: str, pip: str, present: bool, reason: str | None,
) -> None:
    need = source.Need("pip vendor", "setuptools", version, ("linux/amd64",), {"pip": pip})
    patch = "tools/vendoring/patches/pkg_resources.patch"
    tree = tar({"pyproject.toml": b"", **({patch: b"--- a\n"} if present else {})}, commit=COMMIT)
    pages = pypi_pages("setuptools", version, SDIST) | {
        f"{GITHUB}pypa/pip/tar.gz/{name}": tree for name in (COMMIT, f"refs/tags/{pip}")}
    entry = {"setuptools==70.3.0 in pip==26.2.2": {"patch": patch, "reason": "reviewed"}}
    result = resolver(tmp_path, need, pages, **{"pip-patches": entry}).resolve()
    if reason is None:
        assert result.unresolved == {} and result.rows[need.key]["sources"][1]["paths"] == [patch]
    else:
        assert result.rows == {} and reason in result.unresolved[need.key]


def test_both_compiler_builtins_origins_need_their_own_release(tmp_path: Path) -> None:
    owners = {COMMIT: ("1.0.0", "alpha==1"), OTHER: ("1.0.1", "beta==1")}
    needs = {}
    pages: Pages = {}
    for commit, (version, owner) in owners.items():
        pin = {"repository": "rust-lang/rust", "commit": commit}
        for name, number in ((source.RUST_STD, version), ("compiler_builtins", "0.1.0")):
            need = source.Need("native", name, number, ("linux/amd64",), pin, (owner,))
            needs[need.key] = need
        pages[f"https://static.rust-lang.org/dist/rustc-{version}-src.tar.xz"] = tar({
            "git-commit-hash": commit.encode(), "x.py": b"", "library/Cargo.lock": b"",
            "library/std/Cargo.toml": b"", "library/std/src/lib.rs": b"", "src/bootstrap/Cargo.toml": b"",
            f"{source.BUILTINS}/Cargo.toml": b'[package]\nname = "compiler_builtins"\nversion = "0.1.0"\n',
            f"{source.BUILTINS}/src/lib.rs": b"",
            "src/llvm-project/compiler-rt/lib/builtins/CMakeLists.txt": b"",
        }, f"rustc-{version}-src/")
    assert len(needs) == 4
    base = resolver(tmp_path, next(iter(needs.values())), pages)
    result = source.Resolver(base.root, needs, base.work, base.fetch).resolve()
    assert result.unresolved == {} and len(result.artifacts) == 2

    first, second = (f"https://static.rust-lang.org/dist/rustc-1.0.{patch}-src.tar.xz" for patch in (0, 1))
    pages[second] = pages[first]
    result = source.Resolver(base.root, needs, base.work, base.fetch).resolve()
    assert sorted(result.unresolved) == sorted(key for key in needs if OTHER[:12] in key)
    assert all("built from commit" in reason for reason in result.unresolved.values())


def git(root: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    identity = ["-c", "user.name=Example", "-c", "user.email=example@example.test", "-c", "commit.gpgsign=false"]
    return subprocess.run(["git", "-C", str(root), *identity, *args], check=True, capture_output=True,
                          text=True, env=env, timeout=60).stdout.strip()


def archive_of(root: Path, commit: str) -> bytes:
    return subprocess.run(["git", "-C", str(root), "archive", "--format=tar.gz", f"--prefix=portsnplugs-{commit}/",
                           commit], check=True, capture_output=True, timeout=60).stdout


@dataclasses.dataclass
class Candidate:
    root: Path
    commit: str
    parent: str
    tag_object: str
    tree: str
    pages: Pages

    def release(self, run: Path) -> dict[str, Any]:
        run.mkdir()
        return source.release(self.root, "v1.2.3", run, fetcher(self.pages))


def make_candidate(root: Path, monkeypatch: pytest.MonkeyPatch, omit: str = "") -> Candidate:
    need = npm_need()
    monkeypatch.setattr(source, "required", lambda _: {need.key: need})
    pages = npm_pages(gitHead=COMMIT) | widget()
    for recipe in source.PROJECT_RECIPES:
        (root / recipe).parent.mkdir(parents=True, exist_ok=True)
        (root / recipe).write_text(f"synthetic {recipe}\n")
    (root / source.OVERRIDES).write_text(json.dumps(
        {"bases": {}, "binaries": {}, "npm": {}, "pip-patches": {}, "recipes": {}}))
    (root / "run.sh").write_text("#!/bin/sh\n")
    (root / "run.sh").chmod(0o755)
    work = root.parent / f"{root.name}-work"
    work.mkdir()
    source.write_manifest(source.Resolver(root, {need.key: need}, work, fetcher(pages)).resolve(),
                          root / source.LICENSES)
    if omit:
        (root / omit).unlink()
    git(root, "init", "-q", "-b", "master")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first")
    parent = git(root, "rev-parse", "HEAD")
    git(root, "commit", "-q", "--allow-empty", "-m", "second")
    git(root, "tag", "-a", "v1.2.3", "-m", "v1.2.3")
    commit = git(root, "rev-parse", "HEAD")
    for revision in (commit, parent):
        pages[f"{GITHUB}{source.REPOSITORY}/tar.gz/{revision}"] = archive_of(root, revision)
    return Candidate(root, commit, parent, git(root, "rev-parse", "refs/tags/v1.2.3"),
                     git(root, "rev-parse", "HEAD^{tree}"), pages)


def test_release_accepts_the_candidate_and_refuses_the_same_files_at_its_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root, monkeypatch)
    tracked = source.tracked_files(root, candidate.commit)
    assert tracked == source.tracked_files(root, candidate.parent) and tracked["run.sh"][0] == "100755"

    project = f"{GITHUB}{source.REPOSITORY}/tar.gz/"
    good = candidate.pages[project + candidate.commit]
    candidate.pages[project + candidate.commit] = candidate.pages[project + candidate.parent]
    with pytest.raises(source.SourceError, match=f"archive revision {candidate.parent}, expected {candidate.commit}"):
        candidate.release(tmp_path / "wrong-commit")
    candidate.pages[project + candidate.commit] = good

    readiness = candidate.release(tmp_path / "pass")
    assert json.loads((tmp_path / "pass/source-readiness.json").read_text()) == readiness
    assert (readiness["tag_object"], readiness["commit"], readiness["tree"]) == (
        candidate.tag_object, candidate.commit, candidate.tree)
    assert (readiness["expected"], readiness["verified"], readiness["artifacts"], readiness["result"]) == (1, 1, 1, "pass")
    assert readiness["project"]["files"] == len(tracked)
    assert readiness["negative_control"]["refused"] == (
        f"archive revision {candidate.parent}, expected {candidate.commit}")

    del candidate.pages[project + candidate.parent]
    with pytest.raises(source.Incomplete, match="cannot read the project archive"):
        candidate.release(tmp_path / "no-parent")
    assert not (tmp_path / "no-parent/source-readiness.json").exists()


def test_release_refuses_a_candidate_without_a_build_recipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root, monkeypatch, omit="deploy/debian/install.py")
    archive = tmp_path / "archive"
    archive.write_bytes(candidate.pages[f"{GITHUB}{source.REPOSITORY}/tar.gz/{candidate.commit}"])
    assert source.read_archive(archive, git=True).files == source.tracked_files(root, candidate.commit)
    with pytest.raises(source.SourceError, match="the candidate has no build recipe deploy/debian/install.py"):
        candidate.release(tmp_path / "run")


def test_release_refuses_changed_and_unresolved_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "candidate"
    root.mkdir()
    candidate = make_candidate(root, monkeypatch)
    url = f"{GITHUB}example/widgets/tar.gz/{COMMIT}"
    good = candidate.pages[url]
    package = b'{"name": "example", "version": "1.2.3", "scripts": {"build": "tsc"}}'
    candidate.pages |= widget({"package.json": package, "src/index.ts": b"export const x = 2;\n"})
    with pytest.raises(source.SourceError, match=r"npm example==1\.2\.3: public source differs"):
        candidate.release(tmp_path / "changed")
    del candidate.pages[url]
    with pytest.raises(source.SourceError, match=r"1 unresolved source identities\n  npm example==1\.2\.3: "):
        candidate.release(tmp_path / "gone")
    candidate.pages[url] = good
    candidate.release(tmp_path / "restored")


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
(work / source.READINESS).write_text("{}")
source.download(sys.argv[1], work / "file", dataclasses.replace(
    source.PUBLIC, hosts=frozenset({"127.0.0.1"}), schemes=("http",)))
"""
READING = """
import signal, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from scripts import check_published_source as source
work = Path(sys.argv[3])
(work / source.READINESS).write_text("{}")
stream = open(sys.argv[1], "wb")
def held(data):
    stream.write(b"x")
    stream.flush()
    signal.pause()
source.blob_id = held
with ThreadPoolExecutor() as pool:
    pool.submit(source.read_archive, Path(sys.argv[2]), git=True).result()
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
            source.supervise(worker, tmp_path / "run", [source.READINESS], wait)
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
        source.supervise(worker, tmp_path / "run", [source.READINESS], wait)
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


def test_release_command_runs_under_the_supervisor(tmp_path: Path) -> None:
    run = tmp_path / "run"
    result = subprocess.run([sys.executable, "-m", "scripts.check_published_source", "release",
                             "--tag", "v9999.0.0", "--run", str(run)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 2 and "incomplete: Incomplete: git rev-parse" in result.stderr
    assert list(run.iterdir()) == []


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


FAKE_TOOL = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_ROOT/calls"
case "$(basename "$0") $*" in
    *"--format"*) cat "$FAKE_ROOT/config" ;;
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
        return source.record(self.root, self.readiness, self.check, approved, digest or self.digest)

    def documents(self) -> dict[str, bytes]:
        return {str(path.relative_to(self.root)): path.read_bytes()
                for path in (self.root / "docs").rglob("*") if path.is_file()}


@pytest.fixture
def publication(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Publication:
    root, check, fake = (tmp_path / name for name in ("checkout", "check", "fake"))
    for folder in (root, check, fake / "bin"):
        folder.mkdir(parents=True)
    candidate = make_candidate(root, monkeypatch)
    candidate.release(tmp_path / "release")
    (root / "docs").mkdir()
    shutil.copyfile(ROOT / source.INDEX, root / source.INDEX)
    identity = {"tag": "v1.2.3", "tag_object": candidate.tag_object, "commit": candidate.commit, "tree": candidate.tree}
    manifest = b'{"mediaType": "application/vnd.oci.image.manifest.v1+json"}'
    (fake / "manifest").write_bytes(manifest)
    (fake / "config").write_text(json.dumps({"os": "linux", "architecture": "amd64", "config": {
        "Labels": {"org.opencontainers.image.revision": candidate.commit}}}))
    (fake / "gh-exit").write_text("0")
    for tool in ("docker", "gh"):
        (fake / "bin" / tool).write_text(FAKE_TOOL)
        (fake / "bin" / tool).chmod(0o755)
    monkeypatch.setenv("FAKE_ROOT", str(fake))
    monkeypatch.setenv("PATH", f"{fake / 'bin'}:{os.environ['PATH']}")
    readiness = tmp_path / "release" / source.READINESS
    return Publication(root, readiness, check, fake, "sha256:" + hashlib.sha256(manifest).hexdigest(), identity)


def test_record_writes_one_linked_row_and_is_repeatable(publication: Publication) -> None:
    approved = publication.receipt()
    commit = publication.identity["commit"]
    before = (publication.root / source.INDEX).read_text()
    assert publication.record(approved)
    after = (publication.root / source.INDEX).read_text()
    added, = [line for line in after.splitlines() if line not in before.splitlines()]
    cells = [cell.strip() for cell in added.strip("|").split("|")]
    assert cells[:3] == [f"`ghcr.io/simonliu99/portsnplugs@{publication.digest}`", "`v1.2.3`", "`linux/amd64`"]
    links = re.findall(r"\]\(([^)]+)\)", added)
    project = "https://github.com/simonliu99/portsnplugs"
    assert links == [
        f"{project}/tree/{commit}", f"{GITHUB}simonliu99/portsnplugs/tar.gz/{commit}",
        f"{project}/blob/{commit}/deploy/licenses/release-sources.json",
        f"{project}/blob/{commit}/deploy/licenses/release-sources-debian.json", "release-sources/v1.2.3.json",
    ]
    document = json.loads((publication.root / "docs/release-sources/v1.2.3.json").read_text())
    assert document["image"].endswith(publication.digest)
    assert document["release_check_receipt_sha256"] == approved
    assert document["source_readiness"] == json.loads(publication.readiness.read_text())
    calls = (publication.fake / "calls").read_text().splitlines()
    attested, = [call for call in calls if call.startswith("gh attestation verify")]
    assert f"--source-digest {commit} --source-ref refs/tags/v1.2.3" in attested

    documents = publication.documents()
    assert not publication.record(approved)
    assert publication.documents() == documents


@pytest.mark.parametrize("field", ["tag", "tag_object", "commit", "tree"])
def test_record_refuses_a_release_check_for_another_candidate(publication: Publication, field: str) -> None:
    documents = publication.documents()
    other = "v1.2.4" if field == "tag" else "f" * 40
    approved = publication.receipt(**{field: other})
    with pytest.raises(source.SourceError, match=f"source readiness {field} .* differs from the release check's"):
        publication.record(approved)
    assert publication.documents() == documents


CHANGED_READINESS: list[tuple[dict[str, Any], str]] = [
    ({"project": None, "manifests": None, "artifacts": None, "negative_control": {"refused": "archive revision"}},
     "negative_control has no archive digest|project has no archive digest"),
    ({"manifests": None}, "manifests differs"),
    ({"manifests": {str(source.MANIFEST): "0" * 64, str(source.DEBIAN_MANIFEST): "0" * 64}}, "manifests differs"),
    ({"artifacts": 7}, "artifacts differs"),
    ({"expected": 7, "verified": 7}, "expected differs"),
    ({"host": "private.example.test"}, "host differs"),
    ({"project": {"host": "private.example.test"}}, "project differs"),
    ({"project": {"url": "https://example.test/source"}}, "project differs"),
    ({"negative_control": {"url": "https://example.test/source"}}, "negative_control differs"),
    ({"negative_control": {"refused": "yes"}}, "negative_control differs"),
]


def test_record_refuses_readiness_that_release_did_not_write(publication: Publication) -> None:
    documents = publication.documents()
    approved = publication.receipt()
    written = publication.readiness.read_text()
    for change, field in CHANGED_READINESS:
        readiness = json.loads(written)
        for name, value in change.items():
            if value is None:
                del readiness[name]
            elif isinstance(value, dict) and field.endswith("differs"):
                readiness[name] |= value
            else:
                readiness[name] = value
        publication.readiness.write_text(json.dumps(readiness))
        with pytest.raises(source.SourceError, match=f"source readiness (?:{field})"):
            publication.record(approved)
        assert publication.documents() == documents
    publication.readiness.write_text(written)
    assert publication.record(approved)


def test_record_refuses_an_unpublished_unattested_or_mislabeled_image(publication: Publication) -> None:
    documents = publication.documents()
    approved = publication.receipt()
    with pytest.raises(source.SourceError, match="the registry returned another manifest"):
        publication.record(approved, DIGEST)
    (publication.fake / "gh-exit").write_text("1")
    with pytest.raises(source.SourceError, match="gh attestation"):
        publication.record(approved)
    (publication.fake / "gh-exit").write_text("0")
    config = publication.fake / "config"
    commit = publication.identity["commit"]
    config.write_text(config.read_text().replace(commit, OTHER))
    with pytest.raises(source.SourceError, match=f"image revision {OTHER}, expected {commit}"):
        publication.record(approved)
    assert publication.documents() == documents


def test_record_refuses_unconfirmed_receipts_and_conflicting_rows(publication: Publication) -> None:
    approved = publication.receipt()
    with pytest.raises(source.SourceError, match="another digest"):
        publication.record("0" * 64)
    confirmation = publication.check / "confirm.txt"
    text = confirmation.read_text()
    confirmation.write_text(text.splitlines(keepends=True)[0])
    with pytest.raises(source.SourceError, match="needs both confirmations"):
        publication.record(approved)
    confirmation.write_text(text)
    assert publication.record(approved)
    documents = publication.documents()
    (publication.fake / "manifest").write_bytes(b"{}")
    with pytest.raises(source.SourceError, match="already has another row"):
        publication.record(approved, "sha256:" + hashlib.sha256(b"{}").hexdigest())
    assert publication.documents() == documents


LOOKUP_TOOL = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$FAKE_ROOT/calls"
case "$(basename "$0") $*" in
    "docker "*"--raw"*":latest") printf latest ;;
    "docker "*"--format"*"@$STAGED") printf '%s\\n' "$LABEL" ;;
    "docker "*"--format"*"@$LATEST" | "docker "*"--format"*":latest") printf '%s\\n' "$SIGNED" ;;
    "gh attestation verify "*"--source-digest $SIGNED "*) ;;
    "gh attestation verify "*"--source-digest "*) exit 1 ;;
    "gh attestation verify "*) ;;
    *) exit 1 ;;
esac
"""


def test_lookup_instructions_follow_one_digest(tmp_path: Path) -> None:
    resolve_tag, find_source = re.findall(r"```sh\n(.*?)```", (ROOT / source.INDEX).read_text(), re.S)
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

    links = [f"https://github.com/simonliu99/portsnplugs/tree/{COMMIT}", f"{GITHUB}simonliu99/portsnplugs/tar.gz/{COMMIT}"]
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


def test_index_is_linked_and_replaces_the_tracker_link() -> None:
    index = (ROOT / source.INDEX).read_text()
    header, = [line for line in index.splitlines() if line.startswith("| Image")]
    assert header.count("|") == source.index_row(DIGEST, "v1.2.3", COMMIT).count("|")
    assert "org.opencontainers.image.revision" in index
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
