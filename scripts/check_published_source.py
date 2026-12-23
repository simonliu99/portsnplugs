"""Resolve, verify and record the public source of everything a published image ships."""

import argparse
import base64
import bz2
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import tomllib
import zlib
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email import message_from_bytes
from pathlib import Path, PurePosixPath
from typing import IO, Any
from urllib.parse import quote, urlsplit

from scripts import release_check
from scripts.check_dependency_advisories import package_name, python_pins

ROOT = Path(__file__).resolve().parents[1]
LICENSES = Path("deploy/licenses")
MANIFEST = LICENSES / "release-sources.json"
DEBIAN_MANIFEST = LICENSES / "release-sources-debian.json"
OVERRIDES = LICENSES / "source-overrides.json"
AUDIT = Path("docs/DEPENDENCY-LICENSES.md")
INDEX = Path("docs/RELEASE-SOURCE.md")
RECORDS = Path("docs/release-sources")
SCHEMA = 1
REPOSITORY = "simonliu99/portsnplugs"
PROJECT = f"https://github.com/{REPOSITORY}"
IMAGE = f"ghcr.io/{REPOSITORY}"
PLATFORM = "linux/amd64"
WORKFLOW = f"{REPOSITORY}/.github/workflows/release-image.yml"
PROJECT_RECIPES = (
    ".github/workflows/release-image.yml", "LICENSE", "deploy/Dockerfile", "deploy/compose.yaml",
    "deploy/debian/install.py", "deploy/debian/packages", "deploy/debian/snapshot.sources",
    "deploy/image-inputs.json", "deploy/licenses/NATIVE.md", str(OVERRIDES), str(MANIFEST),
    str(DEBIAN_MANIFEST), "hub/requirements.lock", "web/package-lock.json", "web/package.json",
    "web/vite.config.ts",
)
CPYTHON_COMPONENTS = {
    "Hacl_Hash_SHA3": ("HACL*", "Modules/_hacl/Hacl_Hash_SHA3.c"),
    "XML_ParserCreate": ("Expat", "Modules/expat/xmlparse.c"),
    "blake2b": ("BLAKE2", "Modules/_blake2/blake2b_impl.c"),
    "mimalloc": ("mimalloc", "Objects/mimalloc/alloc.c"),
    "mpdecimal": ("mpdecimal", "Modules/_decimal/libmpdec/mpdecimal.c"),
}
RUST_STD = "Rust standard library"
BUILTINS = "library/compiler-builtins/compiler-builtins"
PATCHES = "tools/vendoring/patches/"
VENDOR_LIST = "src/pip/_vendor/vendor.txt"

DOWNLOAD_LIMIT = 400_000_000
EXPANDED_LIMIT = 6_000_000_000
TEXT_LIMIT = 1_000_000
DOWNLOAD_SECONDS = 900
RUN_SECONDS = 5400
WORKERS = 6
TEXTS = {
    "Cargo.lock", "Cargo.toml", "Dockerfile", "PKG-INFO", "ReactVersions.js", "VERSION.dat", "configure.ac",
    "git-commit-hash", "package.json", "pnpm-lock.yaml", "release.yml", "rules", "rules.patch", "series", "vendor.txt",
}
READINESS = "source-readiness.json"
COMPRESSED: tuple[tuple[bytes, Any], ...] = (
    (b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\0", lzma.open),
)
BINARIES = {".a", ".dll", ".dylib", ".exe", ".jar", ".lib", ".pyd", ".so", ".wasm"}
NOT_SOURCE = {
    "__tests__", "bench", "build", "demo", "dist", "doc", "docs", "example", "examples", "node_modules",
    "test", "testing", "tests",
}
NOT_WEB_SOURCE = {*NOT_SOURCE, "bin", "scripts"}
TYPESCRIPT = re.compile(r"(?<!\.d)\.(?:cts|mts|ts|tsx)$")
SCRIPT_OR_STYLE = re.compile(r"(?<!\.min)\.(?:cjs|css|js|jsx|mjs)$")
WEB_TOOLING = re.compile(r"(?:^\.|\.(?:config|test|spec|page|stories)\.)")
NATIVE_VERSIONS = {
    "libffi/libffi": ("configure.ac", "AC_INIT([libffi],[{}.{}.{}],[http://github.com/libffi/libffi/issues])\n"),
    "openssl/openssl": ("VERSION.dat", "MAJOR={}\nMINOR={}\nPATCH={}\nPRE_RELEASE_TAG=\nBUILD_METADATA=\n"),
    "yaml/libyaml": ("configure.ac", "m4_define([YAML_MAJOR], {})\nm4_define([YAML_MINOR], {})\n"
                     "m4_define([YAML_PATCH], {})\n"),
}
RECIPE_LINES = {
    "OpenSSL": 'export OPENSSL_VERSION="openssl-{}"',
    "libffi": "curl -L -O https://github.com/libffi/libffi/archive/v{}.tar.gz && \\",
}
REACT_VERSIONS = "ReactVersions.js"
VITE_LOCK = "pnpm-lock.yaml"
LUCIDE_RELEASE = ".github/workflows/release.yml"
LUCIDE_VERSION_OUTPUT = """\
- name: Get the version
  id: get_version
  run: |
    echo $VERSION_REF
    echo "VERSION=${VERSION_REF/refs\\/tags\\/\\v}" >> $GITHUB_OUTPUT
  env:
    VERSION_REF: ${{ inputs.version || github.event.inputs.version || github.ref }}"""
LUCIDE_PUBLISH_STEPS = """\
- name: Set new version
  run: pnpm --filter ${{ matrix.package }} version --new-version ${{ needs.pre-release.outputs.VERSION }} --no-git-tag-version

- name: Build
  run: pnpm --filter ${{ matrix.package }} build

- name: Test
  run: pnpm --filter ${{ matrix.package }} test

- name: Publish
  run: pnpm --filter ${{ matrix.package }} publish --no-git-checks --ignore-scripts"""
C_RECIPES = ("configure.ac", "Configure", "CMakeLists.txt", "Makefile")
OID = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
GITHUB = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:[@/#].*)?$")


class SourceError(Exception):
    pass


class Incomplete(Exception):
    pass


def require(condition: object, message: str) -> None:
    if not condition:
        raise SourceError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Transport:
    hosts: frozenset[str]
    schemes: tuple[str, ...] = ("https",)
    curl: tuple[str, ...] = ("curl", "-q")
    env: Mapping[str, str] = field(default_factory=lambda: {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


PUBLIC = Transport(frozenset({
    "codeload.github.com", "files.pythonhosted.org", "pypi.org", "registry.npmjs.org",
    "snapshot.debian.org", "static.crates.io", "static.rust-lang.org", "www.python.org",
}))


def download(url: str, into: Path, transport: Transport = PUBLIC,
             seconds: float = DOWNLOAD_SECONDS, limit: int = DOWNLOAD_LIMIT) -> None:
    origin = url
    for _ in range(4):
        parts = urlsplit(url)
        require(parts.scheme in transport.schemes and parts.hostname in transport.hosts
                and parts.username is None and parts.password is None, f"{origin}: refused location {url}")
        result = subprocess.run(
            [*transport.curl, "--silent", "--show-error", "--globoff",
             "--proto", "=" + ",".join(transport.schemes), "--user-agent", "source-check",
             "--connect-timeout", "20", "--max-time", str(int(seconds)), "--retry", "2",
             "--max-filesize", str(limit), "--output", str(into),
             "--write-out", "%{http_code} %{redirect_url}", url],
            capture_output=True, text=True, env=dict(transport.env), stdin=subprocess.DEVNULL,
        )
        if result.returncode:
            raise Incomplete(f"{origin}: {result.stderr.strip() or f'curl exit {result.returncode}'}")
        status, _, target = result.stdout.partition(" ")
        if status in ("301", "302", "303", "307", "308") and target:
            url = target
            continue
        require(status not in ("404", "410"), f"{origin}: not available (HTTP {status})")
        if status != "200" or not into.is_file():
            raise Incomplete(f"{origin}: HTTP {status}")
        if into.stat().st_size > limit:
            raise Incomplete(f"{origin}: larger than {limit} bytes")
        return
    raise SourceError(f"{origin}: too many redirects")


@dataclass(frozen=True)
class Archive:
    sha256: str
    size: int
    commit: str | None
    files: dict[str, tuple[str, str]]
    texts: dict[str, bytes]

    def text(self, path: str) -> str:
        require(path in self.files, f"missing {path}")
        require(path in self.texts, f"unreadable {path}")
        return self.texts[path].decode("utf-8", "replace")

    def has(self, *paths: str) -> list[str]:
        for path in paths:
            require(path in self.files, f"missing {path}")
        return list(paths)

    @property
    def content(self) -> str:
        lines = (f"{mode} {oid} {path}\0" for path, (mode, oid) in sorted(self.files.items()))
        return sha256("".join(lines).encode())


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


class Expanded(io.RawIOBase):
    def __init__(self, path: Path) -> None:
        with path.open("rb") as stream:
            magic = stream.read(6)
        reader = next((opened for prefix, opened in COMPRESSED if magic.startswith(prefix)), open)
        self.stream: IO[bytes] = reader(path, "rb")
        self.name = path.name
        self.remaining = EXPANDED_LIMIT

    def read(self, size: int = -1) -> bytes:
        block = self.stream.read(self.remaining + 1 if size < 0 else min(size, self.remaining + 1))
        self.remaining -= len(block)
        if self.remaining < 0:
            raise Incomplete(f"{self.name}: expands past {EXPANDED_LIMIT} bytes")
        return block

    def close(self) -> None:
        self.stream.close()
        super().close()


def read_archive(path: Path, *, strip: bool = True, git: bool = False,
                 texts: Iterable[str] = ()) -> Archive:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    wanted = {*TEXTS, *texts}
    files: dict[str, tuple[str, str]] = {}
    kept: dict[str, bytes] = {}
    tops = set()
    try:
        with Expanded(path) as expanded, tarfile.open(fileobj=expanded, mode="r|") as archive:
            commit = (archive.pax_headers or {}).get("comment")
            for member in archive:
                name = PurePosixPath(member.name)
                require(not name.is_absolute() and ".." not in name.parts, f"unsafe path {member.name}")
                parts = name.parts
                if strip and parts:
                    tops.add(parts[0])
                    parts = parts[1:]
                if not parts or member.isdir():
                    continue
                relative = "/".join(parts)
                require(not git or relative not in files, f"duplicate path {relative}")
                mode = ("120000" if member.issym() else "100755" if member.mode & 0o111 else "100644")
                oid = ""
                if member.isfile() and (git or (parts[-1] in wanted and member.size <= TEXT_LIMIT)):
                    handle = archive.extractfile(member)
                    data = handle.read() if handle is not None else b""
                    if git:
                        oid = blob_id(data)
                    if parts[-1] in wanted and member.size <= TEXT_LIMIT:
                        kept[relative] = data
                elif member.issym():
                    oid = blob_id(member.linkname.encode())
                files[relative] = (mode, oid)
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError) as error:
        raise SourceError(f"unreadable archive: {error}") from error
    require(files, "empty archive")
    require(not strip or len(tops) == 1, f"expected one top-level folder, got {sorted(tops)[:3]}")
    return Archive(digest.hexdigest(), path.stat().st_size, commit, files, kept)


@dataclass(frozen=True)
class Need:
    kind: str
    name: str
    version: str
    platforms: tuple[str, ...]
    pin: dict[str, str] = field(default_factory=dict)
    owners: tuple[str, ...] = ()
    parts: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        separator = "=" if self.kind == "Debian" else "=="
        origin = f" at {self.pin['repository']}@{self.pin['commit'][:12]}" if self.kind == "native" and (
            "commit" in self.pin) else ""
        return f"{self.kind} {self.name}{separator}{self.version}{origin}"


type Row = dict[str, Any]


@dataclass
class Manifest:
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)
    rows: dict[str, Row] = field(default_factory=dict)
    unresolved: dict[str, str] = field(default_factory=dict)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_overrides(root: Path) -> Any:
    overrides = load_json(root / OVERRIDES)
    for section, entries in overrides.items():
        for key, entry in entries.items():
            require("==" in key or DIGEST.fullmatch(key), f"{section} entry {key} names no version")
            require(str(entry.get("reason", "")).strip(), f"{section} entry {key} has no reason")
    return overrides


def github_locator(url: str) -> dict[str, str]:
    match = re.fullmatch(r"https://github\.com/([^/]+/[^/]+)/tree/([0-9a-f]{40})", url)
    if match is None:
        raise SourceError(f"unsupported source evidence {url!r}")
    return {"repository": match[1], "commit": match[2]}


def required(root: Path) -> dict[str, Need]:
    platforms: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    pins: dict[tuple[str, str, str], dict[str, str]] = {}

    def add(kind: str, name: str, version: str, platform: str, pin: dict[str, str]) -> None:
        identity = (kind, name, version)
        require(pins.setdefault(identity, pin) == pin, f"{kind} {name} {version}: platforms pin different sources")
        platforms[identity].add(platform)

    base, = re.findall(r"^FROM python:\S+@(sha256:[0-9a-f]{64}) AS runtime$",
                       (root / "deploy/Dockerfile").read_text(), re.M)
    for arch in ("amd64", "arm64"):
        platform = f"linux/{arch}"
        inventory = load_json(root / LICENSES / f"base-image-{arch}.json")["platforms"][platform]
        for notices in (inventory["debian"], *inventory["layer_only"]):
            for row in notices["packages"]:
                add("Debian", row["package"][3], row["package"][4], platform, {})
        cpython = inventory["cpython"]
        add("CPython", "CPython", cpython["version"], platform, {"base": base})
        for binary in cpython["binaries"].values():
            require(binary["marker"] in CPYTHON_COMPONENTS, f"unknown CPython component {binary['marker']}")
            add("CPython", CPYTHON_COMPONENTS[binary["marker"]][0], cpython["version"], platform, {})
        pip = inventory["pip"]
        add("pip", "pip", pip["version"], platform, {"vendor-list": pip["vendor_manifest"]["sha256"]})
        for name, version in pip["vendors"].items():
            add("pip vendor", name, version, platform, {"pip": pip["version"]})

    lock = load_json(root / "web/package-lock.json")["packages"]
    needs = []
    native: dict[tuple[str, str, str], tuple[dict[str, str], set[str], set[str]]] = {}
    for line in (root / AUDIT).read_text().splitlines():
        cells = [cell.strip() for cell in line.split("|")][1:]
        if cells[:1] == ["PyPI"]:
            add("PyPI", cells[1], cells[2], cells[3], {})
        elif cells[:1] == ["native"]:
            owner, _, locator = cells[4].partition(" · ")
            crate = re.fullmatch(r"Cargo\.lock SHA-256 ([0-9a-f]{64})", locator)
            pin = {"sha256": crate[1]} if crate else github_locator(locator)
            entry = native.setdefault((cells[1], cells[2], locator), (pin, set(), set()))
            entry[1].add(cells[3])
            entry[2].add(owner)
        elif cells[:1] == ["npm"]:
            match = re.fullmatch(r"(node_modules/\S+) \((.+)\), (sha512-\S+)", cells[4])
            if match is None:
                raise SourceError(f"npm {cells[1]}: unsupported audit evidence")
            require(lock[match[1]]["version"] == cells[2] and lock[match[1]]["integrity"] == match[3],
                    f"npm {cells[1]}=={cells[2]}: audit differs from web/package-lock.json")
            helpers = tuple(kind for kind in match[2].split(", ") if kind not in ("modules", "styles", "assets"))
            needs.append(Need("npm", cells[1], cells[2], (cells[3],), {"integrity": match[3]}, parts=helpers))
        elif cells[:1] == ["vendored"]:
            locator = cells[4].rpartition(" · ")[2]
            pin = {"path": locator} if locator.startswith("web/") else github_locator(locator)
            needs.append(Need("vendored", cells[1], cells[2], (cells[3],), pin))
    needs.extend(Need(*identity, tuple(sorted(names)), pins[identity]) for identity, names in platforms.items())
    needs.extend(Need("native", name, version, tuple(sorted(names)), pin, tuple(sorted(owners)))
                 for (name, version, _), (pin, names, owners) in native.items())

    locked = {(package_name("PyPI", name), version)
              for name, version in python_pins(root / "hub/requirements.lock", hashed=True)}
    audited = {(package_name("PyPI", need.name), need.version) for need in needs if need.kind == "PyPI"}
    if difference := sorted(locked ^ audited):
        raise SourceError(f"PyPI {'=='.join(difference[0])}: lock and dependency audit differ")
    result = {need.key: need for need in needs}
    require(len(result) == len(needs), "duplicate shipped identities")
    return dict(sorted(result.items()))


def load_manifest(root: Path) -> Manifest:
    manifest = Manifest()
    for path in (MANIFEST, DEBIAN_MANIFEST):
        document = load_json(root / path)
        require(document.get("schema") == SCHEMA, f"{path}: unsupported schema")
        for target, name in ((manifest.artifacts, "artifacts"), (manifest.rows, "rows"),
                             (manifest.unresolved, "unresolved")):
            section = document[name]
            require(not target.keys() & section.keys(), f"{path}: repeated {name}")
            target.update(section)
    return manifest


def render_manifest(manifest: Manifest, debian: bool) -> str:
    rows = {key: row for key, row in manifest.rows.items() if key.startswith("Debian ") == debian}
    used = {source["url"] for row in rows.values() for source in row["sources"]}
    unresolved = {key: reason for key, reason in manifest.unresolved.items() if key.startswith("Debian ") == debian}
    sections: dict[str, Mapping[str, Any]] = {
        "artifacts": {url: item for url, item in manifest.artifacts.items() if url in used},
        "rows": rows, "unresolved": unresolved,
    }
    parts = []
    for name, section in sections.items():
        lines = ",\n".join(f"  {json.dumps(key)}: {json.dumps(value, sort_keys=True, ensure_ascii=False)}"
                           for key, value in sorted(section.items()))
        parts.append(f' "{name}": {{\n{lines}\n }}' if lines else f' "{name}": {{}}')
    return f'{{\n "schema": {SCHEMA},\n' + ",\n".join(parts) + "\n}\n"


def write_manifest(manifest: Manifest, run: Path) -> None:
    for path in (MANIFEST, DEBIAN_MANIFEST):
        (run / path.name).write_text(render_manifest(manifest, path == DEBIAN_MANIFEST))


def check_accounted(needs: dict[str, Need], manifest: Manifest) -> None:
    if missing := sorted(needs.keys() - manifest.rows.keys() - manifest.unresolved.keys()):
        raise SourceError(f"no source row for {missing[0]} ({len(missing)} missing)")
    if stale := sorted((manifest.rows.keys() | manifest.unresolved.keys()) - needs.keys()):
        raise SourceError(f"source row for {stale[0]}, which the image does not ship")
    require(not manifest.rows.keys() & manifest.unresolved.keys(), "an identity is both resolved and unresolved")
    for key, row in manifest.rows.items():
        need = needs[key]
        require(row["pin"] == need.pin and row["platforms"] == list(need.platforms),
                f"{key}: source row differs from the committed pin")
        require(row["sources"] and all(source["paths"] for source in row["sources"]), f"{key}: empty source row")
        if need.pin.get("path"):
            continue
        items = [manifest.artifacts.get(source["url"], {}) for source in row["sources"]]
        require(all(re.fullmatch(r"[0-9a-f]{64}", item.get("sha256") or item.get("content", "")) for item in items),
                f"{key}: source without a content digest")
        for name in ("sha256", "commit"):
            require(name not in need.pin or items[0].get(name) == need.pin[name],
                    f"{key}: source {name} differs from the committed pin")


def check_ready(needs: dict[str, Need], manifest: Manifest) -> None:
    check_accounted(needs, manifest)
    if manifest.unresolved:
        names = "\n".join(f"  {key}: {reason}" for key, reason in sorted(manifest.unresolved.items()))
        raise SourceError(f"{len(manifest.unresolved)} unresolved source identities\n{names}")


class Resolver:
    def __init__(self, root: Path, needs: dict[str, Need], work: Path,
                 fetch: Callable[[str, Path], None] | None = None) -> None:
        self.root = root
        self.needs = needs
        self.work = work
        self.overrides = load_overrides(root)
        self.fetch = fetch or download
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.cache: dict[tuple[str, bool], Archive | SourceError] = {}
        self.locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self.guard = threading.Lock()
        recipes = [recipe for name in ("recipes", "bases") for recipe in self.overrides[name].values()]
        self.texts = {PurePosixPath(path).name for recipe in recipes for path in recipe["paths"]}
        self.rust = {need.pin["commit"]: need.version for need in needs.values() if need.name == RUST_STD}

    def temporary(self) -> Path:
        return Path(tempfile.mkdtemp(dir=self.work)) / "download"

    def data(self, url: str) -> bytes:
        path = self.temporary()
        try:
            self.fetch(url, path)
            return path.read_bytes()
        finally:
            path.unlink(missing_ok=True)

    def json(self, url: str) -> Any:
        try:
            return json.loads(self.data(url))
        except ValueError:
            raise Incomplete(f"{url}: invalid JSON") from None

    def archive(self, url: str, *, strip: bool = True, git: bool = False) -> Archive:
        with self.guard:
            lock = self.locks[url]
        with lock:
            cached = self.cache.get((url, strip))
            if cached is None:
                path = self.temporary()
                try:
                    self.fetch(url, path)
                    cached = read_archive(path, strip=strip, git=git, texts=self.texts)
                except SourceError as error:
                    cached = error
                finally:
                    path.unlink(missing_ok=True)
                self.cache[url, strip] = cached
        if isinstance(cached, SourceError):
            raise SourceError(str(cached))
        return cached

    def keep(self, url: str, item: dict[str, Any], paths: list[str]) -> dict[str, Any]:
        with self.guard:
            require(self.artifacts.setdefault(url, item) == item, f"{url}: content changed during the run")
        return {"url": url, "paths": paths}

    def tarball(self, url: str, archive: Archive, paths: list[str], **extra: str) -> dict[str, Any]:
        return self.keep(url, {"sha256": archive.sha256, "size": archive.size, **extra}, paths)

    def commit_archive(self, repository: str, commit: str) -> Archive:
        archive = self.archive(f"https://codeload.github.com/{repository}/tar.gz/{commit}", git=True)
        require(archive.commit == commit, f"{repository}: archive is for commit {archive.commit}, not {commit}")
        return archive

    def commit_source(self, repository: str, commit: str, paths: list[str]) -> dict[str, Any]:
        archive = self.commit_archive(repository, commit)
        url = f"https://codeload.github.com/{repository}/tar.gz/{commit}"
        return self.keep(url, {"commit": commit, "content": archive.content, "files": len(archive.files)},
                         archive.has(*paths))

    def tag_commit(self, repository: str, tag: str) -> str:
        archive = self.archive(f"https://codeload.github.com/{repository}/tar.gz/refs/tags/{tag}", git=True)
        require(archive.commit is not None and OID.fullmatch(archive.commit), f"{repository} {tag}: no commit ID")
        return str(archive.commit)

    def reviewed(self, recipe: dict[str, Any]) -> dict[str, Any]:
        commit = recipe.get("commit") or self.tag_commit(recipe["repository"], recipe["tag"])
        return self.commit_source(recipe["repository"], commit, recipe["paths"])

    def resolve(self) -> Manifest:
        def one(need: Need) -> tuple[str, Row | str]:
            rule = getattr(self, "find_" + need.kind.lower().replace(" ", "_"))
            try:
                return need.key, {"platforms": list(need.platforms), "pin": need.pin, "sources": rule(need)}
            except SourceError as error:
                return need.key, str(error)

        manifest = Manifest()
        with ThreadPoolExecutor(WORKERS) as pool:
            futures = [pool.submit(one, need) for need in self.needs.values()]
            try:
                results = [future.result() for future in futures]
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)
                raise
        for key, result in results:
            if isinstance(result, str):
                manifest.unresolved[key] = result
            else:
                manifest.rows[key] = result
        manifest.artifacts = self.artifacts
        return manifest

    def find_debian(self, need: Need) -> list[dict[str, Any]]:
        name, version = need.name, need.version
        listing = self.json(f"https://snapshot.debian.org/mr/package/{quote(name)}/{quote(version, safe='')}"
                            "/srcfiles?fileinfo=1")
        expected = f"{name}_{version.partition(':')[2] or version}.dsc"
        locators = [digest for digest, files in listing["fileinfo"].items()
                    if any(item["name"] == expected for item in files)]
        require(len(locators) == 1, f"Snapshot lists {len(locators)} files named {expected}")
        url = f"https://snapshot.debian.org/file/{locators[0]}"
        control = self.data(url)
        fields = control_fields(control)
        require((fields["Source"], fields["Version"]) == (name, version), f"{expected} describes another source")
        sums = {field: {row.split()[2]: row.split()[:2] for row in fields[field].splitlines() if row}
                for field in ("Checksums-Sha1", "Checksums-Sha256")}
        require(sums["Checksums-Sha256"] and sums["Checksums-Sha1"].keys() == sums["Checksums-Sha256"].keys(),
                f"{expected}: incomplete checksums")
        parts = {}
        archives = {}
        for part, (digest, size) in sorted(sums["Checksums-Sha256"].items()):
            locator = sums["Checksums-Sha1"][part][0]
            path = self.temporary()
            try:
                self.fetch(f"https://snapshot.debian.org/file/{locator}", path)
                data_digest = hashlib.file_digest(path.open("rb"), "sha256").hexdigest()
                require(data_digest == digest and path.stat().st_size == int(size), f"{part}: checksum differs")
                if ".tar." in part and not part.endswith((".asc", ".sig")):
                    archives[part] = read_archive(path, strip=False)
                elif part.endswith(".diff.gz"):
                    archives[part] = diff_archive(path)
            finally:
                path.unlink(missing_ok=True)
            parts[part] = {"sha1": locator, "sha256": digest, "size": int(size)}
        paths = debian_members(fields["Format"], archives)
        return [self.keep(url, {"sha256": sha256(control), "size": len(control), "name": expected,
                                "parts": parts}, paths)]

    def sdist(self, name: str, version: str) -> tuple[str, Archive]:
        metadata = self.json(f"https://pypi.org/pypi/{quote(name)}/{quote(version)}/json")
        entries = [item for item in metadata["urls"] if item["packagetype"] == "sdist"]
        require(len(entries) == 1, f"PyPI has {len(entries)} source distributions")
        archive = self.archive(entries[0]["url"])
        require(archive.sha256 == entries[0]["digests"]["sha256"], "source distribution differs from PyPI's SHA-256")
        return entries[0]["url"], archive

    def find_pypi(self, need: Need) -> list[dict[str, Any]]:
        url, archive = self.sdist(need.name, need.version)
        return [self.tarball(url, archive, self.sdist_members(need, archive))]

    def sdist_members(self, need: Need, archive: Archive) -> list[str]:
        metadata = message_from_bytes(archive.text("PKG-INFO").encode())
        require((package_name("PyPI", metadata["Name"]), metadata["Version"])
                == (package_name("PyPI", need.name), need.version), "PKG-INFO names another package")
        recipes = [path for path in ("pyproject.toml", "setup.py") if path in archive.files]
        require(recipes, "missing pyproject.toml or setup.py")
        code = [path for path in archive.files if path.endswith((".py", ".rs", ".c")) and path != "setup.py"
                and NOT_SOURCE.isdisjoint(PurePosixPath(path).parts)]
        require(code, "no source files")
        built = [path for path in archive.files if PurePosixPath(path).suffix in BINARIES
                 and NOT_SOURCE.isdisjoint(PurePosixPath(path).parts)]
        review = self.overrides["binaries"].get(f"{need.name}=={need.version}")
        require(review or not built, f"prebuilt {', '.join(sorted(built)[:3])} without reviewed source")
        return archive.has("PKG-INFO", *recipes, *(review or {"paths": []})["paths"])

    def find_pip(self, need: Need) -> list[dict[str, Any]]:
        url, archive = self.sdist("pip", need.version)
        members = self.sdist_members(need, archive)
        commit = self.tag_commit("pypa/pip", need.version)
        tree = self.commit_archive("pypa/pip", commit)
        for name, files in ((url, archive), ("pypa/pip", tree)):
            require(sha256(files.text(VENDOR_LIST).encode()) == need.pin["vendor-list"],
                    f"{name}: vendor.txt differs from the installed list")
        patches = sorted(path for path in tree.files if path.startswith(PATCHES))
        require(patches, "no vendoring patches")
        return [self.tarball(url, archive, [*members, VENDOR_LIST]),
                self.commit_source("pypa/pip", commit, ["pyproject.toml", VENDOR_LIST, *patches])]

    def find_pip_vendor(self, need: Need) -> list[dict[str, Any]]:
        sources = self.find_pypi(need)
        commit = self.tag_commit("pypa/pip", need.pin["pip"])
        tree = self.commit_archive("pypa/pip", commit)
        patches = [path for path in tree.files if path.startswith(PATCHES)
                   and package_name("PyPI", PurePosixPath(path).stem) == package_name("PyPI", need.name)]
        reviewed = f"{need.name}=={need.version} in pip=={need.pin['pip']}"
        for key, entry in self.overrides["pip-patches"].items():
            if key.startswith(f"{need.name}=="):
                require(key == reviewed, f"the reviewed patch is for {key}, not {reviewed}")
                patches.extend(tree.has(entry["patch"]))
        if patches:
            sources.append(self.commit_source("pypa/pip", commit, sorted(patches)))
        return sources

    def cpython_archive(self, version: str) -> tuple[str, Archive]:
        url = f"https://www.python.org/ftp/python/{version}/Python-{version}.tar.xz"
        return url, self.archive(url)

    def find_cpython(self, need: Need) -> list[dict[str, Any]]:
        url, archive = self.cpython_archive(need.version)
        if need.name != "CPython":
            path, = [path for name, path in CPYTHON_COMPONENTS.values() if name == need.name]
            return [self.tarball(url, archive, archive.has(path))]
        base = self.overrides["bases"].get(need.pin["base"])
        if base is None:
            raise SourceError(f"no reviewed build recipe for base image {need.pin['base']}")
        recipe = self.reviewed(base)
        text = self.commit_archive(base["repository"], base["commit"]).text(base["paths"][0])
        for setting in (f"PYTHON_VERSION {need.version}", f"PYTHON_SHA256 {archive.sha256}"):
            require(re.search(rf"^ENV {re.escape(setting)}$", text, re.M), f"the base recipe does not set {setting}")
        return [self.tarball(url, archive, archive.has("configure", "Makefile.pre.in", "Modules/Setup.stdlib.in")),
                recipe]

    def find_native(self, need: Need) -> list[dict[str, Any]]:
        if "sha256" in need.pin:
            return [self.crate(need)]
        repository, commit = need.pin["repository"], need.pin["commit"]
        if repository == "rust-lang/rust":
            return [self.rust_source(need, commit)]
        archive = self.commit_archive(repository, commit)
        if "Cargo.toml" in archive.files:
            paths = archive.has("Cargo.toml", "src/lib.rs")
        else:
            paths = [path for path in C_RECIPES if path in archive.files][:1]
            require(paths, "missing a C build recipe")
            require(any(path.endswith(".c") for path in archive.files), "no C source files")
        if need.version != commit:
            paths.append(native_version(archive, repository, need))
        sources = [self.commit_source(repository, commit, sorted(set(paths)))]
        if recipe := self.overrides["recipes"].get(f"{need.name}=={need.version}"):
            if need.name == "libffi":
                shipped = ["v" + owner.removeprefix("cffi==") for owner in need.owners]
                require((recipe["repository"], recipe.get("commit"), [recipe.get("tag")]) == ("python-cffi/cffi", None, shipped),
                        f"the libffi recipe is not the shipped cffi release {', '.join(shipped)}")
            source = self.reviewed(recipe)
            path = recipe["paths"][0]
            line = RECIPE_LINES.get(need.name, "").format(need.version)
            text = self.archive(source["url"], git=True).text(path)
            require(line and line in [row.strip() for row in text.splitlines()],
                    f"{path} does not build {need.name} {need.version}")
            sources.append(source)
        return sources

    def rust_archive(self, commit: str) -> tuple[str, Archive]:
        version = self.rust.get(commit)
        if version is None:
            raise SourceError(f"no Rust release is recorded for commit {commit}")
        url = f"https://static.rust-lang.org/dist/rustc-{version}-src.tar.xz"
        archive = self.archive(url)
        recorded = archive.text("git-commit-hash").strip()
        require(recorded == commit, f"{url}: built from commit {recorded}, not {commit}")
        return url, archive

    def rust_source(self, need: Need, commit: str) -> dict[str, Any]:
        url, archive = self.rust_archive(commit)
        if need.name == RUST_STD:
            paths = archive.has("library/std/Cargo.toml", "library/std/src/lib.rs", "library/Cargo.lock",
                                "src/bootstrap/Cargo.toml", "x.py")
        else:
            require(need.name == "compiler_builtins", f"no source rule for {need.name}")
            package = tomllib.loads(archive.text(f"{BUILTINS}/Cargo.toml"))["package"]
            require((package["name"], package["version"]) == (need.name, need.version),
                    f"{BUILTINS} is {package['name']} {package['version']}")
            paths = archive.has(f"{BUILTINS}/Cargo.toml", f"{BUILTINS}/src/lib.rs",
                                "src/llvm-project/compiler-rt/lib/builtins/CMakeLists.txt")
        return self.tarball(url, archive, paths, commit=commit)

    def crate(self, need: Need) -> dict[str, Any]:
        url = f"https://static.crates.io/crates/{need.name}/{need.name}-{need.version}.crate"
        archive = self.archive(url)
        require(archive.sha256 == need.pin["sha256"], "crate differs from the recorded Cargo.lock SHA-256")
        manifest = tomllib.loads(archive.text("Cargo.toml"))
        package = manifest["package"]
        require((package["name"], package["version"]) == (need.name, need.version), "Cargo.toml names another crate")
        for owner in need.owners:
            _, wheel = self.sdist(*owner.split("==", 1))
            commit, = [other.pin["commit"] for other in self.needs.values()
                       if other.name == RUST_STD and owner in other.owners]
            locks = (wheel.text("Cargo.lock"), self.rust_archive(commit)[1].text("library/Cargo.lock"))
            require(any(crate_checksum(lock, need.name, need.version) == archive.sha256 for lock in locks),
                    f"not locked by {owner} or its Rust release")
        return self.tarball(url, archive, archive.has(
            "Cargo.toml", manifest.get("lib", {}).get("path", "src/lib.rs")))

    def find_npm(self, need: Need) -> list[dict[str, Any]]:
        name, version = need.name, need.version
        metadata = self.npm_metadata(name, version, need.pin["integrity"])
        override = self.overrides["npm"].get(f"{name}=={version}", {})
        origin = metadata.get("repository") or {}
        match = GITHUB.search(origin.get("url", "") if isinstance(origin, dict) else str(origin))
        repository = match[1] if match else None
        commit = self.npm_provenance(metadata, need.pin["integrity"], repository)
        if commit is None and "tag" in override and repository:
            commit = self.tag_commit(repository, override["tag"])
        if commit is None and OID.fullmatch(str(metadata.get("gitHead"))):
            commit = metadata["gitHead"]
        if commit is None or repository is None:
            raise SourceError("the registry package is build output and names no source commit")
        folder = override.get("directory", origin.get("directory", "") if isinstance(origin, dict) else "")
        prefix = folder.strip("/") + "/" if folder.strip("/") else ""
        archive = self.commit_archive(repository, commit)
        package = json.loads(archive.text(prefix + "package.json"))
        stated = package.get("version")
        same = override.get("same_build")
        paths = [prefix + "package.json", *override.get("paths", [])]
        another = f"{prefix}package.json at {commit} is {package.get('name')} {stated}, not {version}"
        require(package.get("name") == name, another)
        if stated != version and not same:
            setter = self.version_setter(name, version, repository, commit, archive)
            require(setter, another)
            paths.extend(setter)
        if handwritten := override.get("handwritten"):
            paths.extend(handwritten)
        else:
            code = [path for path in archive.files if path.startswith(prefix) and authored(path.removeprefix(prefix))]
            require(code, f"no authored source under {prefix or 'the repository root'} at {commit}")
            paths.append(min(code))
            if not (package.get("scripts") or {}).get("build"):
                scripts = json.loads(archive.text("package.json")).get("scripts") or {}
                require(scripts.get("build"), f"no build recipe for {name} at {commit}")
                paths.append("package.json")
        extra = []
        for helper in need.parts:
            source = override.get("helpers", {}).get(helper)
            if source is None:
                raise SourceError(f"no reviewed source for emitted helper {helper}")
            if "repository" in source:
                locked = commonjs_version(archive.text(VITE_LOCK))
                require((repository, helper) == ("vitejs/vite", "commonjsHelpers.js")
                        and (source["repository"], source.get("commit"), source.get("tag"))
                        == ("rollup/plugins", None, f"commonjs-v{locked}"),
                        f"the source of {helper} is not the locked @rollup/plugin-commonjs {locked}")
                paths.append(VITE_LOCK)
                extra.append(self.reviewed(source))
            else:
                paths.extend(source["paths"])
        sources = [self.commit_source(repository, commit, sorted(set(paths)))]
        if stated != version and same:
            require(same["version"] == stated, f"the compared build {same['version']} is not the source version {stated}")
            sources.extend(self.same_build(name, version, same, need.pin["integrity"]))
        return sources + extra

    def version_setter(self, name: str, version: str, repository: str, commit: str, archive: Archive) -> list[str]:
        if (repository, name) == ("facebook/react", "scheduler"):
            assigned = react_version(archive.text(REACT_VERSIONS), name)
            require(assigned == version, f"{REACT_VERSIONS} at {commit} sets {name} to {assigned}, not {version}")
            return [REACT_VERSIONS]
        if (repository, name) == ("lucide-icons/lucide", "lucide-react"):
            tagged = self.tag_commit(repository, version)
            require(tagged == commit, f"tag {version} is commit {tagged}, not {commit}")
            check_lucide_release(archive.text(LUCIDE_RELEASE), name)
            return [LUCIDE_RELEASE]
        return []

    def npm_metadata(self, name: str, version: str, integrity: str | None) -> dict[str, Any]:
        metadata = self.json(f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version)}")
        require((metadata["name"], metadata["version"]) == (name, version), "registry returned another package")
        require(integrity in (None, metadata["dist"]["integrity"]), "registry integrity differs from the lock")
        return dict(metadata)

    def npm_provenance(self, metadata: dict[str, Any], integrity: str, repository: str | None) -> str | None:
        location = metadata["dist"].get("attestations")
        if not location:
            return None
        digest = base64.b64decode(integrity.removeprefix("sha512-")).hex()
        for item in self.json(location["url"])["attestations"]:
            if not item["predicateType"].startswith("https://slsa.dev/provenance/"):
                continue
            statement = json.loads(base64.b64decode(item["bundle"]["dsseEnvelope"]["payload"]))
            require([subject["digest"].get("sha512") for subject in statement["subject"]] == [digest],
                    "provenance describes another package archive")
            source = statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]
            match = GITHUB.search(source["uri"])
            require(match and repository and match[1].lower() == repository.lower(),
                    "provenance names another repository")
            commit = str(source["digest"]["gitCommit"])
            require(OID.fullmatch(commit), "provenance names no full commit")
            return commit
        return None

    def same_build(self, name: str, version: str, same: dict[str, Any], integrity: str) -> list[dict[str, Any]]:
        other = same["version"]
        builds = []
        for release, expected in ((version, integrity), (other, None)):
            metadata = self.npm_metadata(name, release, expected)
            url = metadata["dist"]["tarball"]
            path = self.temporary()
            try:
                self.fetch(url, path)
                actual = "sha512-" + base64.b64encode(hashlib.file_digest(path.open("rb"), "sha512").digest()).decode()
                require(actual == metadata["dist"]["integrity"], f"{url}: integrity differs")
                builds.append((url, read_archive(path, git=True)))
            finally:
                path.unlink(missing_ok=True)
        (_, first), (_, second) = builds
        changed = sorted(path for path in first.files.keys() | second.files.keys()
                         if first.files.get(path) != second.files.get(path))
        require(changed == ["package.json"], f"{version} and {other} also differ in {changed[:3]}")
        old, new = (json.loads(build.text("package.json")) for build in (second, first))
        fields = sorted(name for name in old.keys() | new.keys() if old.get(name) != new.get(name))
        require(fields == same["package_fields"], f"{version} and {other} differ in package.json {fields}, "
                f"reviewed {same['package_fields']}")
        return [self.tarball(url, archive, archive.has("package.json")) for url, archive in builds]

    def find_vendored(self, need: Need) -> list[dict[str, Any]]:
        if "path" in need.pin:
            folder = Path(need.pin["path"]).parent
            paths = sorted(str(path.relative_to(self.root)) for path in (self.root / folder).iterdir())
            require(any(path.endswith(".tsx") for path in paths), f"no source files in {folder}")
            return [{"url": PROJECT, "paths": paths}]
        archive = self.commit_archive(need.pin["repository"], need.pin["commit"])
        icons = sorted(path for path in archive.files if re.fullmatch(r"icons/[^/]+\.svg", path))
        require(icons, "no SVG sources")
        return [self.commit_source(need.pin["repository"], need.pin["commit"], ["package.json", icons[0]])]


def authored(path: str) -> bool:
    parts = PurePosixPath(path).parts
    known = TYPESCRIPT.search(path) or (SCRIPT_OR_STYLE.search(path) and "src" in parts[:-1])
    return bool(known and NOT_WEB_SOURCE.isdisjoint(parts[:-1])
                and not any(part.startswith(".") for part in parts) and not WEB_TOOLING.search(parts[-1]))


def react_version(text: str, name: str) -> str:
    maps = re.findall(r"^const stablePackages = \{\n(.*?)^\};$", text, re.M | re.S)
    require(len(maps) == 1 and "/*" not in text, f"{REACT_VERSIONS} has no single plain version map")
    versions: dict[str, str] = {}
    for line in maps[0].splitlines():
        entry = re.fullmatch(r"  (?:'([\w-]+)'|(\w+)): (?:'([^']+)'|ReactVersion),", line)
        if entry is None or (entry[1] or entry[2]) in versions:
            raise SourceError(f"{REACT_VERSIONS} has an unreadable entry {line.strip()!r}")
        versions[entry[1] or entry[2]] = entry[3] or "ReactVersion"
    require(name in versions, f"{REACT_VERSIONS} sets no version for {name}")
    return versions[name]


def native_version(archive: Archive, repository: str, need: Need) -> str:
    require(repository in NATIVE_VERSIONS, f"no version check for {need.name} from {repository}")
    path, stated = NATIVE_VERSIONS[repository]
    numbers = need.version.split(".")
    require(len(numbers) == 3 and ("\n" + archive.text(path)).count("\n" + stated.format(*numbers)) == 1,
            f"{path} at {need.pin['commit']} does not state {need.name} {need.version}")
    return path


def commonjs_version(text: str) -> str:
    entry = nested(VITE_LOCK, text, "importers", "packages/vite", "devDependencies", "'@rollup/plugin-commonjs'")
    match = re.fullmatch(r"specifier: \S+\nversion: ([^\s()]+)(?:\(rollup@[^\s()]+\))?", entry)
    if match is None:
        raise SourceError(f"{VITE_LOCK} has no plain @rollup/plugin-commonjs version")
    return match[1]


def nested(path: str, text: str, *keys: str) -> str:
    for key in keys:
        found = re.findall(rf"^{re.escape(key)}:\n((?:(?: .*)?(?:\n|\Z))*)", text, re.M)
        require(len(found) == 1 and not re.search("^#", text, re.M), f"{path} has no single plain {key} block")
        text = textwrap.dedent(found[0]).strip("\n")
    return text


def check_lucide_release(text: str, name: str) -> None:
    nested(LUCIDE_RELEASE, text, "on", "workflow_dispatch", "inputs", "version")
    require(nested(LUCIDE_RELEASE, text, "jobs", "pre-release", "outputs") == "VERSION: ${{ steps.get_version.outputs.VERSION }}"
            and nested(LUCIDE_RELEASE, text, "jobs", "pre-release", "steps") == LUCIDE_VERSION_OUTPUT,
            f"{LUCIDE_RELEASE} does not take the version from the release")
    job = nested(LUCIDE_RELEASE, text, "jobs", "release")
    matrix = re.fullmatch(r"package:\s*\[((?:\s*'[\w-]+',?)+)\s*\]", nested(LUCIDE_RELEASE, job, "strategy", "matrix"))
    require(matrix and f"'{name}'" in re.findall(r"'[\w-]+'", matrix[1]),
            f"{LUCIDE_RELEASE} does not release {name}")
    require("needs: pre-release" in job.splitlines()
            and nested(LUCIDE_RELEASE, job, "steps").endswith("\n\n" + LUCIDE_PUBLISH_STEPS),
            f"{LUCIDE_RELEASE} does not set the package version before it publishes")


def crate_checksum(lock: str, name: str, version: str) -> str | None:
    for package in tomllib.loads(lock)["package"]:
        if (package["name"], package["version"]) == (name, version):
            return str(package.get("checksum"))
    return None


def control_fields(control: bytes) -> dict[str, str]:
    text = control.decode("utf-8")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        text = text.split("\n\n", 1)[1].split("-----BEGIN PGP SIGNATURE-----", 1)[0]
    fields: dict[str, str] = {}
    name = ""
    for line in text.strip().splitlines():
        if line.startswith((" ", "\t")):
            fields[name] += "\n" + line.strip()
        elif line:
            name, _, value = line.partition(":")
            require(name not in fields, f"repeated field {name}")
            fields[name] = value.strip()
    for name in ("Format", "Source", "Version", "Checksums-Sha1", "Checksums-Sha256"):
        require(name in fields, f"source control file has no {name}")
    return fields


def diff_archive(path: Path) -> Archive:
    decoder = zlib.decompressobj(zlib.MAX_WBITS | 16)
    text = decoder.decompress(path.read_bytes(), 100_000_000)
    if decoder.unconsumed_tail:
        raise Incomplete(f"{path.name}: expands past 100000000 bytes")
    names = re.findall(rb"^\+\+\+ [^/\s]+/(\S+)", text, re.M)
    return Archive("", 0, None, {name.decode(): ("100644", "") for name in names}, {})


def debian_members(form: str, archives: dict[str, Archive]) -> list[str]:
    packaging = [archive for name, archive in archives.items() if ".debian.tar." in name or name.endswith(".diff.gz")]
    upstream = [archive for name, archive in archives.items() if ".orig.tar." in name]
    if form == "3.0 (quilt)" or packaging:
        require(form in ("3.0 (quilt)", "1.0"), f"unsupported source format {form}")
        require(len(packaging) == 1 and len(upstream) == 1, "missing the packaging or upstream archive")
        recipe, prefix = packaging[0], ""
        if form == "1.0":
            return recipe.has("debian/rules", "debian/copyright")
    else:
        require(form in ("3.0 (native)", "1.0") and len(archives) == 1, f"unsupported source layout {form}")
        recipe, = archives.values()
        tops = {path.partition("/")[0] for path in recipe.files}
        require(len(tops) == 1, "native source has several top-level folders")
        prefix = tops.pop() + "/"
    paths = [prefix + "debian/rules", prefix + "debian/copyright"]
    if paths[1] not in recipe.files and "debian/copyright.in" in recipe.text(paths[0]):
        paths[1] += ".in"
    series = prefix + "debian/patches/series"
    patches = [path for path in recipe.files if path.startswith(prefix + "debian/patches/")]
    if series in recipe.files:
        paths.append(series)
        for line in recipe.text(series).splitlines():
            if name := line.partition(" #")[0].split("#", 1)[0].strip():
                recipe.has(f"{prefix}debian/patches/{name.split()[0]}")
    elif patches:
        generator = prefix + "debian/rules.patch"
        require(generator in recipe.files and "$(series_file)" in recipe.text(generator),
                "patches without a series file")
        paths.append(generator)
    return recipe.has(*paths)


def git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                              timeout=60).stdout.decode()
    except subprocess.CalledProcessError as error:
        raise Incomplete(f"git {args[0]}: {error.stderr.decode(errors='replace').strip()}") from None


def tracked_files(root: Path, commit: str) -> dict[str, tuple[str, str]]:
    files = {}
    for entry in git(root, "ls-tree", "-rz", commit).split("\0"):
        if entry:
            details, _, path = entry.partition("\t")
            mode, _, oid = details.split()
            files[path] = (mode, oid)
    return files


def check_candidate(archive: Archive, commit: str, tracked: dict[str, tuple[str, str]]) -> None:
    require(archive.commit == commit, f"archive revision {archive.commit}, expected {commit}")
    for recipe in PROJECT_RECIPES:
        require(recipe in tracked, f"the candidate has no build recipe {recipe}")
    if differences := sorted(path for path in tracked.keys() | archive.files.keys()
                             if tracked.get(path) != archive.files.get(path)):
        raise SourceError(f"archive differs from the candidate tree at {differences[0]} ({len(differences)} paths)")


def project_url(commit: str) -> str:
    return f"https://codeload.github.com/{REPOSITORY}/tar.gz/{commit}"


def project_archive(resolver: Resolver, commit: str) -> Archive:
    try:
        return resolver.archive(project_url(commit), git=True)
    except SourceError as error:
        raise Incomplete(f"cannot read the project archive: {error}") from error


def describe_release(root: Path, tag: str, tag_object: str, commit: str,
                     project_sha256: str, parent_sha256: str) -> dict[str, Any]:
    parent = git(root, "rev-parse", "--verify", f"{commit}^1").strip()
    texts = {str(path): git(root, "show", f"{commit}:{path}") for path in (MANIFEST, DEBIAN_MANIFEST)}
    documents = [json.loads(text) for text in texts.values()]
    rows, artifacts = (sum(len(document[name]) for document in documents) for name in ("rows", "artifacts"))
    return {
        "schema": SCHEMA, "tag": tag, "tag_object": tag_object, "commit": commit,
        "tree": git(root, "rev-parse", "--verify", f"{commit}^{{tree}}").strip(), "platform": PLATFORM,
        "project": {"url": project_url(commit), "sha256": project_sha256, "files": len(tracked_files(root, commit))},
        "negative_control": {"url": project_url(parent), "sha256": parent_sha256,
                             "refused": f"archive revision {parent}, expected {commit}"},
        "manifests": {path: sha256(text.encode()) for path, text in texts.items()},
        "expected": rows, "verified": rows, "artifacts": artifacts, "result": "pass",
    }


def release(root: Path, tag: str, run: Path,
            fetch: Callable[[str, Path], None] | None = None) -> dict[str, Any]:
    require(re.fullmatch(release_check.TAG, tag), f"unsupported release tag {tag}")
    tag_object = git(root, "rev-parse", "--verify", f"refs/tags/{tag}").strip()
    require(git(root, "cat-file", "-t", tag_object).strip() == "tag", f"{tag} is not an annotated tag")
    commit = git(root, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").strip()
    require(git(root, "rev-parse", "HEAD").strip() == commit, f"the checkout is not at {tag}")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "the checkout is not clean")

    needs = required(root)
    committed = load_manifest(root)
    check_ready(needs, committed)
    with tempfile.TemporaryDirectory(dir=run, prefix="downloads-") as work:
        resolver = Resolver(root, needs, Path(work), fetch)
        archive = project_archive(resolver, commit)
        check_candidate(archive, commit, tracked_files(root, commit))
        parent = git(root, "rev-parse", "--verify", f"{commit}^1").strip()
        wrong = project_archive(resolver, parent)
        if wrong.commit != parent or wrong.files != tracked_files(root, parent):
            raise Incomplete("the negative control is not a healthy archive of the parent commit")
        try:
            check_candidate(wrong, commit, tracked_files(root, commit))
        except SourceError as error:
            refusal = str(error)
        else:
            raise SourceError("the candidate check accepted the parent commit's archive")
        found = resolver.resolve()
    check_ready(needs, found)
    verified = [key for key in needs if found.rows[key] == committed.rows[key]
                and all(found.artifacts.get(source["url"]) == committed.artifacts.get(source["url"])
                        for source in found.rows[key]["sources"])]
    if changed := sorted(needs.keys() - set(verified)):
        raise SourceError(f"{changed[0]}: public source differs from the committed manifest ({len(changed)} rows)")
    readiness = describe_release(root, tag, tag_object, commit, archive.sha256, wrong.sha256)
    require((readiness["negative_control"]["refused"], readiness["verified"], readiness["artifacts"])
            == (refusal, len(verified), len(found.artifacts)), "the run differs from the committed manifests")
    (run / READINESS).write_text(json.dumps(readiness, indent=1) + "\n")
    return readiness


def approved_readiness(root: Path, readiness: dict[str, Any], receipt: dict[str, str]) -> dict[str, Any]:
    for name, key in (("tag", "tag"), ("tag_object", "tag_oid"), ("commit", "commit"), ("tree", "tree")):
        require(readiness.get(name) == receipt[key],
                f"source readiness {name} {readiness.get(name)} differs from the release check's {receipt[key]}")
    archives = []
    for name in ("project", "negative_control"):
        section = readiness.get(name)
        digest = section.get("sha256") if isinstance(section, dict) else None
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                f"source readiness {name} has no archive digest")
        archives.append(str(digest))
    tag, tag_object, commit = (str(readiness[name]) for name in ("tag", "tag_object", "commit"))
    approved = describe_release(root, tag, tag_object, commit, archives[0], archives[1])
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
    for stage, line in zip(("pre", "post"), lines, strict=False):
        require(line.startswith(f"confirm {stage} receipt-sha256 {approved} tag-object {receipt['tag_oid']} ")
                and " result ok exit 0 " in line, f"the release check has no {stage} confirmation")
    require(len(lines) == 2, "the release check needs both confirmations")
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
    pinned = f"{PROJECT}/blob/{commit}"
    return (f"| `{IMAGE}@{digest}` | `{tag}` | `{PLATFORM}` | [`{commit}`]({PROJECT}/tree/{commit}) "
            f"| [project]({project_url(commit)}), "
            f"[components]({pinned}/{MANIFEST}), [Debian]({pinned}/{DEBIAN_MANIFEST}) "
            f"| [{tag}.json](release-sources/{tag}.json) |")


def record(root: Path, readiness_file: Path, receipt_run: Path, approved: str, digest: str) -> bool:
    require(DIGEST.fullmatch(digest), f"unsupported image digest {digest}")
    loaded = load_json(readiness_file)
    require(isinstance(loaded, dict), "source readiness is not a JSON object")
    readiness = approved_readiness(root, loaded, approved_receipt(receipt_run, approved))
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


def wait_for_deadline(process: subprocess.Popen[bytes]) -> int:
    return process.wait(timeout=RUN_SECONDS)


def supervise(worker: list[str], run: Path, outputs: Iterable[str],
              wait: Callable[[subprocess.Popen[bytes]], int] = wait_for_deadline) -> int:
    run.mkdir()
    with tempfile.TemporaryDirectory(dir=run, prefix="work-") as work:
        process = subprocess.Popen([*worker, work], stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            code = wait(process)
        except BaseException as error:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            if isinstance(error, subprocess.TimeoutExpired):
                raise Incomplete(f"stopped at the {RUN_SECONDS} second limit") from None
            raise
        if code < 0:
            raise Incomplete(f"the check ended on signal {-code}")
        if code == 0:
            for name in outputs:
                os.replace(Path(work) / name, run / name)
    return code


def stop(number: int, _: object) -> None:
    sys.exit(128 + number)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("coverage", help="check offline that every shipped identity has a source row")
    resolving = modes.add_parser("resolve", help="write proposed manifests to a new directory")
    resolving.add_argument("--run", type=Path, required=True)
    checking = modes.add_parser("release", help="check a local release tag against public source")
    checking.add_argument("--tag", required=True)
    checking.add_argument("--run", type=Path, required=True)
    for mode in (resolving, checking):
        mode.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    recording = modes.add_parser("record", help="record a published image digest")
    recording.add_argument("--readiness", type=Path, required=True)
    recording.add_argument("--release-check", type=Path, required=True)
    recording.add_argument("--receipt-sha256", required=True)
    recording.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "coverage":
            needs = required(ROOT)
            check_ready(needs, load_manifest(ROOT))
            print(f"{len(needs)} shipped identities, {len(needs)} with source rows, 0 unresolved")
        elif args.mode != "record" and args.worker is None:
            for number in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(number, stop)
            outputs = [READINESS] if args.mode == "release" else [MANIFEST.name, DEBIAN_MANIFEST.name]
            worker = [sys.executable, "-m", "scripts.check_published_source", *sys.argv[1:], "--worker"]
            return supervise(worker, args.run, outputs)
        elif args.mode == "resolve":
            needs = required(ROOT)
            with tempfile.TemporaryDirectory(dir=args.worker, prefix="downloads-") as work:
                manifest = Resolver(ROOT, needs, Path(work)).resolve()
            write_manifest(manifest, args.worker)
            for key, reason in sorted(manifest.unresolved.items()):
                print(f"unresolved {key}: {reason}")
            print(f"{len(needs)} shipped identities, {len(manifest.rows)} with source rows, "
                  f"{len(manifest.unresolved)} unresolved, {len(manifest.artifacts)} artifacts")
        elif args.mode == "release":
            result = release(ROOT, args.tag, args.worker)
            print(f"{result['tag']} {result['commit']}: {result['verified']}/{result['expected']} "
                  f"identities verified from {result['artifacts']} artifacts, parent archive refused")
        else:
            changed = record(ROOT, args.readiness, args.release_check, args.receipt_sha256, args.digest)
            print("Recorded the image digest" if changed else "The image digest is already recorded")
    except SourceError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except (Incomplete, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"incomplete: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
