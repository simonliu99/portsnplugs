"""Find and check the public source of every component in the image, and write the source manifests."""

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
import threading
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email import message_from_bytes
from pathlib import Path, PurePosixPath
from typing import IO, Any
from urllib.parse import quote, urlsplit

from scripts.check_dependency_advisories import package_name, python_pins

ROOT = Path(__file__).resolve().parents[1]
LICENSES = Path("deploy/licenses")
MANIFEST = LICENSES / "release-sources.json"
DEBIAN_MANIFEST = LICENSES / "release-sources-debian.json"
LISTED = LICENSES / "release-sources-listed.json"
AUDIT = Path("docs/DEPENDENCY-LICENSES.md")
SCHEMA = 1
PROJECT = "https://github.com/simonliu99/portsnplugs"
ARCHIVES = "https://codeload.github.com/"
CPYTHON_COMPONENTS = {
    "Hacl_Hash_SHA3": "HACL*", "XML_ParserCreate": "Expat", "blake2b": "BLAKE2", "mimalloc": "mimalloc",
    "mpdecimal": "mpdecimal",
}

DOWNLOAD_LIMIT = 400_000_000
EXPANDED_LIMIT = 6_000_000_000
TEXT_LIMIT = 1_000_000
DOWNLOAD_SECONDS = 900
RUN_SECONDS = 5400
WORKERS = 6
TEXTS = {"PKG-INFO", "package.json"}
COMPRESSED: tuple[tuple[bytes, Any], ...] = (
    (b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\0", lzma.open),
)
OID = "[0-9a-f]{40}"
REPOSITORY = r"([\w-]+/[\w.-]*?[\w-])"
ARCHIVE = re.compile(rf"{re.escape(ARCHIVES)}{REPOSITORY}/tar\.gz/({OID})", re.A)
REPAIR = ("Update the reviewed list if needed, regenerate both manifests, and follow Refresh the source manifests "
          "in docs/ENGINEERING.md.")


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
    tar: str
    commit: str | None
    files: frozenset[str]
    texts: dict[str, bytes]

    def text(self, path: str) -> str:
        require(path in self.texts, f"missing or unreadable {path}")
        return self.texts[path].decode("utf-8", "replace")

    def has(self, *paths: str) -> list[str]:
        for path in paths:
            require(path in self.files, f"missing {path}")
        return list(paths)


class Expanded(io.RawIOBase):
    def __init__(self, path: Path) -> None:
        with path.open("rb") as stream:
            magic = stream.read(6)
        reader = next((opened for prefix, opened in COMPRESSED if magic.startswith(prefix)), open)
        self.stream: IO[bytes] = reader(path, "rb")
        self.name = path.name
        self.remaining = EXPANDED_LIMIT
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        block = self.stream.read(self.remaining + 1 if size < 0 else min(size, self.remaining + 1))
        self.remaining -= len(block)
        if self.remaining < 0:
            raise Incomplete(f"{self.name}: expands past {EXPANDED_LIMIT} bytes")
        self.digest.update(block)
        return block

    def close(self) -> None:
        self.stream.close()
        super().close()


def read_archive(path: Path) -> Archive:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    files = set()
    texts = {}
    tops = set()
    try:
        with Expanded(path) as expanded, tarfile.open(fileobj=expanded, mode="r|") as archive:
            commit = (archive.pax_headers or {}).get("comment")
            for member in archive:
                top, _, relative = member.name.partition("/")
                tops.add(top)
                if not relative or member.isdir():
                    continue
                files.add(relative)
                if member.isfile() and PurePosixPath(relative).name in TEXTS and member.size <= TEXT_LIMIT:
                    handle = archive.extractfile(member)
                    texts[relative] = handle.read() if handle is not None else b""
            while expanded.read(1 << 20):
                pass
            tar = expanded.digest.hexdigest()
    except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError) as error:
        raise SourceError(f"unreadable archive: {error}") from error
    require(files and len(tops) == 1, f"expected one top-level folder with files, got {sorted(tops)[:3]}")
    return Archive(digest, tar, commit, frozenset(files), texts)


@dataclass(frozen=True)
class Need:
    kind: str
    name: str
    version: str
    platforms: tuple[str, ...]
    pin: dict[str, Any] = field(default_factory=dict)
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


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    repeated = [key for key, count in Counter(key for key, _ in pairs).items() if count > 1]
    require(not repeated, f"repeated key {repeated[:1]}")
    return dict(pairs)


def load_json(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    except (SourceError, ValueError) as error:
        raise SourceError(f"{path.name}: {error}") from None
    require(isinstance(document, dict), f"{path.name}: not a JSON object")
    return dict(document)


def facts(url: str, archive: Archive) -> dict[str, Any]:
    return {"commit": archive.commit, "tar": archive.tar} if ARCHIVE.fullmatch(url) else {"sha256": archive.sha256}


def commit_url(repository: str, commit: str) -> str:
    return f"{ARCHIVES}{repository}/tar.gz/{commit}"


def github(value: object, suffix: str) -> re.Match[str] | None:
    return re.fullmatch(rf"(?:(?:git\+)?https://|git\+ssh://git@)github\.com/{REPOSITORY}{suffix}", str(value), re.A)


def github_locator(url: str) -> dict[str, str]:
    match = github(url, f"/tree/({OID})")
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
            add("CPython", CPYTHON_COMPONENTS[binary["marker"]], cpython["version"], platform, {})
        pip = inventory["pip"]
        add("pip", "pip", pip["version"], platform, {"vendor-list": pip["vendor_manifest"]["sha256"]})
        for name, version in pip["vendors"].items():
            add("pip vendor", name, version, platform, {"pip": pip["version"]})

    lock = load_json(root / "web/package-lock.json")["packages"]
    needs = []
    native: dict[tuple[str, str, str], tuple[dict[str, str], dict[str, set[str]]]] = {}
    for line in (root / AUDIT).read_text().splitlines():
        cells = [cell.strip() for cell in line.split("|")][1:]
        if cells[:1] == ["PyPI"]:
            add("PyPI", cells[1], cells[2], cells[3], {})
        elif cells[:1] == ["native"]:
            owner, _, locator = cells[4].partition(" · ")
            crate = re.fullmatch(r"Cargo\.lock SHA-256 ([0-9a-f]{64})", locator)
            pin = {"sha256": crate[1]} if crate else github_locator(locator)
            entry = native.setdefault((cells[1], cells[2], locator), (pin, defaultdict(set)))
            entry[1][owner].add(cells[3])
        elif cells[:1] == ["npm"]:
            match = re.fullmatch(r"(node_modules/\S+) \((.+)\), (sha512-\S+)", cells[4])
            if match is None:
                raise SourceError(f"npm {cells[1]}: unsupported audit evidence")
            require(lock[match[1]]["version"] == cells[2] and lock[match[1]]["integrity"] == match[3],
                    f"npm {cells[1]}=={cells[2]}: audit differs from web/package-lock.json")
            helpers = tuple(kind for kind in match[2].split(", ") if kind != "modules")
            needs.append(Need("npm", cells[1], cells[2], (cells[3],), {"integrity": match[3]}, parts=helpers))
        elif cells[:1] == ["vendored"]:
            owner, _, locator = cells[4].rpartition(" · ")
            origin: dict[str, Any] = {"path": locator} if locator.startswith("web/") else (
                {**github_locator(locator), "in": {owner: [cells[3]]}})
            needs.append(Need("vendored", cells[1], cells[2], (cells[3],), origin))
    needs.extend(Need(*identity, tuple(sorted(names)), pins[identity]) for identity, names in platforms.items())
    needs.extend(Need("native", name, version, tuple(sorted(set().union(*wheels.values()))),
                      {**pin, "in": {wheel: sorted(names) for wheel, names in sorted(wheels.items())}})
                 for (name, version, _), (pin, wheels) in native.items())

    locked = {(package_name("PyPI", name), version)
              for name, version in python_pins(root / "hub/requirements.lock", hashed=True)}
    audited = {(package_name("PyPI", need.name), need.version) for need in needs if need.kind == "PyPI"}
    if difference := sorted(locked ^ audited):
        raise SourceError(f"PyPI {'=='.join(difference[0])}: lock and dependency audit differ")
    result = {need.key: need for need in needs}
    require(len(result) == len(needs), "duplicate shipped identities")
    return dict(sorted(result.items()))


def load_manifest(path: Path) -> Manifest:
    document = load_json(path)
    require(document.get("schema") == SCHEMA, f"{path.name}: unsupported schema")
    return Manifest(document["artifacts"], document["rows"])


def render_manifest(manifest: Manifest, debian: bool) -> str:
    rows = {key: row for key, row in manifest.rows.items() if key.startswith("Debian ") == debian}
    used = {source["url"] for row in rows.values() for source in row["sources"]}
    sections: dict[str, Mapping[str, Any]] = {
        "artifacts": {url: item for url, item in manifest.artifacts.items() if url in used}, "rows": rows,
    }
    parts = []
    for name, section in sections.items():
        lines = ",\n".join(f"  {json.dumps(key)}: {json.dumps(value, sort_keys=True, ensure_ascii=False)}"
                           for key, value in sorted(section.items()))
        parts.append(f' "{name}": {{\n{lines}\n }}')
    return f'{{\n "schema": {SCHEMA},\n' + ",\n".join(parts) + "\n}\n"


def mismatches(needs: dict[str, Need], rows: dict[str, Row]) -> list[str]:
    found = []
    for key, row in rows.items():
        if key not in needs:
            found.append(f"{key}: has a source entry, but the image does not ship it")
            continue
        shipped = {"pin": needs[key].pin, "platforms": list(needs[key].platforms)}
        if {name: row.get(name) for name in shipped} != shipped:
            found.append(f"{key}: the source entry is not for the shipped component, which has {json.dumps(shipped)}")
    return found


def refuse(problems: list[str]) -> None:
    require(not problems, "\n".join([*sorted(problems), REPAIR]))


def check_accounted(needs: dict[str, Need], *manifests: Manifest) -> None:
    counts = Counter(key for manifest in manifests for key in manifest.rows)
    refuse([f"{key}: the image ships it, but it has no source entry" for key in needs.keys() - counts.keys()]
           + [f"{key}: has more than one source entry" for key, count in counts.items() if count > 1]
           + [problem for manifest in manifests for problem in mismatches(needs, manifest.rows)])


class Resolver:
    def __init__(self, needs: dict[str, Need], listed: Manifest, work: Path,
                 fetch: Callable[[str, Path], None] = download) -> None:
        refuse(mismatches(needs, listed.rows))
        used = {source["url"] for row in listed.rows.values() for source in row["sources"]}
        if unused := sorted(listed.artifacts.keys() - used):
            raise SourceError(f"{LISTED.name}: no entry uses {unused[0]}")
        self.needs = needs
        self.listed = listed
        self.work = work
        self.fetch = fetch
        self.artifacts: dict[str, dict[str, Any]] = {}
        self.cache: dict[str, Archive | SourceError] = {}
        self.locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self.guard = threading.Lock()
        self.rules = {"Debian": self.debian, "PyPI": self.pypi, "pip vendor": self.pypi, "native": self.crate,
                      "npm": self.npm}

    @contextlib.contextmanager
    def file(self, url: str) -> Iterator[Path]:
        path = Path(tempfile.mkdtemp(dir=self.work)) / "download"
        try:
            self.fetch(url, path)
            yield path
        finally:
            path.unlink(missing_ok=True)

    def data(self, url: str) -> bytes:
        with self.file(url) as path:
            return path.read_bytes()

    def json(self, url: str) -> Any:
        try:
            return json.loads(self.data(url))
        except ValueError:
            raise Incomplete(f"{url}: invalid JSON") from None

    def archive(self, url: str) -> Archive:
        match = ARCHIVE.fullmatch(url)
        require(match or urlsplit(url).hostname != urlsplit(ARCHIVES).hostname,
                f"{url} is not the address of a full commit")
        with self.guard:
            lock = self.locks[url]
        with lock:
            if url not in self.cache:
                try:
                    with self.file(url) as path:
                        self.cache[url] = read_archive(path)
                except SourceError as error:
                    self.cache[url] = error
            cached = self.cache[url]
        if isinstance(cached, SourceError):
            raise SourceError(str(cached))
        require(match is None or cached.commit == match[2], f"{url} is for commit {cached.commit}")
        return cached

    def keep(self, url: str, item: dict[str, Any], paths: list[str]) -> list[dict[str, Any]]:
        self.artifacts[url] = item
        return [{"url": url, "paths": paths}]

    def resolve(self) -> Manifest:
        def one(need: Need) -> Row | str | None:
            try:
                try:
                    sources = self.rules.get(need.kind, self.unusual)(need)
                except SourceError as error:
                    if need.key not in self.listed.rows:
                        return f"{need.key}: {error}, and {LISTED.name} has no entry for it"
                    self.check_listed(need, self.listed.rows[need.key])
                    print(f"listed {need.key}: {error}")
                    return None
                require(need.key not in self.listed.rows, "is ordinary, so remove its entry")
                return {"platforms": list(need.platforms), "pin": need.pin, "sources": sources}
            except SourceError as error:
                return f"{need.key}: {LISTED.name}: {error}"
            except (LookupError, TypeError, ValueError) as error:
                raise Incomplete(f"{need.key}: {type(error).__name__}: {error}") from error

        with ThreadPoolExecutor(WORKERS) as pool:
            futures = {key: pool.submit(one, need) for key, need in self.needs.items()}
            try:
                results = {key: future.result() for key, future in futures.items()}
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)
                raise
        if failures := [result for result in results.values() if isinstance(result, str)]:
            raise SourceError(f"{len(failures)} components without a checked source\n" + "\n".join(failures))
        return Manifest(self.artifacts, {key: row for key, row in results.items() if isinstance(row, dict)})

    def check_listed(self, need: Need, row: Row) -> None:
        reason, sources = row.get("reason"), row.get("sources")
        require(isinstance(reason, str) and reason.strip() and sources, "needs a reason and a source")
        if "path" in need.pin:
            require(sources == [{"url": PROJECT, "paths": [need.pin["path"]]}], f"must name only {need.pin['path']}")
            return
        items = [self.listed.artifacts.get(source["url"], {}) for source in row["sources"]]
        for source, item in zip(row["sources"], items, strict=True):
            url = source["url"]
            require(item and source["paths"], f"{url} needs a digest and a path")
            archive = self.archive(url)
            expected = facts(url, archive)
            require({name: item.get(name) for name in expected} == expected, f"{url} has {json.dumps(expected)}")
            archive.has(*source["paths"])
        require(items[0].get("commit") == need.pin.get("commit", items[0].get("commit")),
                f"the first source is not commit {need.pin.get('commit')}")

    def unusual(self, need: Need) -> list[dict[str, Any]]:
        raise SourceError(f"no rule finds the source of a {need.kind} component")

    def debian(self, need: Need) -> list[dict[str, Any]]:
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
        sums = {field: {row.split()[2]: row.split()[0] for row in fields[field].splitlines() if row}
                for field in ("Checksums-Sha1", "Checksums-Sha256")}
        require(sums["Checksums-Sha256"] and sums["Checksums-Sha1"].keys() == sums["Checksums-Sha256"].keys(),
                f"{expected}: incomplete checksums")
        parts = {}
        for part, digest in sorted(sums["Checksums-Sha256"].items()):
            locator = sums["Checksums-Sha1"][part]
            with self.file(f"https://snapshot.debian.org/file/{locator}") as path, path.open("rb") as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, f"{part}: checksum differs")
            parts[part] = {"sha1": locator, "sha256": digest}
        return self.keep(url, {"sha256": sha256(control), "parts": parts}, [expected, *parts])

    def pypi(self, need: Need) -> list[dict[str, Any]]:
        metadata = self.json(f"https://pypi.org/pypi/{quote(need.name)}/{quote(need.version)}/json")
        entries = [item for item in metadata["urls"] if item["packagetype"] == "sdist"]
        require(len(entries) == 1, f"PyPI has {len(entries)} source distributions")
        url = entries[0]["url"]
        archive = self.archive(url)
        require(archive.sha256 == entries[0]["digests"]["sha256"], "source distribution differs from PyPI's SHA-256")
        stated = message_from_bytes(archive.text("PKG-INFO").encode())
        require((package_name("PyPI", stated["Name"]), stated["Version"])
                == (package_name("PyPI", need.name), need.version), "PKG-INFO names another package")
        recipes = sorted({"pyproject.toml", "setup.py"} & archive.files)
        require(recipes, "missing pyproject.toml or setup.py")
        return self.keep(url, facts(url, archive), ["PKG-INFO", *recipes])

    def crate(self, need: Need) -> list[dict[str, Any]]:
        require("sha256" in need.pin, "it is not a crates.io crate")
        url = f"https://static.crates.io/crates/{need.name}/{need.name}-{need.version}.crate"
        archive = self.archive(url)
        require(archive.sha256 == need.pin["sha256"], "crate differs from the recorded Cargo.lock SHA-256")
        return self.keep(url, facts(url, archive), archive.has("Cargo.toml"))

    def npm(self, need: Need) -> list[dict[str, Any]]:
        require(not need.parts, f"it ships {', '.join(need.parts)}, not only modules")
        metadata = self.json(f"https://registry.npmjs.org/{quote(need.name, safe='@')}/{quote(need.version)}")
        require((metadata["name"], metadata["version"], metadata["dist"]["integrity"])
                == (need.name, need.version, need.pin["integrity"]), "npm's record is not for the locked package")
        origin = metadata.get("repository") or {}
        origin = origin if isinstance(origin, dict) else {"url": origin}
        match = github(origin.get("url"), r"(?:\.git)?")
        if match is None:
            raise SourceError("npm names no supported GitHub repository")
        commit = self.npm_provenance(metadata, match[1]) or str(metadata.get("gitHead"))
        require(re.fullmatch(OID, commit), "npm names no full commit")
        path = "/".join(filter(None, [origin.get("directory", "").strip("/"), "package.json"]))
        url = commit_url(match[1], commit)
        archive = self.archive(url)
        package = json.loads(archive.text(path))
        require((package.get("name"), package.get("version")) == (need.name, need.version),
                f"{path} at {commit} is {package.get('name')} {package.get('version')}")
        return self.keep(url, facts(url, archive), [path])

    def npm_provenance(self, metadata: dict[str, Any], repository: str) -> str | None:
        location = metadata["dist"].get("attestations")
        if not location:
            return None
        digest = base64.b64decode(metadata["dist"]["integrity"].removeprefix("sha512-")).hex()
        for item in self.json(location["url"])["attestations"]:
            if not item["predicateType"].startswith("https://slsa.dev/provenance/"):
                continue
            statement = json.loads(base64.b64decode(item["bundle"]["dsseEnvelope"]["payload"]))
            require([subject["digest"].get("sha512") for subject in statement["subject"]] == [digest],
                    "provenance describes another package archive")
            source = statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]
            match = github(source["uri"], r"@refs/(?:heads|tags)/\S+")
            require(match and match[1].lower() == repository.lower(), "provenance names another repository")
            commit = str(source["digest"]["gitCommit"])
            require(re.fullmatch(OID, commit), "provenance names no full commit")
            return commit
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
    parser.add_argument("--run", type=Path, required=True, help="new directory for the proposed manifests")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.worker is None:
            for number in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(number, stop)
            worker = [sys.executable, "-m", "scripts.check_published_source", *sys.argv[1:], "--worker"]
            return supervise(worker, args.run, [MANIFEST.name, DEBIAN_MANIFEST.name])
        needs, listed = required(ROOT), load_manifest(ROOT / LISTED)
        with tempfile.TemporaryDirectory(dir=args.worker, prefix="downloads-") as work:
            found = Resolver(needs, listed, Path(work)).resolve()
        for path in (MANIFEST, DEBIAN_MANIFEST):
            (args.worker / path.name).write_text(render_manifest(found, path == DEBIAN_MANIFEST))
        print(f"{len(needs)} shipped components: {len(found.rows)} ordinary, {len(listed.rows)} listed")
    except SourceError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    except (Incomplete, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"incomplete: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
