from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Never
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

PUBLIC_URL = "https://github.com/simonliu99/portsnplugs.git"
VERSION = "8.30.1"
ASSET_URL = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}"
ARCHIVE_PINS = {
    "darwin_arm64": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "darwin_x64": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "linux_arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "linux_x64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
}
POLICY = Path(__file__).resolve().parent
OID = r"[a-f0-9]{40}"
SHA = r"[a-f0-9]{64}"
TAG = r"v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"
CLOCK = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} (?:PST|PDT)"
COUNT = r"(?:0|[1-9][0-9]{0,8})"
ZERO_OID = "0" * 40
ZERO_SHA = "0" * 64
REASONS = frozenset("""
usage run-dir checkout-dirty platform scanner-digest scanner-version exceptions-format gaps-format
endpoint clone snapshot-mismatch shallow grafts replace-ref ref-target tag-target missing-object
diff-framing inventory-mismatch tree-inventory-mismatch unsafe-name tree-mode
tag-missing tag-lightweight tag-name tag-peel head-not-master head-not-in-snapshot tag-published-mismatch
binary lfs gitlink oversize lockfile-content scanner-exit scanner-report unknown-export canary-missing canary-count
ambiguous-coordinates terms-format terms-empty terms-mode terms-worktree dispositions-missing
dispositions-format terms-changed unsafe-output interrupted internal receipt-digest receipt-format
receipt-invariant receipt-not-release remote snapshot-hash local-tag confirm-exists confirm-sequence
snapshot-drift readback-tag readback-drift
""".split())
COVERAGE_FIELDS = (
    "commits tags trees blobs introductions merge-introductions names refs exports gaps "
    "local-links unresolved-gaps"
)
SECRET_FIELDS = "findings excepted unexcepted path-rule name-findings unused-exceptions identity-emails"
TERM_FIELDS = "lines locations dispositioned undispositioned"
POLICY_FILES = ("release-check.toml", "release-check-project.toml",
                "release-check-exceptions.tsv", "release-check-gaps.tsv")
POLICY_HASHES = ("rules-sha256", "project-rules-sha256", "exceptions-sha256", "gaps-sha256")
EXCEPTION_CLASSES = {"synthetic-test-value", "documentation-example",
                     "public-by-design", "owner-accepted-exposure"}
DISPOSITION_CLASSES = {"public-by-design", "owner-accepted-exposure", "false-positive"}
GAP_KINDS = {"binary", "lfs", "gitlink", "oversize", "local-link"}
NPM_LOCK = "web/package-lock.json"
NPM_REGISTRY = "https://registry.npmjs.org/"
NPM_LOCAL_LINK = (
    "5aa3494b2387fa4563382ee2e5b5dfa800ed73af",
    "e77d56e4c3cc13ee919493df1f15250f08c6a754",
    "node_modules/@simonliu99/core",
    "vendor/core",
)
NPM_RESOLUTION_OMISSIONS = frozenset({
    ("5aa3494b2387fa4563382ee2e5b5dfa800ed73af", "vendor/core"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/core"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/runtime"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/wasi-threads"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@napi-rs/wasm-runtime"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@tybys/wasm-util"),
    ("3ae81260316ddc549e4c878afd05a2128969bd86",
     "node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/tslib"),
})
REGULAR_MODES = {b"100644", b"100755"}
MAX_EXPORT = 99_000
PREFIX = b"release-check object\n"
CANARY_PREFIX = b"release-check-canary-"
CANARY_WIDTH = len(CANARY_PREFIX) + 32 + 1
CANARY = "pp-canary"
CLASS_PATHS = {
    "php": ("x.php", r"(?i)\.php$"),
    "tf": ("x.tf", r"(?i)\.(?:tf|hcl)$"),
    "yaml": ("x.yaml", r"(?i)\.ya?ml$"),
    "nuget": ("nuget.config", r"(?i)nuget\.config$"),
    "p12": ("x.p12", r"(?i)(?:^|\/)[^\/]+\.p(?:12|fx)$"),
}
TERMINATION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)

type ObjectMap = dict[str, bytes]
type Names = list[tuple[str, str]]
type Coordinate = tuple[str, str, int, int]
type IntroMap = dict[str, list[tuple[str, str]]]
type RefListing = dict[str, str]
type Gaps = dict[tuple[str, str, str], str]
type TreeSelection = set[tuple[bytes, str]]


class Refusal(Exception):
    pass


class Interrupted(Exception):
    pass


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Refusal(reason)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def timestamp() -> str:
    return datetime.now(ZoneInfo("America/Los_Angeles")).strftime("%Y-%m-%d %H:%M:%S %Z")


def write_record(path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def write_rows(path: Path, rows: Sequence[Sequence[object]]) -> None:
    data = "".join("\t".join(map(str, row)) + "\n" for row in rows)
    write_record(path, data.encode())


def validate_run(run: Path, *, empty: bool) -> None:
    try:
        info = run.lstat()
        valid = (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                 and info.st_uid == os.getuid() and (not empty or not any(run.iterdir())))
    except OSError:
        valid = False
    require(valid, "run-dir")


def git_env(work: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(work / "home"),
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


@contextmanager
def sessions(work_root: Path | None, log: BinaryIO) -> Iterator[Session]:
    session: Session | None = None

    def interrupt(signum: int, frame: object) -> None:
        if session is None:
            raise Interrupted(signum)
        session.interrupt(signum)

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGCHLD, *TERMINATION_SIGNALS)}
    try:
        for sig in previous:
            signal.signal(sig, signal.SIG_DFL if sig == signal.SIGCHLD else interrupt)
        with tempfile.TemporaryDirectory(prefix="release-check-", dir=work_root) as name:
            session = Session(Path(name), log)
            try:
                yield session
            finally:
                session.defer_interrupts = True
                session.stop()
        session.raise_pending_interrupt()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


class Session:
    def __init__(self, work: Path, log: BinaryIO) -> None:
        self.work = work
        self.log = log
        self.active: subprocess.Popen[bytes] | None = None
        self.defer_interrupts = False
        self.pending_interrupt: int | None = None
        (work / "home").mkdir()
        self.env = git_env(work)

    def interrupt(self, signum: int) -> None:
        if self.defer_interrupts:
            self.pending_interrupt = signum
        else:
            raise Interrupted(signum)

    def raise_pending_interrupt(self) -> None:
        if self.pending_interrupt is not None:
            raise Interrupted(self.pending_interrupt)

    def run(self, args: Sequence[str | Path], *, cwd: Path | None = None,
            env: dict[str, str] | None = None, data: bytes | None = None,
            ) -> tuple[int, bytes]:
        with (nullcontext() if data is None else tempfile.TemporaryFile(mode="w+b", dir=self.work)) as source:
            stdin = subprocess.DEVNULL
            if source is not None:
                assert data is not None
                source.write(data)
                source.seek(0)
                stdin = source.fileno()
            self.defer_interrupts = True
            try:
                child = subprocess.Popen(
                    args, cwd=cwd or self.work, env=self.env if env is None else env,
                    stdin=stdin, stdout=subprocess.PIPE, stderr=self.log, start_new_session=True,
                )
                self.active = child
            finally:
                self.defer_interrupts = False
        self.raise_pending_interrupt()
        assert child.stdout is not None
        out = child.stdout.read()
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
        self.active = None
        child.communicate()
        self.log.write(out)
        return child.returncode, out

    def stop(self) -> None:
        if self.active is None:
            return
        child = self.active
        self.active = None
        observe = os.WEXITED | os.WNOWAIT | os.WNOHANG
        with suppress(PermissionError):
            os.killpg(child.pid, signal.SIGTERM)
        deadline = time.monotonic() + 5
        while not os.waitid(os.P_PID, child.pid, observe) and time.monotonic() < deadline:
            time.sleep(0.05)
        with suppress(PermissionError):
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()

    def git(self, *args: str | Path, cwd: Path | None = None,
            data: bytes | None = None, reason: str = "missing-object") -> bytes:
        rc, out = self.run(("git", *args), cwd=cwd, data=data)
        require(rc == 0, reason)
        return out

    def remote_git(self, *args: str | Path, reason: str) -> bytes:
        return self.git("-c", "credential.helper=", "-c", "http.followRedirects=false",
                        *args, reason=reason)


def name_text(raw: bytes, *, component: bool = False) -> str:
    try:
        name = raw.decode()
    except UnicodeDecodeError:
        raise Refusal("unsafe-name") from None
    require(name and not any(ord(char) < 32 or 127 <= ord(char) < 160 for char in name),
            "unsafe-name")
    if component:
        require(name not in (".", "..") and "/" not in name, "unsafe-name")
    return name


def oid_value(raw: bytes, reason: str) -> str:
    require(re.fullmatch(OID.encode(), raw), reason)
    return raw.decode("ascii")


def parse_refs(raw: bytes) -> RefListing:
    refs: RefListing = {}
    require(not raw or raw.endswith(b"\n"), "snapshot-mismatch")
    for line in raw.split(b"\n")[:-1]:
        oid, tab, name = line.partition(b"\t")
        require(tab, "snapshot-mismatch")
        ref = name_text(name)
        require(ref.startswith("refs/") and ref not in refs, "snapshot-mismatch")
        refs[ref] = oid_value(oid, "snapshot-mismatch")
    return refs


def render_refs(refs: RefListing) -> bytes:
    return "".join(f"{oid}\t{name}\n" for name, oid in sorted(refs.items())).encode()


def endpoint(session: Session, remote: str) -> None:
    require(not session.git("config", "--list", "--show-scope", reason="endpoint"), "endpoint")
    url = session.remote_git("ls-remote", "--get-url", remote, reason="endpoint")
    require(url == remote.encode() + b"\n", "endpoint")


def live_refs(session: Session, remote: str,
              alter: Callable[[bytes], bytes] | None = None) -> RefListing:
    endpoint(session, remote)
    listing = session.remote_git("ls-remote", "--refs", remote, reason="clone")
    return parse_refs(alter(listing) if alter else listing)


@dataclass
class Introductions:
    blobs: IntroMap = field(default_factory=lambda: defaultdict(list))
    gitlinks: IntroMap = field(default_factory=lambda: defaultdict(list))
    commits: set[str] = field(default_factory=set)
    merges: int = 0


def parse_diff(raw: bytes) -> Introductions:
    result = Introductions()
    require(not raw or raw.endswith(b"\0"), "diff-framing")
    tokens = iter(raw.split(b"\0")[:-1])
    commit = ""
    for token in tokens:
        if re.fullmatch(OID.encode(), token):
            commit = token.decode()
            require(commit not in result.commits, "diff-framing")
            result.commits.add(commit)
            continue
        parents = len(token) - len(token.lstrip(b":"))
        require(commit and parents, "diff-framing")
        fields = token[parents:].split(b" ")
        width = parents + 1
        require(len(fields) == 2 * width + 1, "diff-framing")
        modes, ids = fields[:width], fields[width:2 * width]
        path = next(tokens, None)
        if path is None:
            raise Refusal("diff-framing")
        name = name_text(path)
        new = oid_value(ids[-1], "diff-framing")
        same_content = parents == 1 and ids[0] == ids[-1]
        same_type = (modes[0] == b"160000") == (modes[-1] == b"160000")
        if new == ZERO_OID or (same_content and same_type):
            continue
        kind = modes[-1]
        require(kind in (b"100644", b"100755", b"120000", b"160000"), "tree-mode")
        introductions = result.gitlinks if kind == b"160000" else result.blobs
        introductions[new].append((commit, name))
        if parents > 1 and kind != b"160000":
            result.merges += 1
    return result


def read_inventory(session: Session, mirror: Path) -> dict[str, set[str]]:
    objects = session.git("rev-list", "--objects", "--no-object-names", "--all",
                          "--missing=print", cwd=mirror)
    require(not any(line.startswith(b"?") for line in objects.splitlines()), "missing-object")
    types = session.git("cat-file", "--batch-check=%(objectname) %(objecttype)",
                        cwd=mirror, data=objects)
    typed: dict[str, set[str]] = {kind: set() for kind in ("blob", "tree", "commit", "tag")}
    for line in types.splitlines():
        oid, _, kind = line.partition(b" ")
        require(kind.decode("ascii") in typed, "missing-object")
        typed[kind.decode("ascii")].add(oid_value(oid, "missing-object"))
    require(set(objects.decode().splitlines()) == set().union(*typed.values()),
            "inventory-mismatch")
    return typed


def read_objects(session: Session, repository: Path, ids: set[str]) -> ObjectMap:
    ordered = sorted(ids)
    requests = b"".join(oid.encode() + b"\n" for oid in ordered)
    raw = io.BytesIO(session.git("cat-file", "--batch", data=requests, cwd=repository))
    objects: ObjectMap = {}
    for oid in ordered:
        fields = raw.readline().rstrip(b"\n").split(b" ")
        require(len(fields) == 3 and fields[0] == oid.encode() and fields[2].isdigit(),
                "missing-object")
        size = int(fields[2])
        payload = raw.read(size)
        require(len(payload) == size and raw.read(1) == b"\n", "missing-object")
        objects[oid] = payload
    require(not raw.read(1), "inventory-mismatch")
    return objects


def root_tree(commit: bytes) -> str:
    line = commit.split(b"\n", 1)[0]
    require(line.startswith(b"tree "), "tree-inventory-mismatch")
    return oid_value(line[5:], "tree-inventory-mismatch")


def tag_target(raw: bytes) -> str:
    lines = raw.split(b"\n", 2)
    require(len(lines) == 3, "tag-target")
    pointer, declared = lines[:2]
    require(pointer.startswith(b"object ") and declared == b"type commit", "tag-target")
    return oid_value(pointer[7:], "tag-target")


def tree_entries(data: bytes) -> list[tuple[bytes, str, str]]:
    entries = []
    offset = 0
    while offset < len(data):
        space = data.find(b" ", offset)
        end = data.find(b"\0", space + 1)
        require(space > offset and end > space and end + 21 <= len(data),
                "tree-inventory-mismatch")
        mode = data[offset:space]
        require(mode in (b"100644", b"100755", b"120000", b"40000", b"160000"), "tree-mode")
        entries.append((mode, name_text(data[space + 1:end], component=True),
                        data[end + 1:end + 21].hex()))
        offset = end + 21
    return entries


def tree_names(trees: ObjectMap, commits: ObjectMap) -> tuple[set[str], TreeSelection]:
    seen_trees: set[str] = set()
    seen_paths: set[tuple[str, str]] = set()
    names: set[str] = set()
    lockfiles: TreeSelection = set()
    decoded: dict[str, list[tuple[bytes, str, str]]] = {}
    pending = [(tree, "") for tree in {root_tree(raw) for raw in commits.values()}]
    while pending:
        tree, prefix = pending.pop()
        if (tree, prefix) in seen_paths:
            continue
        seen_paths.add((tree, prefix))
        require(tree in trees, "tree-inventory-mismatch")
        seen_trees.add(tree)
        if tree not in decoded:
            decoded[tree] = tree_entries(trees[tree])
        for mode, component, child in decoded[tree]:
            path = f"{prefix}/{component}" if prefix else component
            names.add(path)
            if path == NPM_LOCK:
                lockfiles.add((mode, child))
            if mode == b"40000":
                pending.append((child, path))
    require(seen_trees == set(trees), "tree-inventory-mismatch")
    return names, lockfiles


@dataclass
class History:
    objects: dict[str, ObjectMap]
    introductions: Introductions
    tag_targets: dict[str, str]
    names: Names
    commit_order: dict[str, int]
    lockfiles: TreeSelection


def read_history(session: Session, mirror: Path, refs: RefListing, tag: str,
                 candidate_oid: str, candidate_raw: bytes,
                 parse: Callable[[bytes], Introductions]) -> History:
    typed = read_inventory(session, mirror)
    for name, oid in refs.items():
        if name.startswith("refs/tags/") and oid in typed["tag"]:
            continue
        require(oid in typed["commit"], "ref-target")
    raw = read_objects(session, mirror, set().union(*typed.values()))
    objects = {kind: {oid: raw[oid] for oid in ids} for kind, ids in typed.items()}
    if candidate_oid != "none":
        objects["tag"][candidate_oid] = candidate_raw
    tags = {oid: tag_target(data) for oid, data in objects["tag"].items()}
    require(set(tags.values()) <= typed["commit"], "tag-target")
    paths, lockfiles = tree_names(objects["tree"], objects["commit"])
    names = {("path", name) for name in paths}
    names.update(("ref", ref) for ref in refs)
    if tag != "none":
        names.add(("ref", f"refs/tags/{tag}"))
    commits = session.git("rev-list", "--all", "--topo-order", "--reverse", cwd=mirror)
    intro = parse(session.git("diff-tree", "--stdin", "-c", "-r", "--root", "--always",
                              "--raw", "--no-renames", "--no-abbrev", "-z",
                              cwd=mirror, data=commits, reason="diff-framing"))
    require(intro.commits == typed["commit"] and set(intro.blobs) == typed["blob"],
            "inventory-mismatch")
    for mode, oid in lockfiles:
        if mode in REGULAR_MODES:
            require(oid in typed["blob"], "missing-object")
            require(any(path == NPM_LOCK for _, path in intro.blobs[oid]), "inventory-mismatch")
    order = {oid_value(line, "inventory-mismatch"): index
             for index, line in enumerate(commits.splitlines())}
    require(set(order) == typed["commit"], "inventory-mismatch")
    return History(objects, intro, tags, sorted(names), order, lockfiles)


def tsv_rows(data: bytes, header: str, reason: str) -> list[tuple[str, ...]]:
    try:
        lines = data.decode().split("\n")
    except UnicodeDecodeError:
        raise Refusal(reason) from None
    require(len(lines) >= 2 and lines[0] == header and lines[-1] == "", reason)
    return [tuple(row.split("\t")) for row in lines[1:-1]]


def read_exceptions(data: bytes) -> set[Coordinate]:
    reason = "exceptions-format"
    exceptions = set()
    for row in tsv_rows(data, "rule\tobject\tline\tcolumn\tclass", reason):
        require(len(row) == 5, reason)
        rule, oid, line, column, disposition = row
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", rule) and re.fullmatch(OID, oid)
                and re.fullmatch(r"[1-9][0-9]{0,8}", line)
                and re.fullmatch(r"[1-9][0-9]{0,8}", column)
                and disposition in EXCEPTION_CLASSES, reason)
        key = (rule, oid, int(line), int(column))
        require(key not in exceptions, reason)
        exceptions.add(key)
    return exceptions


def read_gaps(data: bytes) -> Gaps:
    reason = "gaps-format"
    gaps: Gaps = {}
    for row in tsv_rows(data, "kind\tobject\tcommit\tissue", reason):
        require(len(row) == 4, reason)
        kind, oid, commit, issue = row
        require(kind in GAP_KINDS and re.fullmatch(OID, oid)
                and (commit == "-" or re.fullmatch(OID, commit))
                and (kind != "local-link" or commit != "-")
                and re.fullmatch(r"#[1-9][0-9]{0,8}", issue), reason)
        key = (kind, oid, commit)
        require(key not in gaps, reason)
        gaps[key] = issue
    return gaps


def archive_pin() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(machine)
    key = f"{system}_{arch}"
    if key not in ARCHIVE_PINS:
        raise Refusal("platform")
    return f"gitleaks_{VERSION}_{key}.tar.gz", ARCHIVE_PINS[key]


def cached_archive() -> Path:
    archive, _ = archive_pin()
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return cache / "portsnplugs" / archive


def install_scanner(archive: Path, target: Path, expected: str) -> None:
    try:
        data = archive.read_bytes()
    except OSError:
        raise Refusal("scanner-digest") from None
    require(digest(data) == expected, "scanner-digest")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
            member = bundle.getmember("gitleaks")
            require(member.isfile(), "scanner-digest")
            scanner = bundle.extractfile(member)
            require(scanner is not None, "scanner-digest")
            assert scanner is not None
            with scanner, target.open("xb") as output:
                shutil.copyfileobj(scanner, output)
    except (OSError, KeyError, tarfile.TarError):
        raise Refusal("scanner-digest") from None
    target.chmod(0o700)


def scanner_env(work: Path) -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(work)}


def access_scanner(session: Session, archive: Path | None, override: Path | None,
                   production: bool) -> tuple[Path, str]:
    _, expected = archive_pin()
    if override is None:
        scanner = session.work / "gitleaks"
        install_scanner(archive or cached_archive(), scanner, expected)
    else:
        require(not production, "usage")
        scanner = override.resolve()
    result, out = session.run((scanner, "version"), env=scanner_env(session.work))
    require(result == 0 and out == VERSION.encode() + b"\n", "scanner-version")
    return scanner, expected


def export_bytes(data: bytes) -> bytes:
    nonce = int.from_bytes(os.urandom(14), "big") % 10**32
    newline = b"" if data.endswith(b"\n") or not data else b"\n"
    return PREFIX + data + newline + CANARY_PREFIX + f"{nonce:032}\n".encode()


def content_reason(data: bytes) -> str:
    if b"\0" in data:
        return "binary"
    try:
        data.decode()
    except UnicodeDecodeError:
        return "binary"
    if data.startswith(b"version https://git-lfs.github.com/spec/v1\n"):
        return "lfs"
    return ""


@dataclass(frozen=True)
class Export:
    kind: str
    key: str
    last_line: int
    path_class: str = ""


def path_class(path: str) -> str:
    return next((kind for kind, (_, pattern) in CLASS_PATHS.items() if re.search(pattern, path)),
                "none")


def registry_resolution(value: str) -> bool:
    if not value.startswith(NPM_REGISTRY):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    return url.username is None and url.password is None


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def reject_json_constant(_: str) -> Never:
    raise ValueError


def lockfile_origins(data: bytes, oid: str, approved_link: bool) -> tuple[int, int] | None:
    try:
        parsed = json.loads(data.decode("utf-8"), object_pairs_hook=unique_json_object,
                            parse_constant=reject_json_constant)
    except (ValueError, RecursionError):
        return None
    if (not isinstance(parsed, dict) or type(parsed.get("lockfileVersion")) is not int
            or parsed["lockfileVersion"] != 3 or not isinstance(parsed.get("packages"), dict)):
        return None
    packages = parsed["packages"]
    links = {}
    for key, entry in packages.items():
        if not isinstance(entry, dict) or ("link" in entry and type(entry["link"]) is not bool):
            return None
        if key and entry.get("link") is True:
            links[id(entry)] = key
        elif key and "resolved" not in entry and (oid, key) not in NPM_RESOLUTION_OMISSIONS:
            return None

    _, _, approved_key, approved_target = NPM_LOCAL_LINK
    approved = 0
    invalid = 0
    pending = [parsed]
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
            continue
        if not isinstance(value, dict):
            continue
        pending.extend(value.values())
        if id(value) in links:
            if (approved_link and links[id(value)] == approved_key
                    and value.get("resolved") == approved_target):
                approved += 1
            else:
                invalid += 1
        elif "resolved" in value:
            target = value["resolved"]
            if not isinstance(target, str) or not registry_resolution(target):
                invalid += 1
    return approved, invalid


def classify_lockfiles(history: History, gaps: Gaps, coverage: dict[str, int],
                       log: BinaryIO) -> tuple[bool, dict[str, int]]:
    pending = any(mode not in REGULAR_MODES for mode, _ in history.lockfiles)
    origin_findings = {}
    approved_oid, introduction, _, _ = NPM_LOCAL_LINK
    for oid in sorted({oid for mode, oid in history.lockfiles if mode in REGULAR_MODES}):
        approved_link = (oid == approved_oid
                         and set(history.introductions.blobs[oid]) == {(introduction, NPM_LOCK)}
                         and gaps.get(("local-link", oid, introduction)) == "#62")
        counts = lockfile_origins(history.objects["blob"][oid], oid, approved_link)
        if counts is None:
            pending = True
            continue
        approved, invalid = counts
        coverage["local-links"] += approved
        if invalid:
            origin_findings[oid] = invalid
            log.write(f"unresolved-lockfile-origins {oid} count {invalid}\n".encode())
    if pending:
        log.write(b"pending lockfile-content\n")
    return pending, origin_findings


def exports_for_history(work: Path, history: History, gaps: Gaps,
                        coverage: dict[str, int], log: BinaryIO
                        ) -> tuple[list[dict[str, Export]], bool, bool, dict[str, int]]:
    pending_lockfile, origin_findings = classify_lockfiles(history, gaps, coverage, log)
    manifests: list[dict[str, Export]] = [{}, {}]
    for pass_number in (1, 2):
        (work / f"export{pass_number}").mkdir()

    def write(pass_number: int, name: str, kind: str, key: str,
              content: bytes, scope: str = "") -> None:
        data = export_bytes(content)
        require(len(data) <= MAX_EXPORT, "oversize")
        filename = f"export{pass_number}/{name}"
        path = work / filename
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
        manifests[pass_number - 1][filename] = Export(kind, key, data.count(b"\n"), scope)

    consumed = set()
    unresolved: set[tuple[str, str, str]] = set()

    def check_gap(reason: str, oid: str, commits: set[str]) -> None:
        for commit in commits:
            row = (reason, oid, commit)
            if row in gaps:
                consumed.add(row)
            else:
                unresolved.add(row)

    for oid, locations in history.introductions.gitlinks.items():
        check_gap("gitlink", oid, {commit for commit, _ in locations})
    for kind, directory in (("blob", "b"), ("commit", "c"), ("tag", "t")):
        for oid, content in sorted(history.objects[kind].items()):
            reason = content_reason(content)
            wrapped_size = len(PREFIX) + len(content) + CANARY_WIDTH
            if content and not content.endswith(b"\n"):
                wrapped_size += 1
            if not reason and wrapped_size > MAX_EXPORT:
                reason = "oversize"
            locations = history.introductions.blobs[oid] if kind == "blob" else []
            if reason:
                check_gap(reason, oid, {commit for commit, _ in locations} or {"-"})
            else:
                write(1, f"{directory}/{oid}", kind, oid, content)

            if kind != "blob":
                if not reason:
                    write(2, f"{directory}/{oid}", kind, oid, content)
                continue
            scopes = {path_class(path) for _, path in locations}
            if "p12" in scopes:
                write(2, f"p/{oid}-p12/{CLASS_PATHS['p12'][0]}", "path-rule", oid, b"", "p12")
                scopes.remove("p12")
                scopes.add("none")
            if not reason:
                for scope in sorted(scopes):
                    filename = CLASS_PATHS[scope][0] if scope in CLASS_PATHS else "x.txt"
                    write(2, f"p/{oid}-{scope}/{filename}", kind, oid, content, scope)

    coverage["gaps"] = len(consumed)
    coverage["unresolved-gaps"] = len(unresolved)
    for reason, oid, commit in sorted(unresolved):
        log.write(f"unresolved-gap {reason} {oid} {commit}\n".encode())
    unsupported = sorted({reason for reason, _, _ in unresolved if reason != "gitlink"})
    if unsupported:
        require(not pending_lockfile, "lockfile-content")
        raise Refusal(unsupported[0])
    for index, (_, name) in enumerate(history.names, 1):
        for pass_number in (1, 2):
            write(pass_number, f"n/{index}", "name", str(index), name.encode())
    return manifests, pending_lockfile, bool(unresolved), origin_findings


@dataclass(frozen=True)
class Hit:
    rule: str
    file: str
    line: int
    column: int
    end_line: int
    end_column: int


def read_report(path: Path) -> list[Hit]:
    try:
        report = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise Refusal("scanner-report") from None
    require(isinstance(report, list), "scanner-report")
    hits = []
    for finding in report:
        require(isinstance(finding, dict), "scanner-report")
        rule, file = finding.get("RuleID"), finding.get("File")
        require(isinstance(rule, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", rule)
                and isinstance(file, str), "scanner-report")
        coordinates = [finding.get(key) for key in ("StartLine", "StartColumn",
                                                      "EndLine", "EndColumn")]
        require(all(type(value) is int and 0 <= value <= 99_000 for value in coordinates),
                "scanner-report")
        hits.append(Hit(rule, file, *coordinates))
    return hits


def scan_pass(session: Session, scanner: Path, number: int, config: Path,
              manifest: dict[str, Export]) -> tuple[list[Hit], int]:
    ignore = session.work / "ignore"
    ignore.mkdir(exist_ok=True)
    report = session.work / f"pass-{number}.json"
    rc, _ = session.run(
        (scanner, "dir", f"export{number}", "--config", config, "--gitleaks-ignore-path", ignore,
         "--ignore-gitleaks-allow", "--redact=100", "--max-decode-depth", "5",
         "--max-archive-depth", "0", "--max-target-megabytes", "0", "--report-format", "json",
         "--report-path", report, "--exit-code", "10", "--no-banner"),
        env=scanner_env(session.work),
    )
    require(rc == 10, "scanner-exit")
    by_file: dict[str, list[Hit]] = defaultdict(list)
    for hit in read_report(report):
        require(hit.file in manifest, "unknown-export")
        by_file[hit.file].append(hit)
    findings = []
    canaries = 0
    for file, export in sorted(manifest.items()):
        hits = by_file[file]
        ordinary = [hit for hit in hits if not (hit.rule == CANARY and hit.line == export.last_line)]
        count = len(hits) - len(ordinary)
        require(count > 0, "canary-missing")
        require(count == 1, "canary-count")
        canaries += count
        coords = {(hit.rule, hit.line, hit.column) for hit in ordinary}
        require(len(coords) == len(ordinary), "ambiguous-coordinates")
        findings.extend(ordinary)
    return findings, canaries


def identity_spans(raw: bytes, kind: str) -> dict[int, tuple[int, int]]:
    fields = (b"author", b"committer") if kind == "commit" else (b"tagger",)
    header = raw.split(b"\n\n", 1)[0]
    spans = {}
    for number, line in enumerate(header.split(b"\n"), 1):
        field, _, value = line.partition(b" ")
        if field not in fields:
            continue
        match = re.fullmatch(rb"[^<>\n]*<([^<>\n]+)> [0-9]+ [+-][0-9]{4}", value)
        if match:
            start, end = match.span(1)
            offset = len(field) + 1
            spans[number] = (start + offset, end + offset)
    return spans


def finding_rows(history: History, scans: list[tuple[dict[str, Export], list[Hit]]],
                 exceptions: set[Coordinate], terms: list[bytes], origin_findings: dict[str, int],
                 counts: dict[str, int]) -> list[tuple[object, ...]]:
    name_indices = {name: index for index, name in enumerate(history.names, 1)}
    seen_names: set[tuple[str, str, str]] = set()
    path_findings: dict[tuple[str, str], tuple[int, str, str]] = {}
    seen_content: set[Coordinate] = set()
    used_exceptions: set[Coordinate] = set()
    rows: list[tuple[object, ...]] = []

    def display(kind: str, name: str) -> str:
        if any(term.lower() in name.encode().lower() for term in terms):
            return f"[redacted {kind} {name_indices[kind, name]}]"
        return name

    for oid, count in origin_findings.items():
        for commit, path in history.introductions.blobs[oid]:
            row = (0, "-", "lockfile-origin", oid, 0, 0, commit, display("path", path))
            rows.extend([row] * count)

    for number, (manifest, hits) in enumerate(scans, 1):
        for hit in hits:
            export = manifest[hit.file]
            kind, oid = export.kind, export.key
            if kind == "name":
                name_kind, name = history.names[int(oid) - 1]
                key = (hit.rule, name_kind, name)
                if key not in seen_names:
                    seen_names.add(key)
                    counts["name-findings"] += 1
                    rows.append((number, hit.rule, f"{name_kind}-name", "-", 0, 0, "-",
                                 display(name_kind, name)))
                continue
            if hit.rule == "pkcs12-file":
                require(kind == "path-rule" and hit.line == hit.column == 0, "scanner-report")
                for commit, path in history.introductions.blobs[oid]:
                    if path_class(path) != export.path_class:
                        continue
                    path_key = (hit.rule, path)
                    previous = path_findings.get(path_key)
                    if previous is None or history.commit_order[commit] < history.commit_order[previous[2]]:
                        path_findings[path_key] = (number, oid, commit)
                continue
            line = hit.line - 1
            require(kind != "path-rule" and 1 <= line < export.last_line and hit.column > 0,
                    "scanner-report")
            coord = (hit.rule, oid, line, hit.column)
            if coord in seen_content:
                continue
            seen_content.add(coord)
            if hit.rule == "pp-email" and kind in ("commit", "tag"):
                span = identity_spans(history.objects[kind][oid], kind).get(line)
                if (span and hit.line == hit.end_line and hit.column - 2 >= span[0]
                        and hit.end_column - 1 <= span[1]):
                    counts["identity-emails"] += 1
                    continue
            if coord in exceptions:
                used_exceptions.add(coord)
                counts["excepted"] += 1
            else:
                counts["unexcepted"] += 1
            if kind == "blob":
                for commit, path in history.introductions.blobs[oid]:
                    rows.append((number, hit.rule, kind, oid, line, hit.column, commit,
                                 display("path", path)))
            else:
                commit = oid if kind == "commit" else history.tag_targets[oid]
                rows.append((number, hit.rule, kind, oid, line, hit.column, commit, "-"))

    for (rule, path), (number, oid, commit) in sorted(path_findings.items()):
        rows.append((number, rule, "path-rule", oid, 0, 0, commit, display("path", path)))
    counts["path-rule"] = len(path_findings)
    counts["unused-exceptions"] = len(exceptions - used_exceptions)
    counts["findings"] = sum(counts[key] for key in
                             ("excepted", "unexcepted", "path-rule", "name-findings"))
    return rows


def owner_file(path: Path, session: Session, missing: str) -> bytes:
    try:
        resolved = path.resolve(strict=True)
        with resolved.open("rb") as handle:
            info = os.fstat(handle.fileno())
            require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o044, "terms-mode")
            status, _ = session.run(("git", "rev-parse", "--is-inside-work-tree"),
                                    cwd=resolved.parent)
            require(status != 0, "terms-worktree")
            return handle.read()
    except OSError:
        raise Refusal(missing) from None


def owner_terms(path: Path, session: Session) -> list[bytes]:
    raw = owner_file(path, session, "terms-format")
    terms = [part.strip(b" \t\r") for part in raw.removesuffix(b"\n").split(b"\n")] if raw else []
    require(terms, "terms-empty")
    try:
        sized = all(len(term.decode()) >= 3 and b"\0" not in term for term in terms)
    except UnicodeDecodeError:
        sized = False
    require(sized, "terms-format")
    return terms


def read_dispositions(data: bytes, header: str, term_count: int) -> set[tuple[str, ...]]:
    reason = "dispositions-format"
    require(data.startswith(b"terms-sha256 "), reason)
    first = data.split(b"\n", 1)[0]
    require(re.fullmatch(rb"terms-sha256 [0-9a-f]{64}", first), reason)
    require(first == header.encode(), "terms-changed")
    shapes = {
        "content": (OID, r".+", OID),
        "content-reuse": (OID, r".+"),
        "path": (r".+",),
        "ref": (r"refs/.+",),
        "commit": (OID,),
        "tag": (OID,),
        "identity": (),
    }
    rows = set()
    for row in tsv_rows(data, header, reason):
        require(len(row) >= 3, reason)
        kind, term, *fields, disposition = row
        require(kind in shapes and disposition in DISPOSITION_CLASSES
                and re.fullmatch(r"[1-9][0-9]{0,8}", term)
                and int(term) <= term_count, reason)
        pattern = shapes[kind]
        require(len(fields) == len(pattern)
                and all(re.fullmatch(rule, field) for rule, field in zip(pattern, fields)),
                reason)
        require(row[:-1] not in rows, reason)
        rows.add(row[:-1])
    return rows


def term_rows(history: History, terms: list[bytes],
              dispositions: set[tuple[str, ...]]) -> list[tuple[object, ...]]:
    rows: list[tuple[object, ...]] = []
    for number, term in enumerate(terms, 1):
        index = str(number)
        literal = term.lower()
        for kind, name in history.names:
            if literal in name.encode().lower():
                status = "dispositioned " + kind if (kind, index, name) in dispositions else \
                    "undispositioned"
                rows.append((number, kind, "-", 0, "-", name, status))
        for kind in ("blob", "commit", "tag"):
            for oid, data in sorted(history.objects[kind].items()):
                if literal not in data.lower():
                    continue
                identity = identity_spans(data, kind) if kind != "blob" else {}
                for line_number, raw_line in enumerate(data.split(b"\n"), 1):
                    line = raw_line.lower()
                    if literal not in line:
                        continue
                    if kind == "blob":
                        for commit, path in history.introductions.blobs[oid]:
                            status = "undispositioned"
                            if ("content", index, oid, path, commit) in dispositions:
                                status = "dispositioned content"
                            elif ("content-reuse", index, oid, path) in dispositions:
                                status = "dispositioned content-reuse"
                            rows.append((number, "content", oid, line_number, commit, path, status))
                        continue
                    status = "undispositioned"
                    span = identity.get(line_number)
                    if (kind, index, oid) in dispositions:
                        status = "dispositioned " + kind
                    elif span and ("identity", index) in dispositions:
                        start, end = span
                        first, last = line.find(literal), line.rfind(literal)
                        if start <= first and last + len(literal) <= end:
                            status = "dispositioned identity"
                    rows.append((number, kind, oid, line_number, "-", "-", status))
    return rows


def check_terms(session: Session, private: Path, history: History,
                terms: list[bytes], dispositions_path: Path | None,
                counts: dict[str, int]) -> None:
    header = f"terms-sha256 {digest(b'\n'.join(terms))}"
    write_record(private / "terms-header.txt", (header + "\n").encode())
    status = ""
    dispositions: set[tuple[str, ...]] = set()
    try:
        require(dispositions_path is not None, "dispositions-missing")
        assert dispositions_path is not None
        data = owner_file(dispositions_path, session, "dispositions-missing")
        dispositions = read_dispositions(data, header, len(terms))
    except Refusal as refusal:
        status = str(refusal)
    rows = term_rows(history, terms, dispositions)
    write_rows(private / "terms-private.tsv", rows)
    counts["lines"] = len(terms)
    counts["locations"] = len(rows)
    counts["undispositioned"] = sum(row[-1] == "undispositioned" for row in rows)
    counts["dispositioned"] = len(rows) - counts["undispositioned"]
    require(not status, status)


def count_fields(fields: str) -> dict[str, int]:
    return dict.fromkeys(fields.split(), 0)


def count_line(label: str, counts: dict[str, int]) -> str:
    return label + "".join(f" {key} {value}" for key, value in counts.items())


def count_regex(fields: str) -> str:
    return "".join(f" {key} (?P<{key.replace('-', '_')}>{COUNT})" for key in fields.split())


RECEIPT = re.compile(
    rf"revision (?P<commit>{OID}) tree (?P<tree>{OID}) mode (?P<mode>production|test)\n"
    rf"candidate tag (?P<tag>{TAG}|none) object (?P<tag_oid>{OID}|none)"
    r" published-before-check (?P<published>yes|no)\n"
    rf"remote (?P<remote>{re.escape(PUBLIC_URL)}|file://[^\x00-\x20\x7f]{{1,2048}})"
    rf" snapshot refs (?P<snapshot_refs>{COUNT}) sha256 (?P<snapshot_hash>{SHA})\n"
    rf"scanner gitleaks {re.escape(VERSION)} archive-sha256 {SHA}"
    + "".join(f" {field} {SHA}" for field in POLICY_HASHES) + "\n"
    + "coverage" + count_regex(COVERAGE_FIELDS) + "\n"
    + rf"canaries (?P<canary_expected>{COUNT}) (?P<canary_found>{COUNT})\n"
    + "secrets" + count_regex(SECRET_FIELDS) + "\n"
    + r"terms mode (?P<terms_mode>owner|none)" + count_regex(TERM_FIELDS) + "\n"
    + rf"time {CLOCK}\n"
    + r"result (?P<result>clean|finding|incomplete) reason (?P<reason>[a-z0-9-]{1,40})"
    + r" exit (?P<exit>[012])\n"
)


def validate_remote_mode(remote: str, production: bool, reason: str) -> None:
    if production:
        require(remote == PUBLIC_URL, reason)
    else:
        require(re.fullmatch(r"file://[^\x00-\x20\x7f]{1,2048}", remote), reason)


def parse_receipt(data: bytes, reason: str) -> dict[str, str]:
    try:
        match = RECEIPT.fullmatch(data.decode())
    except UnicodeDecodeError:
        raise Refusal(reason) from None
    if match is None:
        raise Refusal(reason)
    receipt = match.groupdict()
    validate_remote_mode(receipt["remote"], receipt["mode"] == "production", reason)
    return receipt


def check_invariants(receipt: dict[str, str], reason: str) -> None:
    def count(key: str) -> int:
        return int(receipt[key])

    require(count("findings") == sum(count(key) for key in
                                    ("excepted", "unexcepted", "path_rule", "name_findings")),
            reason)
    require(count("locations") == count("dispositioned") + count("undispositioned"), reason)
    require((receipt["tag"] == "none") == (receipt["tag_oid"] == "none"), reason)
    require(receipt["tag"] != "none" or receipt["published"] == "no", reason)
    require(receipt["terms_mode"] == "owner" or not any(count(key) for key in TERM_FIELDS.split()),
            reason)
    has_findings = any(count(key) for key in
                       ("unexcepted", "path_rule", "name_findings", "undispositioned"))
    status = (receipt["result"], receipt["reason"], receipt["exit"])
    if status == ("clean", "none", "0"):
        require(not has_findings and count("canary_expected") == count("canary_found")
                and count("exports") == count("canary_expected")
                and count("refs") == count("snapshot_refs")
                and count("unresolved_gaps") == 0, reason)
    elif status == ("finding", "none", "1"):
        require(has_findings, reason)
    else:
        require(status[0] == "incomplete" and status[1] in REASONS and status[2] == "2", reason)


@dataclass
class Receipt:
    remote: str
    production: bool
    terms_mode: str
    commit: str = ZERO_OID
    tree: str = ZERO_OID
    tag: str = "none"
    tag_oid: str = "none"
    published: bool = False
    refs: int = 0
    snapshot_hash: str = ZERO_SHA
    archive_hash: str = ZERO_SHA
    policy_hashes: tuple[str, ...] = (ZERO_SHA,) * 4
    coverage: dict[str, int] = field(default_factory=lambda: count_fields(COVERAGE_FIELDS))
    secrets: dict[str, int] = field(default_factory=lambda: count_fields(SECRET_FIELDS))
    terms: dict[str, int] = field(default_factory=lambda: count_fields(TERM_FIELDS))
    canaries: int = 0

    def render(self, result: str, reason: str, status: int) -> bytes:
        mode = "production" if self.production else "test"
        published = "yes" if self.published else "no"
        policy = " ".join(f"{key} {value}" for key, value in zip(POLICY_HASHES, self.policy_hashes))
        lines = [
            f"revision {self.commit} tree {self.tree} mode {mode}",
            f"candidate tag {self.tag} object {self.tag_oid} published-before-check {published}",
            f"remote {self.remote} snapshot refs {self.refs} sha256 {self.snapshot_hash}",
            f"scanner gitleaks {VERSION} archive-sha256 {self.archive_hash} {policy}",
            count_line("coverage", self.coverage),
            f"canaries {self.coverage['exports']} {self.canaries}",
            count_line("secrets", self.secrets),
            count_line(f"terms mode {self.terms_mode}", self.terms),
            f"time {timestamp()}",
            f"result {result} reason {reason} exit {status}",
        ]
        data = ("\n".join(lines) + "\n").encode()
        check_invariants(parse_receipt(data, "unsafe-output"), "unsafe-output")
        return data


@dataclass
class Hooks:
    parse: Callable[[bytes], Introductions] = parse_diff
    ls_remote_output: Callable[[bytes], bytes] | None = None
    git_env_extra: Callable[[dict[str, str]], None] | None = None
    after_clone: Callable[[Path], None] | None = None
    between_clone_and_list: Callable[[str], None] | None = None
    before_scan: Callable[[Path], None] | None = None
    fail_at: Callable[[str], None] | None = None


def inspect_candidate(session: Session, checkout: Path, receipt: Receipt,
                      tag: str | None) -> bytes:
    clean = session.git("status", "--porcelain=v1", "--untracked-files=all",
                        "--ignore-submodules=none", cwd=checkout, reason="checkout-dirty")
    require(not clean, "checkout-dirty")
    require(session.git("rev-parse", "--is-shallow-repository", cwd=checkout) == b"false\n",
            "shallow")
    grafts = session.git("rev-parse", "--path-format=absolute", "--git-path", "info/grafts",
                         cwd=checkout).removesuffix(b"\n")
    require(not Path(os.fsdecode(grafts)).exists(), "grafts")
    receipt.commit = oid_value(session.git("rev-parse", "HEAD", cwd=checkout).strip(), "tag-peel")
    receipt.tree = oid_value(session.git("rev-parse", "HEAD^{tree}", cwd=checkout).strip(), "tag-peel")
    if tag is None:
        return b""
    require(re.fullmatch(TAG, tag), "tag-name")
    ref = f"refs/tags/{tag}"
    oid = oid_value(session.git("show-ref", "--hash", "--verify", ref,
                                cwd=checkout, reason="tag-missing").strip(), "tag-missing")
    require(session.git("cat-file", "-t", oid, cwd=checkout) == b"tag\n", "tag-lightweight")
    raw = read_objects(session, checkout, {oid})[oid]
    require(tag_target(raw) == receipt.commit, "tag-peel")
    receipt.tag, receipt.tag_oid = tag, oid
    return raw


def open_snapshot(session: Session, receipt: Receipt, private: Path,
                  hooks: Hooks) -> tuple[Path, RefListing]:
    endpoint(session, receipt.remote)
    mirror = session.work / "mirror.git"
    session.remote_git("clone", "--quiet", "--mirror", "--template=", receipt.remote, mirror,
                       reason="clone")
    if hooks.after_clone is not None:
        hooks.after_clone(mirror)
    if hooks.between_clone_and_list is not None:
        hooks.between_clone_and_list(receipt.remote)
    refs = live_refs(session, receipt.remote, hooks.ls_remote_output)
    require(refs, "snapshot-mismatch")
    require(not any(ref.startswith("refs/replace/") for ref in refs), "replace-ref")
    mirror_refs = session.git("for-each-ref", "--format=%(objectname)%09%(refname)", cwd=mirror)
    require(parse_refs(mirror_refs) == refs, "snapshot-mismatch")
    require(not (mirror / "shallow").exists(), "shallow")
    require(not (mirror / "info/grafts").exists(), "grafts")
    raw = render_refs(refs)
    write_record(private / "snapshot.tsv", raw)
    receipt.refs = len(refs)
    receipt.snapshot_hash = digest(raw)
    return mirror, refs


def check_reachable(session: Session, mirror: Path, refs: RefListing,
                    receipt: Receipt, history: History) -> None:
    if receipt.tag == "none":
        require(receipt.commit in history.objects["commit"], "head-not-in-snapshot")
        return
    advertised = refs.get(f"refs/tags/{receipt.tag}")
    master = refs.get("refs/heads/master")
    if advertised is None:
        require(receipt.commit == master, "head-not-master")
    else:
        require(advertised == receipt.tag_oid, "tag-published-mismatch")
        require(master is not None, "head-not-master")
        assert master is not None
        session.git("merge-base", "--is-ancestor", receipt.commit, master, cwd=mirror,
                    reason="head-not-master")
        receipt.published = True


def collect(session: Session, checkout: Path, private: Path, receipt: Receipt,
            tag: str | None, terms_path: Path | None, dispositions: Path | None,
            archive: Path | None, scanner: Path | None, policy: Path, hooks: Hooks) -> int:
    if hooks.git_env_extra is not None:
        hooks.git_env_extra(session.env)
    if hooks.fail_at is not None:
        hooks.fail_at("checkout")
    candidate = inspect_candidate(session, checkout, receipt, tag)
    files = [policy / name for name in POLICY_FILES]
    rules, project, exceptions_data, gaps_data = [file.read_bytes() for file in files]
    receipt.policy_hashes = tuple(digest(data) for data in (rules, project, exceptions_data, gaps_data))
    exceptions = read_exceptions(exceptions_data)
    gaps = read_gaps(gaps_data)
    terms = owner_terms(terms_path, session) if terms_path is not None else []
    mirror, refs = open_snapshot(session, receipt, private, hooks)
    if tag is not None:
        master = refs.get("refs/heads/master")
        advertised = refs.get(f"refs/tags/{tag}")
        if advertised is None:
            require(master == receipt.commit, "head-not-master")
        else:
            require(advertised == receipt.tag_oid, "tag-published-mismatch")
    history = read_history(session, mirror, refs, receipt.tag, receipt.tag_oid, candidate, hooks.parse)
    check_reachable(session, mirror, refs, receipt, history)
    receipt.coverage.update({
        "commits": len(history.objects["commit"]), "tags": len(history.objects["tag"]),
        "trees": len(history.objects["tree"]), "blobs": len(history.objects["blob"]),
        "introductions": sum(map(len, history.introductions.blobs.values())),
        "merge-introductions": history.introductions.merges, "names": len(history.names),
        "refs": len(refs),
    })
    executable, receipt.archive_hash = access_scanner(session, archive, scanner, receipt.production)
    for number, data in enumerate((rules, project), 1):
        (session.work / f"config-{number}.toml").write_bytes(data)
    manifests, pending_lockfile, pending_gitlink, origin_findings = exports_for_history(
        session.work, history, gaps, receipt.coverage, session.log
    )
    receipt.secrets["unexcepted"] = receipt.secrets["findings"] = sum(origin_findings.values())
    receipt.coverage["exports"] = sum(map(len, manifests))
    if hooks.before_scan is not None:
        hooks.before_scan(session.work)
    scans = []
    for number, manifest in enumerate(manifests, 1):
        hits, count = scan_pass(session, executable, number, session.work / f"config-{number}.toml",
                                manifest)
        scans.append((manifest, hits))
        receipt.canaries += count
    rows = finding_rows(history, scans, exceptions, terms, origin_findings, receipt.secrets)
    write_rows(private / "findings.tsv", rows)
    if terms:
        check_terms(session, private, history, terms, dispositions, receipt.terms)
    require(not pending_lockfile, "lockfile-content")
    require(not pending_gitlink, "gitlink")
    return int(any(receipt.secrets[key] for key in ("unexcepted", "path-rule", "name-findings"))
               or receipt.terms["undispositioned"] > 0)


def failure_code(error: Exception, log: BinaryIO | None = None) -> str:
    if log is not None:
        import traceback

        log.write("".join(traceback.format_exception(error)).encode(errors="backslashreplace"))
    if isinstance(error, Refusal):
        reason = str(error)
        return reason if reason in REASONS else "internal"
    if isinstance(error, Interrupted):
        return "interrupted"
    print(type(error).__name__)
    return "internal"


def run_check(run: Path, *, checkout: Path | None = None, tag: str | None = None,
              terms: Path | None = None, dispositions: Path | None = None,
              archive: Path | None = None, remote: str = PUBLIC_URL, production: bool = True,
              work_root: Path | None = None, scanner: Path | None = None,
              policy: Path = POLICY, hooks: Hooks | None = None) -> int:
    receipt = Receipt(remote, production, "owner" if terms is not None else "none")
    try:
        validate_run(run, empty=True)
        validate_remote_mode(remote, production, "unsafe-output")
        require(not production or (hooks is None and scanner is None), "usage")
        require(terms is not None or dispositions is None, "usage")
        private = run / "private"
        private.mkdir(mode=0o700)
        with open(private / "error.log", "ab", buffering=0, opener=private_opener) as log:
            try:
                with sessions(work_root, log) as session:
                    cwd = checkout or Path.cwd()
                    top = session.git("rev-parse", "--show-toplevel", cwd=cwd,
                                      reason="checkout-dirty")
                    status = collect(session, Path(os.fsdecode(top.removesuffix(b"\n"))), private,
                                     receipt, tag, terms, dispositions, archive, scanner, policy,
                                     hooks or Hooks())
                result, reason = ("clean" if status == 0 else "finding"), "none"
            except Exception as error:
                result, reason, status = "incomplete", failure_code(error, log), 2
        data = receipt.render(result, reason, status)
        write_record(run / "receipt.txt", data)
        print(data.decode(), end="")
        print(f"{result}: {reason}")
        return status
    except Exception as error:
        return print_refusal(failure_code(error))


def private_opener(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def print_refusal(reason: str) -> int:
    print(f"incomplete: {reason}")
    return 2


def pre_pattern(approved: str, oid: str) -> re.Pattern[bytes]:
    return re.compile(
        rf"confirm pre receipt-sha256 {approved} tag-object {oid} result ok exit 0 time {CLOCK}\n"
        .encode()
    )


def confirm_record(session: Session, run: Path, approved: str, stage: str, remote: str,
                   production: bool, checkout: Path) -> bytes:
    mode = "production" if production else "test"
    into = run / "confirm.txt"
    previous = into.read_bytes() if into.exists() else b""
    expected_code = "confirm-exists" if stage == "pre" else "confirm-sequence"
    require(re.fullmatch(SHA, approved), "receipt-digest")
    if previous or stage == "post":
        require(pre_pattern(approved, OID).fullmatch(previous), expected_code)
    data = (run / "receipt.txt").read_bytes()
    require(digest(data) == approved, "receipt-digest")
    receipt = parse_receipt(data, "receipt-format")
    oid, tag = receipt["tag_oid"], receipt["tag"]
    if previous:
        require(pre_pattern(approved, oid).fullmatch(previous), expected_code)
    check_invariants(receipt, "receipt-invariant")
    require(receipt["mode"] == mode and receipt["result"] == "clean" and tag != "none"
            and receipt["terms_mode"] == "owner" and int(receipt["lines"]) > 0,
            "receipt-not-release")
    require(receipt["remote"] == remote and (not production or remote == PUBLIC_URL), "remote")
    snapshot = (run / "private/snapshot.tsv").read_bytes()
    require(digest(snapshot) == receipt["snapshot_hash"], "snapshot-hash")
    refs = parse_refs(snapshot)
    require(render_refs(refs) == snapshot, "receipt-invariant")
    ref = f"refs/tags/{tag}"
    published = receipt["published"] == "yes"
    require(refs.get(ref) == (oid if published else None), "receipt-invariant")
    top = session.git("rev-parse", "--show-toplevel", cwd=checkout, reason="local-tag")
    local = Path(os.fsdecode(top.removesuffix(b"\n")))
    for revision, key in ((ref, "tag_oid"), (ref + "^{commit}", "commit"), (ref + "^{tree}", "tree")):
        target = session.git("rev-parse", "--verify", revision, cwd=local, reason="local-tag")
        require(target == receipt[key].encode() + b"\n", "local-tag")
    live = live_refs(session, remote)
    expected = refs if published else refs | {ref: oid}
    if stage == "pre":
        require(live == refs or live == expected, "snapshot-drift")
        pre = previous or (
            f"confirm pre receipt-sha256 {approved} tag-object {oid} result ok exit 0 "
            f"time {timestamp()}\n".encode()
        )
        handoff = f"tag {tag} object {oid}\n".encode()
        require(pre_pattern(approved, oid).fullmatch(pre)
                and re.fullmatch(rf"tag {TAG} object {OID}\n".encode(), handoff), "unsafe-output")
        write_record(run / "push-input.txt", handoff)
        if not previous:
            write_record(into, pre)
        return pre
    require(live.get(ref) == oid, "readback-tag")
    require(live == expected, "readback-drift")
    case = "published-before-check" if published else "fresh"
    post = (f"confirm post receipt-sha256 {approved} tag-object {oid} case {case} drift 0 "
            f"result ok exit 0 time {timestamp()}\n".encode())
    require(re.fullmatch(
        (rf"confirm post receipt-sha256 {SHA} tag-object {OID} case (?:fresh|published-before-check)"
         rf" drift 0 result ok exit 0 time {CLOCK}\n").encode(), post), "unsafe-output")
    write_record(into, previous + post)
    return post


def confirm(run: Path, receipt_sha256: str, stage: str, *, remote: str = PUBLIC_URL,
            production: bool = True, checkout: Path | None = None,
            work_root: Path | None = None) -> int:
    try:
        validate_run(run, empty=False)
        require(stage in ("pre", "post"), "usage")
        with open(run / "private/error.log", "ab", buffering=0, opener=private_opener) as log:
            try:
                with sessions(work_root, log) as session:
                    record = confirm_record(session, run, receipt_sha256, stage, remote, production,
                                            checkout or Path.cwd())
            except Exception as error:
                return print_refusal(failure_code(error, log))
        print(record.decode(), end="")
        return 0
    except Exception as error:
        return print_refusal(failure_code(error))


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        raise Refusal("usage")


def main() -> int:
    parser = Parser(allow_abbrev=False)
    modes = parser.add_subparsers(dest="command", required=True)
    check = modes.add_parser("check", allow_abbrev=False)
    candidate = check.add_mutually_exclusive_group(required=True)
    candidate.add_argument("--tag")
    candidate.add_argument("--no-tag", action="store_true")
    check.add_argument("--terms", type=Path)
    check.add_argument("--dispositions", type=Path)
    check.add_argument("--scanner-archive", type=Path)
    confirmation = modes.add_parser("confirm", allow_abbrev=False)
    confirmation.add_argument("--stage", required=True, choices=("pre", "post"))
    confirmation.add_argument("--receipt-sha256", required=True)
    for mode in (check, confirmation):
        mode.add_argument("--run", required=True, type=Path)
    try:
        args = parser.parse_args()
    except Refusal as error:
        return print_refusal(str(error))
    if args.command == "confirm":
        return confirm(args.run, args.receipt_sha256, args.stage)
    return run_check(args.run, tag=args.tag, terms=args.terms, dispositions=args.dispositions,
                     archive=args.scanner_archive)


if __name__ == "__main__":
    raise SystemExit(main())
