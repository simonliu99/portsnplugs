"""Check the project's locked dependencies against the live OSV service."""

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ROOT = Path(__file__).resolve().parents[1]
VERSION = "2.7.1"
RELEASE = f"https://github.com/google/osv-scanner/releases/download/v{VERSION}"
DIGESTS = {
    "darwin_amd64": "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    "darwin_arm64": "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    "linux_amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    "linux_arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
}
DOWNLOAD_TIMEOUT = 90
SCAN_TIMEOUT = 90
PACIFIC = "America/Los_Angeles"
LOCKS = {
    Path("hub/requirements.lock"): "PyPI",
    Path("hub/requirements-dev.lock"): "PyPI",
    Path("web/package-lock.json"): "npm",
}
CANARY_PIN = ("h11", "0.14.0")
CANARY_ID = "GHSA-vqfr-h8mv-ghfj"
CANARY_ERROR = "advisory backend returned no canary finding"
PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)")
# The runtime lock pins every package with SHA-256 hashes for the image's hash-checking install.
HASHED_LOCKS = {Path("hub/requirements.lock")}
HASH_OPTION = re.compile(r"--hash=sha256:[0-9a-f]{64}")

type Pin = tuple[str, str]
type ExceptionKey = tuple[str, str, str]


class CheckError(Exception):
    """An advisory check could not establish a valid result."""


@dataclass(frozen=True)
class Advisory:
    ids: tuple[str, ...]
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class ExceptionEntry:
    reason: str
    expires: date


def package_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def object_value(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CheckError(f"{label} must be an object")
    return value


def list_value(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise CheckError(f"{label} must be a list")
    return value


def string_value(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CheckError(f"{label} must be a nonblank string")
    return value


def npm_pins(lock: Path) -> set[Pin]:
    document = object_value(json.loads(lock.read_text(encoding="utf-8")), str(lock))
    if document.get("lockfileVersion") != 3:
        raise CheckError(f"{lock} requires npm lockfile version 3")
    packages = object_value(document.get("packages"), f"{lock} packages")
    pins = set()
    for location, value in packages.items():
        if not location:
            continue
        prefix, separator, name = location.rpartition("node_modules/")
        if not separator or (prefix and not prefix.endswith("/")):
            raise CheckError(f"{lock} has an unsupported package path {location}")
        entry = object_value(value, f"{lock} entry {location}")
        if entry.get("link"):
            raise CheckError(f"{lock} has an unsupported linked package {location}")
        pins.add((
            string_value(entry.get("name", name), f"{lock} {location} name"),
            string_value(entry.get("version"), f"{lock} {location} version"),
        ))
    return pins


def requirement_lines(lock: Path) -> list[tuple[int, str]]:
    """Join pip continuation lines; comments and blank lines may not continue a requirement."""
    lines: list[tuple[int, str]] = []
    start = 0
    parts: list[str] = []
    for number, raw in enumerate(lock.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not parts:
            if not line or line.startswith("#"):
                continue
            start = number
        elif not line or line.startswith("#"):
            raise CheckError(f"{lock}:{number} interrupts the continued requirement from line {start}")
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        lines.append((start, " ".join(parts)))
        parts = []
    if parts:
        raise CheckError(f"{lock}:{start} ends with a line continuation")
    return lines


def python_pins(lock: Path, *, hashed: bool = False) -> set[Pin]:
    pins = set()
    for number, line in requirement_lines(lock):
        requirement, *options = line.split()
        match = PIN.fullmatch(requirement)
        if match is None:
            raise CheckError(f"{lock}:{number} must contain an exact Python pin")
        for option in options:
            if not hashed or HASH_OPTION.fullmatch(option) is None:
                raise CheckError(f"{lock}:{number} has an unsupported requirement option {option!r}")
        if hashed and not options:
            raise CheckError(f"{lock}:{number} must give a SHA-256 hash for {requirement}")
        name, version = match.groups()
        pins.add((package_name("PyPI", name), version))
    return pins


def inventory(lock: Path, ecosystem: str, *, hashed: bool = False) -> set[Pin]:
    pins = python_pins(lock, hashed=hashed) if ecosystem == "PyPI" else npm_pins(lock)
    if not pins:
        raise CheckError(f"{lock} contains no package pins")
    return pins


def load_exceptions(path: Path, today: date) -> dict[ExceptionKey, ExceptionEntry]:
    with path.open("rb") as file:
        config = tomllib.load(file)
    if set(config) != {"exceptions"}:
        raise CheckError("advisory allowlist requires an exceptions list")
    entries = {}
    for index, value in enumerate(list_value(config["exceptions"], "exceptions"), 1):
        entry = object_value(value, f"advisory exception {index}")
        fields = ("ecosystem", "package", "advisory")
        label = " / ".join(str(entry.get(field, "?")) for field in fields)
        try:
            if set(entry) != {*fields, "reason", "expires"}:
                raise CheckError("requires ecosystem, package, advisory, reason, and expires")
            ecosystem, name, advisory = (
                string_value(entry[field], field) for field in fields
            )
            if ecosystem not in {"PyPI", "npm"}:
                raise CheckError("ecosystem must be PyPI or npm")
            if any(re.search(r"\s", field) for field in (name, advisory)):
                raise CheckError("package and advisory must be single tokens")
            reason = string_value(entry["reason"], "reason")
            expires = entry["expires"]
            if type(expires) is not date:
                raise CheckError("expires must be a TOML date")
            if today >= expires:
                raise CheckError(f"expired on {expires}")
            key = (ecosystem, package_name(ecosystem, name), advisory)
            if key in entries:
                raise CheckError("duplicate exception")
        except CheckError as error:
            raise CheckError(f"advisory exception {label}: {error}") from error
        entries[key] = ExceptionEntry(reason, expires)
    return entries


def reported_advisories(row: dict[str, Any], label: str) -> tuple[Advisory, ...]:
    vulnerabilities = list_value(row.get("vulnerabilities", []), f"{label} vulnerabilities")
    ids = {
        string_value(object_value(value, label).get("id"), f"{label} advisory ID")
        for value in vulnerabilities
    }
    groups = []
    for value in list_value(row.get("groups", []), f"{label} groups"):
        group = object_value(value, f"{label} group")
        group_ids = tuple(
            string_value(item, label) for item in list_value(group.get("ids"), f"{label} IDs")
        )
        aliases = tuple(
            string_value(item, label)
            for item in list_value(group.get("aliases", []), f"{label} aliases")
        )
        if not group_ids:
            raise CheckError(f"{label} advisory group has no IDs")
        groups.append(Advisory(group_ids, aliases))
    if ids != {item for group_record in groups for item in group_record.ids}:
        raise CheckError(f"{label} advisory groups disagree with the vulnerability records")
    return tuple(groups)


def reported_pins(source: dict[str, Any], ecosystem: str, label: str) -> dict[Pin, list[Advisory]]:
    pins: dict[Pin, list[Advisory]] = {}
    for value in list_value(source.get("packages"), f"{label} packages"):
        row = object_value(value, f"{label} package row")
        package = object_value(row.get("package"), f"{label} package")
        if package.get("ecosystem") != ecosystem:
            raise CheckError(f"{label} expected a {ecosystem} package")
        pin = (
            package_name(ecosystem, string_value(package.get("name"), f"{label} package name")),
            string_value(package.get("version"), f"{label} package version"),
        )
        pins.setdefault(pin, []).extend(reported_advisories(row, f"{label} {pin[0]}=={pin[1]}"))
    return pins


def read_report(
    report: Path, raw_exit: int, root: Path, canary: Path
) -> dict[Path, dict[Pin, list[Advisory]]]:
    if raw_exit == 0:
        raise CheckError(CANARY_ERROR)
    if raw_exit != 1:
        raise CheckError(f"OSV-Scanner exited {raw_exit}")
    document = object_value(json.loads(report.read_text(encoding="utf-8")), "OSV report")
    sources = {}
    for value in list_value(document.get("results"), "OSV report results"):
        result = object_value(value, "OSV result")
        source = object_value(result.get("source"), "OSV source")
        name = Path(string_value(source.get("path"), "OSV source path"))
        if source.get("type") != "lockfile" or name in sources:
            raise CheckError(f"unexpected or duplicate OSV lockfile source {name}")
        sources[name] = result

    if canary not in sources:
        raise CheckError(CANARY_ERROR)
    canary_pins = reported_pins(sources.pop(canary), "PyPI", str(canary))
    if canary_pins.keys() != {CANARY_PIN} or not any(
        CANARY_ID in (*group.ids, *group.aliases) for group in canary_pins[CANARY_PIN]
    ):
        raise CheckError(CANARY_ERROR)

    project = {}
    for lock, ecosystem in LOCKS.items():
        source_path = root / lock
        if source_path not in sources:
            raise CheckError(f"OSV report is missing {lock}")
        pins = reported_pins(sources.pop(source_path), ecosystem, str(lock))
        expected = inventory(source_path, ecosystem, hashed=lock in HASHED_LOCKS)
        if pins.keys() != expected:
            missing = sorted(expected - pins.keys())
            extra = sorted(pins.keys() - expected)
            raise CheckError(f"{lock} inventory mismatch: missing {missing}, unexpected {extra}")
        project[lock] = pins
    if sources:
        raise CheckError(f"unexpected OSV report sources: {', '.join(map(str, sources))}")
    return project


def apply_policy(
    project: dict[Path, dict[Pin, list[Advisory]]],
    exceptions: dict[ExceptionKey, ExceptionEntry],
) -> bool:
    blocked = False
    for lock, pins in project.items():
        ecosystem = LOCKS[lock]
        print(f"{lock}: matched {len(pins)} distinct {ecosystem} package versions")
        for (name, version), advisories in sorted(pins.items()):
            for group in advisories:
                identifiers = ", ".join(group.ids)
                finding = f"{lock}: {ecosystem} {name}=={version} {identifiers}"
                matching = [
                    (advisory, exceptions[(ecosystem, name, advisory)])
                    for advisory in dict.fromkeys((*group.ids, *group.aliases))
                    if (ecosystem, name, advisory) in exceptions
                ]
                if matching:
                    for advisory, exception in matching:
                        print(
                            f"allowed {finding} via {advisory} "
                            f"(expires {exception.expires}): {exception.reason}"
                        )
                else:
                    print(f"blocked {finding}")
                    blocked = True
    return blocked


def download_scanner(run: Path) -> Path:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    target = f"{system}_{arch}"
    if target not in DIGESTS:
        raise CheckError(f"unsupported OSV-Scanner platform {system}/{machine}")
    scanner = run / "osv-scanner"
    subprocess.run(
        [
            "curl", "--disable", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https", "--max-time", str(DOWNLOAD_TIMEOUT),
            "--output", str(scanner), f"{RELEASE}/osv-scanner_{target}",
        ],
        check=True,
        timeout=DOWNLOAD_TIMEOUT + 5,
    )
    with scanner.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != DIGESTS[target]:
        raise CheckError(f"OSV-Scanner v{VERSION} SHA-256 mismatch for {target}")
    scanner.chmod(0o700)
    return scanner


def scanner_versions(scanner: Path) -> tuple[str, str]:
    result = subprocess.run(
        [str(scanner), "--version"], check=True, capture_output=True, text=True, timeout=10
    )
    versions = dict(re.findall(r"^(osv-scanner|osv-scalibr) version: (\S+)$", result.stdout, re.M))
    if versions.get("osv-scanner") != VERSION or "osv-scalibr" not in versions:
        raise CheckError("unexpected OSV-Scanner version output")
    return versions["osv-scanner"], versions["osv-scalibr"]


def scan(scanner: Path, root: Path, run: Path, canary: Path) -> int:
    config = run / "empty.toml"
    config.touch()
    command = [
        str(scanner), "scan", "source", "--no-resolve", "--all-vulns", "--all-packages",
        "--format", "json", "--config", str(config),
    ]
    for lock, ecosystem in (*LOCKS.items(), (canary, "PyPI")):
        parser = "requirements.txt:" if ecosystem == "PyPI" else ""
        command.extend(("-L", f"{parser}{root / lock}"))
    report = run / "report.json"
    errors = run / "scanner.stderr"
    try:
        with report.open("wb") as stdout, errors.open("wb") as stderr:
            result = subprocess.run(
                command, cwd=root, stdout=stdout, stderr=stderr, timeout=SCAN_TIMEOUT
            )
    except subprocess.TimeoutExpired:
        (run / "scanner.exit").write_text("timeout\n", encoding="utf-8")
        raise
    finally:
        if errors.is_file():
            print(errors.read_text(encoding="utf-8", errors="replace").rstrip(), file=sys.stderr)
    (run / "scanner.exit").write_text(f"{result.returncode}\n", encoding="utf-8")
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path, help="new absolute run directory")
    parser.add_argument("--tool-dir", type=Path, help="absolute work directory for the scanner binary")
    args = parser.parse_args()
    run = args.run
    if not run.is_absolute():
        parser.error("--run must be an absolute path")
    if args.tool_dir is not None and not args.tool_dir.is_absolute():
        parser.error("--tool-dir must be an absolute path")

    version, scalibr = "unavailable", "unavailable"
    fetched = "unavailable"
    status = "error"
    try:
        zone = ZoneInfo(PACIFIC)
        run.mkdir(mode=0o700)
        run = run.resolve()
        scanner = download_scanner(args.tool_dir or run)
        version, scalibr = scanner_versions(scanner)
        canary = run / "canary" / "requirements.txt"
        canary.parent.mkdir()
        canary.write_text("==".join(CANARY_PIN) + "\n", encoding="utf-8")
        raw_exit = scan(scanner, ROOT, run, canary)
        checked = datetime.now(zone)
        project = read_report(run / "report.json", raw_exit, ROOT, canary)
        fetched = checked.strftime("%Y-%m-%d %H:%M:%S %Z")
        exceptions = load_exceptions(ROOT / "scripts/dependency-advisories.toml", checked.date())
        blocked = apply_policy(project, exceptions)
        status = "blocked" if blocked else "passed"
        return int(blocked)
    except ZoneInfoNotFoundError:
        print(f"dependency advisories: cannot load {PACIFIC}", file=sys.stderr)
        return 2
    except (CheckError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"dependency advisories: {error}", file=sys.stderr)
        return 2
    finally:
        print(
            f"dependency advisories: osv-scanner={version} osv-scalibr={scalibr} "
            f"source=OSV fetch={fetched} outcome={status}",
            flush=True,
        )


if __name__ == "__main__":
    sys.exit(main())
