"""Audit the locked runtime wheels and the production Vite bundle without importing either."""

import argparse
import difflib
import hashlib
import json
import re
import sys
import sysconfig
from collections import defaultdict
from dataclasses import dataclass
from email import message_from_string
from importlib.metadata import distributions
from pathlib import Path, PurePosixPath
from typing import Any

from scripts.check_dependency_advisories import (
    CheckError,
    list_value,
    object_value,
    package_name,
    python_pins,
    requirement_lines,
    string_value,
)

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ("linux/amd64", "linux/arm64")
LICENSE_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
PROJECT_LICENSE = "AGPL-3.0-or-later"
NOTICE_NAME = "THIRD-PARTY-NOTICES.txt"
BROWSER_NOTICE = "THIRD-PARTY-WEB-NOTICES.txt"
SHADCN = Path("web/src/components/ui/LICENSE-shadcn-ui.md")
POLICY = Path("deploy/licenses/policy.json")
AUDIT = Path("docs/DEPENDENCY-LICENSES.md")
SCOPE = (
    "These notices cover the application Python and web-bundle dependencies. "
    "Debian notices are at /usr/share/doc/<package>/copyright and in the referenced "
    "texts under /usr/share/common-licenses/. "
    "The CPython license is at /usr/local/lib/python3.13/LICENSE.txt, with incorporated "
    "software notices in /app/licenses/base/cpython/. "
    "Installed pip and vendor attributions are in "
    "/usr/local/lib/python3.13/site-packages/pip-<version>.dist-info/licenses/. "
    "The bundled pip wheel under /usr/local/lib/python3.13/ensurepip/_bundled/ "
    "contains its own pip-<version>.dist-info/licenses/ attributions."
)
WEB_SCOPE = "These notices cover the third-party code and assets in the Ports and Plugs browser bundle."
NOTICE_FILE = re.compile(
    r"(?:licen[cs]es?|copying|copyright(?:notice)?|notice|authors|unlicense)(?:[._ -].*)?", re.I
)
NON_NOTICE_SUFFIXES = {
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
    ".jsx", ".tsx", ".map", ".json", ".css", ".so",
}
EXTENSION = re.compile(r"\.so(?:\.[0-9]+)*$")
LOCK_PATH = re.compile(r"(?:node_modules/(?:@[^/]+/)?[^/]+)")
TERMS = {
    "0BSD": "Permissive grant.",
    "Apache-2.0": "Compatible with version 3 with attribution and patent terms preserved.",
    "Apache-2.0 WITH LLVM-exception": "Permissive Apache grant with the upstream exception.",
    "BSD-2-Clause": "Permissive grant with notice retention.",
    "BSD-3-Clause": "Permissive grant with notice retention and no endorsement.",
    "CC0-1.0": "Public domain dedication with a permissive fallback.",
    "GPL-2.0-or-later": "GPLv3 exercised for the combination under section 13.",
    "ISC": "Permissive grant with notice retention.",
    "MIT": "Permissive grant with notice retention.",
    "PSF-2.0": "Permissive Python terms with the historical grants preserved.",
    "Unicode-3.0": "Permissive Unicode terms with notices preserved.",
    "Unicode-DFS-2016": "Permissive Unicode data and software terms with notices preserved.",
    "Zlib": "Permissive grant with origin and notice requirements.",
}
INCOMPATIBLE = {"GPL-2.0-only", "EPL-2.0"}


def is_notice(name: str) -> bool:
    return NOTICE_FILE.fullmatch(name) is not None and NON_NOTICE_SUFFIXES.isdisjoint(
        PurePosixPath(name.lower()).suffixes
    )


@dataclass(frozen=True, order=True)
class Row:
    ecosystem: str
    name: str
    version: str
    platform: str
    evidence: str
    upstream: str
    selected: str
    rationale: str

    def markdown(self) -> str:
        cells = (
            self.ecosystem, self.name, self.version, self.platform,
            self.evidence, self.upstream, self.selected, f"compatible. {self.rationale}",
        )
        return "| " + " | ".join(cell.replace("|", r"\|") for cell in cells) + " |"


@dataclass(frozen=True, order=True)
class Notice:
    source: str
    data: bytes


@dataclass(frozen=True)
class Entry:
    row: Row
    notices: tuple[Notice, ...]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def project_grant(root: Path) -> None:
    license_file = root / "LICENSE"
    if not license_file.is_file() or sha256(license_file.read_bytes()) != LICENSE_SHA256:
        raise CheckError("LICENSE must contain the exact FSF AGPL version 3 text")
    readme = (root / "README.md").read_text()
    for grant in (
        "Copyright (C) 2026 Simon Liu",
        f"SPDX-License-Identifier: {PROJECT_LICENSE}",
        "](LICENSE)",
        "](docs/DEPENDENCY-LICENSES.md)",
    ):
        if grant not in readme:
            raise CheckError(f"README license grant is missing {grant!r}")


def alternatives(expression: str, identity: str) -> set[frozenset[str]]:
    """Expand the reviewed SPDX subset, retaining every term in each conjunction."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expression)
    position = 0

    def accept(token: str) -> bool:
        nonlocal position
        if position < len(tokens) and tokens[position] == token:
            position += 1
            return True
        return False

    def atom() -> set[frozenset[str]]:
        nonlocal position
        if accept("("):
            grouped = disjunction()
            if not accept(")"):
                raise CheckError(f"{identity}: unresolved license expression {expression!r}")
            return grouped
        if position == len(tokens) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]*", tokens[position]) is None:
            raise CheckError(f"{identity}: unresolved license expression {expression!r}")
        term = tokens[position]
        position += 1
        if accept("WITH"):
            if position == len(tokens):
                raise CheckError(f"{identity}: unresolved license expression {expression!r}")
            term += f" WITH {tokens[position]}"
            position += 1
        return {frozenset({term})}

    def conjunction() -> set[frozenset[str]]:
        result = atom()
        while accept("AND"):
            right = atom()
            result = {left | branch for left in result for branch in right}
        return result

    def disjunction() -> set[frozenset[str]]:
        result = conjunction()
        while accept("OR"):
            result |= conjunction()
        return result

    result = disjunction()
    if position != len(tokens):
        raise CheckError(f"{identity}: unresolved license expression {expression!r}")
    return result


def make_entry(
    ecosystem: str, name: str, version: str, platform: str, upstream: str,
    evidence: str, notices: list[Notice], rule: dict[str, Any],
) -> Entry:
    identity = f"{ecosystem} {name}=={version} [{platform}]"
    if not upstream:
        raise CheckError(f"{identity}: unresolved license, no upstream declaration")
    if "upstream" in rule and upstream != rule["upstream"]:
        raise CheckError(f"{identity}: upstream terms {upstream!r} differ from {rule['upstream']!r}")
    normalized = rule.get("normalized", upstream)
    branches = alternatives(normalized, identity)
    if "selected" not in rule and len(branches) != 1:
        raise CheckError(f"{identity}: unresolved license choice {upstream!r}")
    selected = rule.get("selected", normalized)
    choices = alternatives(selected, identity)
    if len(choices) != 1 or not choices <= branches:
        raise CheckError(f"{identity}: unresolved selection {selected!r} from {upstream!r}")
    effective = next(iter(choices))
    if bad := effective & INCOMPATIBLE:
        raise CheckError(f"{identity}: incompatible license {', '.join(sorted(bad))}")
    if unknown := effective - TERMS.keys():
        raise CheckError(f"{identity}: unresolved license {', '.join(sorted(unknown))}")
    if not notices or any(not notice.data.strip() for notice in notices):
        raise CheckError(f"{identity}: missing license or attribution bytes")
    rationale = " ".join(TERMS[term] for term in sorted(effective))
    return Entry(
        Row(ecosystem, name, version, platform, evidence, upstream, selected, rationale),
        tuple(sorted(set(notices))),
    )


def load_json(file: Path) -> Any:
    return json.loads(file.read_text(encoding="utf-8"))


def supplemental(root: Path, records: list[dict[str, Any]], identity: str) -> list[Notice]:
    result = []
    for record in records:
        source = string_value(record.get("source"), identity)
        relative = PurePosixPath(string_value(record.get("path"), identity))
        if relative.is_absolute() or ".." in relative.parts:
            raise CheckError(f"{identity}: invalid notice path {relative}")
        file = root / POLICY.parent / relative
        if not file.is_file():
            raise CheckError(f"{identity}: missing notice {relative} from {source}")
        data = file.read_bytes()
        if sha256(data) != record.get("sha256"):
            raise CheckError(f"{identity}: notice hash differs for {relative} from {source}")
        result.append(Notice(source, data))
    return result


def wheel_entries(
    root: Path, site: Path, platform: str, policy: dict[str, Any],
) -> list[Entry]:
    lock = root / "hub/requirements.lock"
    pins = dict(python_pins(lock, hashed=True))
    if len(pins) != len(requirement_lines(lock)):
        raise CheckError(f"{platform}: duplicate Python lock pin")
    wheels: dict[str, str] = {}
    for wheel in load_json(root / "deploy/image-inputs.json")["wheels"][platform]:
        name = package_name("PyPI", wheel.split("-", 1)[0])
        if name in wheels:
            raise CheckError(f"{platform}: duplicate wheel for {name}")
        wheels[name] = wheel
    if wheels.keys() != pins.keys():
        raise CheckError(f"{platform}: wheel inventory differs from lock: {wheels.keys() ^ pins.keys()}")

    seen = set()
    native_seen = set()
    entries = []
    for dist in distributions(path=[str(site)]):
        name = package_name("PyPI", string_value(dist.metadata.get("Name"), str(site)))
        version = string_value(dist.version, name)
        identity = f"PyPI {name}=={version} [{platform}]"
        key = f"{name}=={version}"
        if name in seen:
            raise CheckError(f"{identity}: duplicate installed distribution")
        seen.add(name)
        if name == "pip":
            continue
        if name not in pins:
            raise CheckError(f"{identity}: unlocked installed distribution")
        if pins[name] != version:
            raise CheckError(f"{identity}: installed version differs from locked {pins[name]}")

        wheel = wheels[name]
        stem, py_tag, abi, tags = wheel.removesuffix(".whl").rsplit("-", 3)
        if stem != f"{name.replace('-', '_')}-{version}" and stem.lower() != f"{name.replace('-', '_')}-{version}":
            raise CheckError(f"{identity}: invalid pinned wheel identity {wheel}")
        wheel_metadata = message_from_string(dist.read_text("WHEEL") or "")
        if set(wheel_metadata.get_all("Tag", [])) != {
            f"{py_tag}-{abi}-{tag}" for tag in tags.split(".")
        }:
            raise CheckError(f"{identity}: installed wheel tags differ from {wheel}")

        paths = dist.files
        if paths is None:
            raise CheckError(f"{identity}: installed wheel has no RECORD")
        attribution = {path for path in paths if is_notice(path.name)}
        for declared in dist.metadata.get_all("License-File") or ():
            matches = {
                path for path in paths if ".dist-info/" in path.as_posix()
                and path.as_posix().split(".dist-info/", 1)[-1] in (declared, f"licenses/{declared}")
            }
            if not matches:
                raise CheckError(f"{identity}: missing License-File {declared}")
            attribution.update(matches)
        notices = [Notice(str(path), Path(path.locate()).read_bytes()) for path in attribution]
        rule = policy["python"].get(key, {})
        notices.extend(supplemental(root, rule.get("notices", []), identity))
        upstream = dist.metadata.get("License-Expression")
        if not upstream:
            upstream = dist.metadata.get("License") or ""
            if rule.get("normalized") is None:
                raise CheckError(f"{identity}: unresolved legacy license {upstream!r}")
        entries.append(make_entry("PyPI", name, version, platform, upstream, wheel, notices, rule))

        compiled = {
            str(path): sha256(Path(path.locate()).read_bytes()) for path in paths
            if EXTENSION.search(path.name) or any(part.endswith(".libs") for part in path.parts[:-1])
        }
        if not compiled:
            continue
        native_seen.add(key)
        native = policy["native"][platform].get(key)
        if native is None:
            raise CheckError(f"{identity}: no native policy for {', '.join(sorted(compiled))}")
        if native["wheel"] != wheel or native["paths"] != compiled:
            details = sorted(set(native["paths"].items()) ^ set(compiled.items()))
            raise CheckError(f"{identity}: native wheel or path hashes differ for {wheel}: {details}")
        components = native["components"]
        if not components and not native.get("first_party_only"):
            raise CheckError(f"{identity}: unresolved native components at {', '.join(sorted(compiled))}")
        for reference in components:
            component = policy["native_components"].get(reference)
            if component is None:
                raise CheckError(f"{identity}: unreviewed native component {reference}")
            component_name = component["name"]
            component_version = component["version"]
            embedded = f"{identity} native {component_name}=={component_version}"
            component_notices = supplemental(root, component["notices"], embedded)
            entries.append(make_entry(
                "native", component_name, component_version, platform, component["upstream"],
                f"{key} · {component['evidence']}", component_notices, component,
            ))

    if missing := pins.keys() - seen:
        raise CheckError(f"{platform}: missing installed distributions: {', '.join(sorted(missing))}")
    if stale := policy["native"][platform].keys() - native_seen:
        raise CheckError(f"{platform}: unused native policy rows: {', '.join(sorted(stale))}")
    return entries


def npm_location(filename: str) -> str:
    locations = list(LOCK_PATH.finditer(filename))
    if not filename.startswith("node_modules/") or not locations:
        raise CheckError(f"Unrecognized npm contributor {filename}")
    return filename[:locations[-1].end()]


def npm_entries(
    root: Path, web: Path, evidence: Path, policy: dict[str, Any],
) -> list[Entry]:
    lock = load_json(root / "web/package-lock.json")
    if lock.get("lockfileVersion") != 3:
        raise CheckError("Expected an npm lockfile version 3")
    packages = lock["packages"]
    report = load_json(evidence / "dependency-contributors.json")
    groups: dict[str, set[str]] = defaultdict(set)
    for kind in ("modules", "styles", "assets"):
        for file in list_value(report.get(kind), kind):
            groups[npm_location(file)].add(kind)

    locked_vite = packages["node_modules/vite"]["version"]
    for helper in list_value(report.get("helpers"), "Vite helpers"):
        if helper not in policy["helpers"].get(f"vite=={locked_vite}", []):
            raise CheckError(f"vite=={locked_vite}: unreviewed runtime helper {helper}")
        groups["node_modules/vite"].add(helper)

    module_ids: dict[tuple[str, str], str] = {}
    entries = []
    for location, kinds in sorted(groups.items()):
        expected = object_value(packages.get(location), f"npm lock {location}")
        if expected.get("link") or not str(expected.get("integrity", "")).startswith("sha512-"):
            raise CheckError(f"{location}: no reviewed npm registry integrity")
        package_dir = web / location
        package = load_json(package_dir / "package.json")
        name = string_value(package.get("name"), location)
        version = string_value(package.get("version"), location)
        key = f"{name}=={version}"
        expected_name = expected.get("name", location.rsplit("node_modules/", 1)[1])
        if (name, version) != (expected_name, expected.get("version")):
            raise CheckError(f"{location}: installed {key} differs from its lock entry")
        if "modules" in kinds:
            if (name, version) in module_ids:
                raise CheckError(f"{key}: ambiguous Vite package paths {module_ids[name, version]} and {location}")
            module_ids[name, version] = location
        rule = policy["npm"].get(key, {})
        upstream = package.get("license") or ""
        if "license" in expected and upstream != expected["license"]:
            raise CheckError(f"{key}: installed license {upstream!r} differs from the lock")
        notices = [
            Notice(f"{location}/{file.relative_to(package_dir)}", file.read_bytes())
            for file in package_dir.rglob("*")
            if file.is_file() and is_notice(file.name)
            and "node_modules" not in file.relative_to(package_dir).parts
        ]
        if missing := {f"{location}/{name}" for name in rule.get("required_files", [])} - {
            notice.source for notice in notices
        }:
            raise CheckError(f"{key}: missing packaged notice {', '.join(sorted(missing))}")
        notices.extend(supplemental(root, rule.get("notices", []), key))
        entries.append(make_entry(
            "npm", name, version, "browser", upstream,
            f"{location} ({', '.join(sorted(kinds))}), {expected['integrity']}", notices, rule,
        ))
        for component in rule.get("components", []):
            component_name = component["name"]
            component_version = component["version"]
            entries.append(make_entry(
                "vendored", component_name, component_version, "browser", component["upstream"],
                f"{key} · {component['evidence']}",
                supplemental(root, component["notices"], f"{key} vendored {component_name}=={component_version}"),
                component,
            ))

    vite_seen = set()
    for item in list_value(load_json(evidence / "dependency-licenses.json"), "Vite license report"):
        identity = (item["name"], item["version"])
        if identity in vite_seen or identity not in module_ids:
            raise CheckError(f"Vite reported a duplicate or unrecognized JS contributor {identity}")
        vite_seen.add(identity)
        package = load_json(web / module_ids[identity] / "package.json")
        if item.get("identifier", "") != (package.get("license") or "").strip():
            raise CheckError(f"{identity}: Vite license declaration differs from the locked package")
    if omitted := module_ids.keys() - vite_seen:
        raise CheckError(f"JS contributors absent from Vite's report: {sorted(omitted)}")

    if not any(b"@keyframes enter" in css.read_bytes() for css in (web / "dist/assets").glob("*.css")):
        raise CheckError("Packaged CSS is missing tw-animate-css @keyframes enter")
    for required in ("node_modules/tailwindcss", "node_modules/tw-animate-css"):
        if "styles" not in groups.get(required, set()):
            raise CheckError(f"{required}: packaged CSS contributor missing from the audit")
    if "vite/modulepreload-polyfill.js" not in groups["node_modules/vite"]:
        raise CheckError("vite/modulepreload-polyfill.js: packaged runtime helper missing from the audit")
    if not module_ids:
        raise CheckError("Expected production JS contributors")
    return entries


def render_notices(entries: list[Entry], scope: str) -> bytes:
    parts = [scope.encode() + b"\n"]
    for entry in sorted(entries, key=lambda entry: entry.row):
        row = entry.row
        parts.append(f"\n=== {row.ecosystem} {row.name} {row.version} [{row.platform}] · {row.selected} ===\n".encode())
        for notice in entry.notices:
            parts.extend((f"\n--- {notice.source} ---\n".encode(), notice.data, b"\n"))
    return b"".join(parts)


def generate(root: Path, site: Path, web: Path, evidence: Path, platform: str, out: Path) -> None:
    project_grant(root)
    policy = load_json(root / POLICY)
    python = wheel_entries(root, site, platform, policy)
    npm = npm_entries(root, web, evidence, policy)
    shadcn = make_entry(
        "vendored", "shadcn/ui", "copied components", "browser", "MIT", str(SHADCN),
        [Notice(str(SHADCN), (root / SHADCN).read_bytes())], {},
    )
    browser = [*npm, shadcn]
    all_entries = [*python, *browser]
    if len({entry.row for entry in all_entries}) != len(all_entries):
        raise CheckError(f"{platform}: duplicate audit rows")
    out.mkdir(parents=True, exist_ok=True)
    (out / "rows.md").write_text("".join(f"{row}\n" for row in sorted(entry.row.markdown() for entry in all_entries)))
    (out / NOTICE_NAME).write_bytes(render_notices(all_entries, SCOPE))
    (out / BROWSER_NOTICE).write_bytes(render_notices(browser, WEB_SCOPE))
    (out / "platform").write_text(f"{platform}\n")


def report(out: Path, platform: str) -> tuple[list[str], str]:
    if (out / "platform").read_text().strip() != platform:
        raise CheckError(f"{out}: report platform differs from {platform}")
    rows = (out / "rows.md").read_text().splitlines()
    for ecosystem in ("PyPI", "native"):
        if not any(row.startswith(f"| {ecosystem} |") and row.split(" | ")[3] == platform for row in rows):
            raise CheckError(f"{platform}: missing {ecosystem} rows")
    total = sha256((out / NOTICE_NAME).read_bytes())
    web = sha256((out / BROWSER_NOTICE).read_bytes())
    return rows, f"| {platform} | {len(rows)} | `{total}` | `{web}` |"


def check(root: Path, out: Path, platform: str) -> None:
    project_grant(root)
    rows, digest = report(out, platform)
    expected = (root / AUDIT).read_text().splitlines()
    compared = [
        row for row in expected if row.startswith(("| PyPI |", "| native |", "| npm |", "| vendored |"))
        and row.split(" | ")[3] in (platform, "browser")
    ]
    if differences := list(difflib.unified_diff(compared, rows, fromfile=str(AUDIT), tofile=platform, lineterm="")):
        raise CheckError(f"{platform}: audit rows differ\n" + "\n".join(differences))
    if digest not in expected:
        raise CheckError(f"{platform}: audit notice hashes or count differ\n{digest}")
    print(f"{platform}: {len(rows)} dependency rows, notice SHA-256 {sha256((out / NOTICE_NAME).read_bytes())}")


def write_document(amd64: Path, arm64: Path) -> str:
    amd, amd_digest = report(amd64, "linux/amd64")
    arm, arm_digest = report(arm64, "linux/arm64")
    browser_amd = [row for row in amd if row.split(" | ")[3] == "browser"]
    browser_arm = [row for row in arm if row.split(" | ")[3] == "browser"]
    if browser_amd != browser_arm or amd_digest.split(" | ")[-1] != arm_digest.split(" | ")[-1]:
        raise CheckError("Browser contributors or notices differ across platforms")
    return "\n".join((
        "# Application dependency licenses", "",
        "This audit covers the installed Python wheels and production browser bundle for each supported Linux image.",
        "The image carries the project license and third-party notices in `/app/licenses`.",
        "The browser bundle includes the web notices alongside its assets.", "",
        "The [native provenance record](../deploy/licenses/NATIVE.md) identifies embedded components and wheel evidence.",
        "The [reviewed policy](../deploy/licenses/policy.json) pins choices, notice sources, and native path hashes.",
        "The base-image inventories for [amd64](../deploy/licenses/base-image-amd64.json) and "
        "[arm64](../deploy/licenses/base-image-arm64.json) record Debian, CPython and pip notices.",
        "", "| Ecosystem | Name | Version | Platform | Evidence | Upstream terms | Selected terms | Assessment |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
        *sorted({*amd, *arm}), "",
        "| Platform | Rows | Image notice SHA-256 | Browser notice SHA-256 |",
        "| --- | --- | --- | --- |", amd_digest, arm_digest, "",
    ))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("report", "check"):
        operation = modes.add_parser(mode)
        operation.add_argument("--out", type=Path, required=True)
        operation.add_argument("--platform", choices=PLATFORMS, required=True)
        if mode == "report":
            operation.add_argument("--site-packages", type=Path, default=Path(sysconfig.get_path("purelib")))
            operation.add_argument("--web", type=Path, required=True)
            operation.add_argument("--evidence", type=Path, required=True)
    document = modes.add_parser("render-audit")
    document.add_argument("--amd64", type=Path, required=True)
    document.add_argument("--arm64", type=Path, required=True)
    modes.add_parser("grant")
    args = parser.parse_args()
    try:
        if args.mode == "grant":
            project_grant(ROOT)
            print(f"Project license {PROJECT_LICENSE}, SHA-256 {LICENSE_SHA256}")
        elif args.mode == "report":
            generate(ROOT, args.site_packages, args.web, args.evidence, args.platform, args.out)
        elif args.mode == "check":
            check(ROOT, args.out, args.platform)
        else:
            print(write_document(args.amd64, args.arm64), end="")
    except (CheckError, OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
