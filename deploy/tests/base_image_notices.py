"""Capture, resolve and verify notice inventories of the two supported final images."""

import argparse
import json
import posixpath
import re
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from deploy.tests.base_image_notice_probe import (
    COMMON,
    DOCS,
    STATUS,
    SUPPLEMENT,
    NoticeError,
    Package,
    debian_notices,
    installed_packages,
    require,
    sha256,
)

ROOT = Path(__file__).resolve().parents[2]
INVENTORY_DIR = ROOT / "deploy/licenses"
PROBE = Path(__file__).with_name("base_image_notice_probe.py")
PLATFORMS = ("linux/amd64", "linux/arm64")
SCHEMA = 1


@dataclass(frozen=True)
class LayerEntry:
    data: bytes | None = None
    link: str | None = None


def layer_notice_path(path: str) -> bool:
    return path.startswith((DOCS, COMMON)) or path in (DOCS.rstrip("/"), COMMON.rstrip("/"))


def contains_path(parent: str, path: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def apply_layer(layer: tarfile.TarFile, files: dict[str, LayerEntry]) -> bool:
    changes: dict[str, LayerEntry] = {}
    removals: list[tuple[str, bool]] = []
    for member in layer:
        path = posixpath.normpath("/" + member.name)
        parent, name = posixpath.split(path)
        if name == ".wh..wh..opq":
            removals.append((parent, False))
        elif name.startswith(".wh."):
            removals.append((posixpath.join(parent, name[4:]), True))
        elif path == STATUS or layer_notice_path(path):
            if member.isfile() and (path == STATUS or name == "copyright" or path.startswith(COMMON)):
                stream = layer.extractfile(member)
                if stream is None:
                    raise NoticeError(f"Cannot read image layer path {path}")
                changes[path] = LayerEntry(data=stream.read())
            elif member.issym():
                changes[path] = LayerEntry(link=member.linkname)
            elif member.islnk():
                changes[path] = LayerEntry(link="/" + member.linkname.lstrip("/"))
            elif member.isdir() or path == STATUS or path in files:
                changes[path] = LayerEntry()
    for path in list(files):
        if any(contains_path(parent, path) and (include_parent or parent != path)
               for parent, include_parent in removals):
            del files[path]
    for path, entry in changes.items():
        if entry.link is not None or entry.data is not None:
            for child in [child for child in files if child.startswith(path + "/")]:
                del files[child]
    files.update(changes)
    return STATUS in changes


def layer_notice(files: dict[str, LayerEntry], path: str) -> bytes:
    original = path
    seen = set()
    while path not in seen:
        seen.add(path)
        parts = path.lstrip("/").split("/")
        for index, _ in enumerate(parts, 1):
            prefix = "/" + "/".join(parts[:index])
            entry = files.get(prefix)
            if entry and entry.link is not None:
                target = posixpath.join(posixpath.dirname(prefix), entry.link)
                path = posixpath.normpath(posixpath.join(target, *parts[index:]))
                break
        else:
            entry = files.get(path)
            if entry is not None and entry.data is not None:
                return entry.data
            raise NoticeError(f"{original}: missing notice in the package's distributed layer view")
    raise NoticeError(f"{original}: notice symlink cycle in the distributed layers")


def package_tuple(raw: list[str]) -> Package:
    name, arch, version, source, source_version = raw
    return name, arch, version, source, source_version


def package_label(row: Package) -> str:
    name, arch, version, source, source_version = row
    return f"{name}:{arch}={version} (source {source}={source_version})"


def package_set(debian: dict[str, Any]) -> set[Package]:
    rows = debian["packages"]
    packages = {package_tuple(row["package"]) for row in rows}
    require(len(packages) == len(rows), "Duplicate Debian notice rows")
    return packages


def verify_package_set(actual: set[Package], expected: set[Package], label: str) -> None:
    if added := sorted(actual - expected):
        raise NoticeError(f"{label}: unlisted Debian package {package_label(added[0])}")
    if missing := sorted(expected - actual):
        raise NoticeError(f"{label}: missing Debian package {package_label(missing[0])}")


def layer_delta(snapshots: list[tuple[int, list[Package]]], final: set[Package]) -> dict[Package, int]:
    delta: dict[Package, int] = {}
    for index, packages in snapshots:
        for package in packages:
            if package not in final:
                delta[package] = index
    return delta


def saved_layers(archive: tarfile.TarFile, diff_ids: list[str]) -> dict[str, Any]:
    manifest_file = archive.extractfile("manifest.json")
    if manifest_file is None:
        raise NoticeError("Saved image has no manifest")
    manifest, = json.load(manifest_file)
    config = archive.extractfile(manifest["Config"])
    if config is None:
        raise NoticeError("Saved image has no configuration")
    require(json.load(config)["rootfs"]["diff_ids"] == diff_ids,
            "Saved image layer order differs from the inspected root filesystem")
    require(len(manifest["Layers"]) == len(diff_ids), "Saved image has the wrong number of layers")

    files: dict[str, LayerEntry] = {}
    snapshots: list[tuple[int, list[Package]]] = []
    views = {}
    for index, name in enumerate(manifest["Layers"], 1):
        blob = archive.extractfile(name)
        if blob is None:
            raise NoticeError(f"Missing saved image layer {name}")
        with tarfile.open(fileobj=blob, mode="r|*") as layer:
            changed = apply_layer(layer, files)
        if changed:
            packages = installed_packages(layer_notice(files, STATUS))
            snapshots.append((index, packages))
            views[index] = files.copy()
    require(bool(snapshots), "Saved image contains no dpkg status snapshots")
    final = set(installed_packages(layer_notice(files, STATUS)))
    verify_package_set(final, set(snapshots[-1][1]), "last dpkg layer")

    delta = layer_delta(snapshots, final)
    shadowed = []
    for row, index in sorted(delta.items()):
        notice = debian_notices([row], lambda path: layer_notice(views[index], path))
        shadowed.append({"snapshot": index, "notice": notice})
    return {"snapshots": snapshots, "shadowed": shadowed}


def json_data(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def load(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise NoticeError(f"{path}: expected a JSON object")
    return data


def image_identity(image: str, platform: str, revision: str) -> tuple[str, list[str]]:
    fmt = ('{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}} '
           '{{.Id}} {{json .RootFS.Layers}}')
    output = subprocess.check_output(["docker", "image", "inspect", "--format", fmt, image], text=True, timeout=20)
    actual, image_revision, image_id, raw_layers = output.split(maxsplit=3)
    require(actual == platform, f"Expected {platform} final image, got {actual}")
    require(image_revision == revision, f"{platform}: expected image revision {revision}, got {image_revision}")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is not None, f"Invalid image ID {image_id}")
    diff_ids: list[str] = json.loads(raw_layers)
    require(bool(diff_ids) and all(re.fullmatch(r"sha256:[0-9a-f]{64}", layer) for layer in diff_ids),
            f"{platform}: invalid inspected root filesystem layer IDs")
    return image_id, diff_ids


def verify_pin(debian: dict[str, Any]) -> None:
    pins = dict(line.split("=", 1) for line in (ROOT / "deploy/debian/packages").read_text().splitlines()
                if line.strip() and not line.startswith("#"))
    for name, version in pins.items():
        actual = {(row[0], row[2]) for row in package_set(debian) if row[0] == name}
        require(actual == {(name, version)}, f"Expected installed Debian pin {name}={version}, got {sorted(actual)}")


def verify_supplement(cpython: dict[str, Any]) -> None:
    root = ROOT / "deploy/licenses/notices/base/cpython"
    files = {SUPPLEMENT + path.relative_to(root).as_posix(): sha256(path.read_bytes())
             for path in root.rglob("*") if path.is_file()}
    require(bool(files), f"{root}: no reviewed supplemental notices")
    same_content(cpython["supplemental"], files, "CPython notice")


def probe(image: str, platform: str, revision: str, tree: str, out: Path, work: Path) -> None:
    image_id, diff_ids = image_identity(image, platform, revision)
    out.mkdir()
    stamp = {"platform": platform, "revision": revision, "tree": tree, "image_id": image_id,
             "layer_ids": diff_ids}
    print(f"{platform} final image {image_id} revision {revision}", flush=True)
    result = subprocess.run(
        ["docker", "run", "--rm", "--init", "-i", "--network", "none", "--pull", "never",
         "--platform", platform, "--entrypoint", "python", image_id, "-", platform],
        input=PROBE.read_bytes(), stdout=subprocess.PIPE, timeout=55,
    )
    if result.returncode:
        sys.exit(result.returncode)
    runtime = json.loads(result.stdout)
    (out / "runtime.json").write_text(json_data({"image": stamp, "runtime": runtime}))
    archive = work / f"base-image-{platform.removeprefix('linux/')}.tar"
    try:
        subprocess.run(["docker", "image", "save", "--output", str(archive), image_id],
                       check=True, timeout=120)
        with tarfile.open(archive, mode="r:") as saved:
            layers = saved_layers(saved, diff_ids)
        (out / "layers.json").write_text(json_data({"image": stamp, "layers": layers}))
    finally:
        archive.unlink(missing_ok=True)


def same_content(actual: object, expected: object, label: str) -> None:
    if isinstance(actual, dict) and isinstance(expected, dict):
        for key in sorted(expected.keys() | actual.keys()):
            require(key in actual, f"{label}: missing {key}")
            require(key in expected, f"{label}: unlisted {key}")
            same_content(actual[key], expected[key], f"{label} {key}")
    else:
        require(actual == expected, f"{label}: differs from the reviewed inventory")


def platform_inventory(out: Path, platform: str, revision: str, tree: str) -> dict[str, Any]:
    runtime_evidence = load(out / "runtime.json")
    layer_evidence = load(out / "layers.json")
    stamp = runtime_evidence["image"]
    require(stamp == layer_evidence["image"], f"{platform}: runtime and layer image identities differ")
    require(
        (stamp["platform"], stamp["revision"], stamp["tree"]) == (platform, revision, tree),
        f"{platform}: evidence has the wrong platform, revision or tree",
    )
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", stamp["image_id"]) is not None,
            f"{platform}: evidence has no valid final image ID")
    runtime = runtime_evidence["runtime"]
    require(runtime.pop("platform") == platform and runtime.pop("uid") == 10001,
            f"{platform}: probe did not run on the expected platform as UID 10001")
    layers = layer_evidence["layers"]
    snapshots = [(index, [package_tuple(row) for row in rows]) for index, rows in layers["snapshots"]]
    require(bool(snapshots), f"{platform}: missing layer snapshots")
    require([index for index, _ in snapshots] == sorted({index for index, _ in snapshots}),
            f"{platform}: disordered or repeated layer snapshots")
    require(1 <= snapshots[0][0] <= snapshots[-1][0] <= len(stamp["layer_ids"]),
            f"{platform}: dpkg snapshots fall outside the saved image layers")
    final = package_set(runtime["debian"])
    verify_package_set(final, set(snapshots[-1][1]), f"{platform} final image versus layers")
    verify_pin(runtime["debian"])
    verify_supplement(runtime["cpython"])
    shadowed = {
        row: entry["snapshot"]
        for entry in layers["shadowed"] for row in package_set(entry["notice"])
    }
    expected_delta = layer_delta(snapshots, final)
    verify_package_set(set(shadowed), set(expected_delta), f"{platform} layer-only notice coverage")
    require(shadowed == expected_delta, f"{platform}: layer-only notices came from the wrong snapshot")
    counts = [len(rows) for _, rows in snapshots]
    print(
        f"{platform}: UID 10001, Debian packages {len(final)}, delegated paths {len(runtime['debian']['common'])}, "
        f"dpkg snapshots {counts}, layer-only packages {len(shadowed)}, "
        f"CPython supplemental notices {len(runtime['cpython']['supplemental'])}, "
        f"pip vendors {len(runtime['pip']['vendors'])}, installed notices {len(runtime['pip']['installed_notices'])}, "
        f"bundled wheels {len(runtime['pip']['bundled'])}",
        flush=True,
    )
    return {**runtime, "layer_only": [entry["notice"] for entry in layers["shadowed"]]}


def inventory_file(directory: Path, platform: str) -> Path:
    return directory / f"base-image-{platform.removeprefix('linux/')}.json"


def load_inventories(directory: Path) -> dict[str, dict[str, Any]]:
    inventories = {}
    for platform in PLATFORMS:
        path = inventory_file(directory, platform)
        document = load(path)
        require(document.get("schema") == SCHEMA, f"{path.name}: unsupported base-image inventory schema")
        entries = document.get("platforms")
        if not isinstance(entries, dict) or entries.keys() != {platform}:
            raise NoticeError(f"{path.name}: expected exactly the {platform} inventory")
        entries_for_platform = entries[platform]
        if not isinstance(entries_for_platform, dict):
            raise NoticeError(f"{path.name}: expected an inventory object for {platform}")
        inventories[platform] = entries_for_platform
    return inventories


def check_inventory(actual: dict[str, Any], expected: dict[str, Any], platform: str) -> None:
    verify_package_set(package_set(actual["debian"]), package_set(expected["debian"]), platform)
    actual_notices = {
        package_tuple(row["package"]): row for row in actual["debian"]["packages"]
    }
    for row in expected["debian"]["packages"]:
        package = package_tuple(row["package"])
        same_content(actual_notices[package], row, f"{platform} {package_label(package)}")
    same_content(actual["debian"]["common"], expected["debian"]["common"], f"{platform} delegated license")
    layer_packages = {row for entry in actual["layer_only"] for row in package_set(entry)}
    approved_layers = {row for entry in expected["layer_only"] for row in package_set(entry)}
    verify_package_set(layer_packages, approved_layers, f"{platform} layer-only")
    same_content({key: value for key, value in actual.items() if key != "debian"},
                 {key: value for key, value in expected.items() if key != "debian"}, platform)


def resolve_inventory(amd64: Path, arm64: Path, revision: str, tree: str, run: Path) -> None:
    print(f"revision {revision} tree {tree}", flush=True)
    rows = {
        platform: platform_inventory(out, platform, revision, tree)
        for platform, out in zip(PLATFORMS, (amd64, arm64), strict=True)
    }
    run.mkdir()
    for platform in ("linux/amd64",):
        inventory = rows[platform]
        inventory_file(run, platform).write_text(json_data({"schema": SCHEMA, "platforms": {platform: inventory}}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("check", "capture", "resolve"):
        target = modes.add_parser(mode)
        if mode == "resolve":
            target.add_argument("--amd64", type=Path, required=True)
            target.add_argument("--arm64", type=Path, required=True)
        else:
            target.add_argument("--platform", choices=PLATFORMS, required=True)
            target.add_argument("--image", required=True)
            target.add_argument("--work", type=Path, required=True)
        target.add_argument("--run", type=Path, required=True)
        target.add_argument("--revision", required=True)
        target.add_argument("--tree", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.revision) is not None, "Expected a full image revision")
    require(re.fullmatch(r"[0-9a-f]{40}", args.tree) is not None, "Expected a full source tree revision")
    if args.mode == "resolve":
        resolve_inventory(args.amd64, args.arm64, args.revision, args.tree, args.run)
    else:
        approved = load_inventories(INVENTORY_DIR) if args.mode == "check" else None
        probe(args.image, args.platform, args.revision, args.tree, args.run, args.work)
        actual = platform_inventory(args.run, args.platform, args.revision, args.tree)
        if approved is not None:
            check_inventory(actual, approved[args.platform], args.platform)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
