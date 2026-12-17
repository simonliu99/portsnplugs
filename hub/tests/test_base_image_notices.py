"""Offline controls for the final-image notice inventory."""

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from deploy.tests import base_image_notices as inventory
from deploy.tests.base_image_notice_probe import (
    COMMON,
    DOCS,
    STATUS,
    NoticeError,
    Package,
    debian_notices,
    delegated_paths,
    installed_packages,
)

PACKAGE = ("example", "amd64", "2", "example-src", "2")
OLDER = ("example", "amd64", "1", "example-src", "1")
COPYRIGHT = DOCS + "example/copyright"
REVISION = "a" * 40
TREE = "b" * 40


def status(package: tuple[str, str, str, str, str]) -> bytes:
    name, arch, version, source, source_version = package
    return (
        f"Package: {name}\nStatus: install ok installed\nVersion: {version}\n"
        f"Source: {source} ({source_version})\nArchitecture: {arch}\n"
        "Description: synthetic package\n Source: ignore this continuation\n"
        "Built-Using:\n"
    ).encode()


def test_delegated_references_cross_lines_and_respect_delimiters() -> None:
    assert delegated_paths(
        b"See (/usr/share/common-licenses/GPL-2), then\n"
        b" /usr/share/\n common-licenses/\n   LGPL-2.1.\n"
        b"Ignored: /draft/usr/share/common-licenses/example and /usr/share/common-licenses/\n"
    ) == [COMMON + "GPL-2", COMMON + "LGPL-2.1"]


def test_missing_delegated_common_license_names_path(tmp_path: Path) -> None:
    missing = COMMON + "Synthetic-1.2"
    copyright_file = tmp_path / "copyright"
    copyright_file.write_text(f"The package refers to ({missing}).\n")

    def read(path: str) -> bytes:
        try:
            return (copyright_file if path == COPYRIGHT else tmp_path / Path(path).name).read_bytes()
        except FileNotFoundError as error:
            raise NoticeError(f"{path}: missing notice") from error

    assert installed_packages(status(PACKAGE)) == [PACKAGE]
    with pytest.raises(NoticeError, match=r"/usr/share/common-licenses/Synthetic-1\.2: missing notice"):
        debian_notices([PACKAGE], read)
    (tmp_path / "Synthetic-1.2").write_bytes(b"known license bytes\n")
    assert debian_notices([PACKAGE], read)["common"] == {
        missing: hashlib.sha256(b"known license bytes\n").hexdigest(),
    }


def test_unlisted_installed_package_refused() -> None:
    added = ("added", "all", "3", "example-src", "2")
    source_rows = [PACKAGE, added]
    approved = _platform([PACKAGE])
    actual = _platform(source_rows)
    assert len(actual["debian"]["packages"]) == 2
    with pytest.raises(NoticeError, match=r"unlisted Debian package added:all=3"):
        inventory.check_inventory(actual, approved, "linux/amd64")
    inventory.check_inventory(actual, actual, "linux/amd64")


def _tar(entries: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for filename, data in entries.items():
            info = tarfile.TarInfo(filename)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def test_shadowed_layer_version_keeps_its_original_notice() -> None:
    older_license = COMMON + "Old"
    newer_license = COMMON + "New"
    earlier = _tar({
        STATUS[1:]: status(OLDER),
        COPYRIGHT[1:]: f"Older copyright. See {older_license}.\n".encode(),
        older_license[1:]: b"Original shared license\n",
    })
    later = _tar({
        STATUS[1:]: status(PACKAGE),
        COPYRIGHT[1:]: f"Newer copyright. See {newer_license}.\n".encode(),
        newer_license[1:]: b"New shared license\n",
        COMMON[1:] + ".wh.Old": b"",
    })
    layers = ["sha256:" + hashlib.sha256(layer).hexdigest() for layer in (earlier, later)]
    config = json.dumps({"rootfs": {"diff_ids": layers}}).encode()
    contents = _tar({
        "manifest.json": json.dumps([{"Config": "config.json", "Layers": ["a.tar", "b.tar"]}]).encode(),
        "config.json": config, "a.tar": earlier, "b.tar": later,
    })
    with tarfile.open(fileobj=io.BytesIO(contents)) as archive:
        evidence = inventory.saved_layers(archive, layers)
    with tarfile.open(fileobj=io.BytesIO(contents)) as archive:
        with pytest.raises(NoticeError, match="Saved image layer order differs"):
            inventory.saved_layers(archive, layers[::-1])
    assert evidence["snapshots"] == [(1, [OLDER]), (2, [PACKAGE])]
    old_rows = evidence["shadowed"]
    assert len(old_rows) == 1, "Expected one older package version in the distributed layers"
    entry, = old_rows
    assert entry["snapshot"] == 1
    assert entry["notice"]["packages"][0]["package"] == OLDER
    assert entry["notice"]["common"] == {older_license: hashlib.sha256(b"Original shared license\n").hexdigest()}


def _platform(packages: list[Package]) -> dict[str, Any]:
    return {
        "debian": debian_notices(packages, lambda _: b"Synthetic copyright\n"),
        "layer_only": [],
        "cpython": {"version": "0", "supplemental": {}},
    }


def _evidence(folder: Path, platform: str) -> dict[str, Any]:
    _, arch = platform.split("/")
    package = ("example", arch, "2", "example-src", "2")
    early = ("example", arch, "1", "example-src", "1")
    resolved = _platform([package])
    old = debian_notices([early], lambda _: b"Earlier copyright\n")
    image_hash = hashlib.sha256(platform.encode()).hexdigest()
    stamp = {
        "platform": platform, "revision": REVISION, "tree": TREE, "image_id": f"sha256:{image_hash}",
        "layer_ids": [f"sha256:{digest * 64}" for digest in "123"],
    }
    runtime = resolved | {
        "uid": 10001, "platform": platform, "pip": {"vendors": {}, "installed_notices": {}, "bundled": []},
    }
    layers = {"snapshots": [[1, [early]], [3, [package]]], "shadowed": [{"snapshot": 1, "notice": old}]}
    folder.mkdir()
    (folder / "runtime.json").write_text(json.dumps({"image": stamp, "runtime": runtime}))
    (folder / "layers.json").write_text(json.dumps({"image": stamp, "layers": layers}))
    return runtime | {"layer_only": [old]}


def test_resolver_enforces_two_platforms_and_writes_deterministically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(inventory, "verify_pin", lambda _: None)
    monkeypatch.setattr(inventory, "verify_supplement", lambda _: None)
    amd, arm = (tmp_path / platform for platform in ("amd", "arm"))
    expected = {}
    for directory, platform in zip((amd, arm), inventory.PLATFORMS, strict=True):
        rows = _evidence(directory, platform)
        del rows["uid"], rows["platform"]
        expected[platform] = rows
    for name in ("first", "second"):
        inventory.resolve_inventory(amd, arm, REVISION, TREE, tmp_path / name)
    for platform, rows in expected.items():
        assert inventory.inventory_file(tmp_path / "first", platform).is_file(), f"Missing {platform} inventory"
        first = inventory.inventory_file(tmp_path / "first", platform).read_bytes()
        assert first == inventory.inventory_file(tmp_path / "second", platform).read_bytes()
        assert json.loads(first) == json.loads(json.dumps({"schema": 1, "platforms": {platform: rows}}))
    assert inventory.load_inventories(tmp_path / "first") == json.loads(json.dumps(expected))
    with pytest.raises(NoticeError, match=r"linux/amd64: evidence has the wrong platform"):
        inventory.resolve_inventory(arm, arm, REVISION, TREE, tmp_path / "wrong-arch")
    with pytest.raises(NoticeError, match=r"linux/amd64: evidence has the wrong platform, revision or tree"):
        inventory.resolve_inventory(amd, arm, "c" * 40, TREE, tmp_path / "wrong-revision")
    assert not (tmp_path / "wrong-arch").exists()
    assert not (tmp_path / "wrong-revision").exists()


def test_inventory_loader_requires_both_correctly_assigned_platform_files(tmp_path: Path) -> None:
    amd = inventory.inventory_file(tmp_path, "linux/amd64")
    arm = inventory.inventory_file(tmp_path, "linux/arm64")
    amd_rows = _platform([PACKAGE])
    arm_rows = _platform([("example", "arm64", "2", "example-src", "2")])
    amd.write_text(json.dumps({"schema": 1, "platforms": {"linux/amd64": amd_rows}}))
    with pytest.raises(FileNotFoundError, match=r"base-image-arm64\.json"):
        inventory.load_inventories(tmp_path)
    arm.write_bytes(amd.read_bytes())
    with pytest.raises(NoticeError, match=r"base-image-arm64\.json: expected exactly the linux/arm64 inventory"):
        inventory.load_inventories(tmp_path)
    arm.write_text(json.dumps({"schema": 1, "platforms": {"linux/arm64": arm_rows}}))
    assert inventory.load_inventories(tmp_path) == json.loads(json.dumps({
        "linux/amd64": amd_rows, "linux/arm64": arm_rows,
    }))
