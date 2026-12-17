"""Read the stock and supplemental notices inside the final Linux image."""

import hashlib
import json
import os
import re
import subprocess
import sys
import sysconfig
import zipfile
from collections.abc import Callable
from email import message_from_bytes
from importlib.metadata import distribution
from pathlib import Path, PurePosixPath
from typing import TypedDict

STATUS = "/var/lib/dpkg/status"
DOCS = "/usr/share/doc/"
COMMON = "/usr/share/common-licenses/"
SUPPLEMENT = "/app/licenses/base/cpython/"
GFDL_ALIAS = COMMON + "GFDL-3"
GFDL_TARGET = "GFDL-1.3"
GZIP_COPYRIGHT = "1ca5dd5098fe2e1c0f0d05196f5b3da8b414a807702e6ca8b536eb5fd3059130"
REFERENCE = re.compile(
    rb"(?<![\w/])" + rb"(?:\r?\n[ \t]+)?".join([b"/usr/", b"share/", b"common-licenses/", b""])
    + rb"([a-zA-Z0-9][a-zA-Z0-9._+-]*)"
)
VENDOR_NOTICE = re.compile(r"(?:licen[cs]e|copying|copyright|authors|notice)(?:[._ -].*)?", re.I)
Package = tuple[str, str, str, str, str]


class NoticeError(ValueError):
    pass


class Text(TypedDict):
    path: str
    sha256: str


class DebianNotice(TypedDict):
    package: Package
    copyright: Text
    references: list[str]


class DebianNotices(TypedDict):
    packages: list[DebianNotice]
    common: dict[str, str]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise NoticeError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_text_bytes(path: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise NoticeError(f"{path}: {error.strerror}") from error


def text_digest(path: str, data: bytes) -> str:
    require(bool(data.strip()), f"{path}: empty notice")
    return sha256(data)


def text_record(path: str, data: bytes) -> Text:
    return {"path": path, "sha256": text_digest(path, data)}


def installed_packages(status: bytes) -> list[Package]:
    packages: dict[tuple[str, str], Package] = {}
    for paragraph in re.split(r"\n[ \t]*\n", status.decode().strip()):
        fields = dict(
            (key, value.strip())
            for line in paragraph.splitlines()
            if line and not line[0].isspace()
            for key, value in [line.split(":", 1)]
        )
        if fields.get("Status") != "install ok installed":
            continue
        name, arch, version = (fields[key] for key in ("Package", "Architecture", "Version"))
        source = fields.get("Source", name)
        match = re.fullmatch(r"([^ ]+)(?: \(([^)]+)\))?", source)
        if not match or not name or not arch or not version:
            raise NoticeError(f"Invalid dpkg identity: {name} {arch} {version} {source}")
        identity = (name, arch)
        require(identity not in packages, f"Duplicate installed dpkg package {name}:{arch}")
        packages[identity] = (name, arch, version, match[1], match[2] or version)
    require(bool(packages), "No installed package rows in dpkg status")
    return sorted(packages.values())


def delegated_paths(data: bytes) -> list[str]:
    return sorted({COMMON + name.decode().rstrip(".") for name in REFERENCE.findall(data)})


def debian_notices(packages: list[Package], read: Callable[[str], bytes]) -> DebianNotices:
    rows: list[DebianNotice] = []
    for package in packages:
        copyright_path = DOCS + package[0] + "/copyright"
        data = read(copyright_path)
        rows.append({
            "package": package,
            "copyright": text_record(copyright_path, data),
            "references": delegated_paths(data),
        })
    references = sorted({path for row in rows for path in row["references"]})
    return {"packages": rows, "common": {path: text_digest(path, read(path)) for path in references}}


def gzip_alias(debian: DebianNotices) -> dict[str, str]:
    matches = [row for row in debian["packages"] if row["package"][0] == "gzip"]
    require(len(matches) == 1, "Expected one installed gzip package")
    row = matches[0]
    require(row["package"][2] == "1.12-1", "Review the gzip copyright alias for the new gzip version")
    require(row["copyright"]["sha256"] == GZIP_COPYRIGHT and GFDL_ALIAS in row["references"],
            "gzip copyright no longer matches the source and its GFDL-3 pointer")
    try:
        target = os.readlink(GFDL_ALIAS)
    except OSError as error:
        raise NoticeError(f"{GFDL_ALIAS}: {error.strerror}") from error
    require(target == GFDL_TARGET, f"{GFDL_ALIAS}: expected the relative target {GFDL_TARGET}, got {target}")
    digest = text_digest(COMMON + target, read_text_bytes(COMMON + target))
    require(debian["common"][GFDL_ALIAS] == digest, f"{GFDL_ALIAS}: differs from the stock {target} bytes")
    return {"path": GFDL_ALIAS, "target": target, "sha256": digest}


def system_library_owners(paths: set[str]) -> dict[str, str]:
    def merged_path(path: str) -> str:
        return path.removeprefix("/usr") if path.startswith(("/usr/lib/", "/usr/lib64/")) else path

    queries = sorted({"*/" + Path(path).name for path in paths})
    require(bool(queries), "CPython shared-library readback has no Debian libraries")
    output = subprocess.check_output(["dpkg-query", "--search", *queries], text=True, timeout=10)
    owners = {}
    for line in output.splitlines():
        package, filename = line.split(": ", 1)
        if filename.startswith("/"):
            owners[merged_path(filename)] = package.split(":", 1)[0]
    result = {}
    for path in sorted(paths):
        package = owners.get(merged_path(path))
        if not package:
            raise NoticeError(f"{path}: no Debian package owns the linked CPython library")
        result[path] = package
    return result


def cpython_notices(stdlib: Path) -> dict[str, object]:
    require(sys.implementation.name == "cpython", "Expected a CPython runtime")
    supplemental = {
        str(path): text_digest(str(path), read_text_bytes(str(path)))
        for path in sorted(Path(SUPPLEMENT).rglob("*")) if path.is_file()
    }
    require(bool(supplemental), f"{SUPPLEMENT}: no incorporated software notices")
    standard = str(stdlib / "LICENSE.txt")
    libdir = Path(sysconfig.get_config_var("LIBDIR"))
    library = libdir / sysconfig.get_config_var("INSTSONAME")
    binaries = [Path(sys.executable), library, *sorted((stdlib / "lib-dynload").glob("*.so"))]
    linkage: dict[str, dict[str, str]] = {}
    output = subprocess.check_output(["ldd", *map(str, binaries)], text=True, timeout=15)
    binary_name = ""
    for line in output.splitlines():
        if line.startswith("/") and line.endswith(":"):
            binary_name = Path(line[:-1]).name
            linkage[binary_name] = {}
        elif binary_name and " => " in line:
            soname, path = line.strip().split(" => ", 1)
            linkage[binary_name][soname] = path.split(" (", 1)[0]
    require(linkage.keys() == {binary.name for binary in binaries}, "Incomplete CPython shared-library readback")
    system_paths = {path for paths in linkage.values() for path in paths.values()
                    if path.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"))}
    marker_names = {
        "_decimal": b"mpdecimal", "_sha3": b"Hacl_Hash_SHA3", "pyexpat": b"XML_ParserCreate",
        "_blake2": b"blake2b", "libpython3": b"mimalloc",
    }
    markers = {}
    for binary in binaries:
        stem = binary.name.split(".", 1)[0]
        if marker := marker_names.get(stem):
            data = binary.read_bytes()
            require(marker.lower() in data.lower(), f"{binary}: expected compiled code marker {marker!r}")
            markers[str(binary)] = {"sha256": sha256(data), "marker": marker.decode()}
    require(len(markers) == len(marker_names), "Missing binaries for CPython incorporated components")
    return {
        "version": sys.version.split()[0],
        "license": text_record(standard, read_text_bytes(standard)),
        "supplemental": supplemental,
        "config_args": sysconfig.get_config_var("CONFIG_ARGS"),
        "binaries": markers,
        "shared_libraries": linkage,
        "shared_library_packages": system_library_owners(system_paths),
    }


def vendor_versions(data: bytes) -> dict[str, str]:
    versions: dict[str, str] = {}
    for line in data.decode().splitlines():
        name, version = line.strip().split("==")
        require(bool(name and version) and name not in versions, f"Invalid pip vendor row: {line}")
        versions[name] = version
    require(bool(versions), "pip's vendor manifest is empty")
    return versions


def is_pip_attribution(path: str, prefix: str) -> bool:
    if path.endswith("/"):
        return False
    if path.startswith(prefix):
        return True
    name = PurePosixPath(path).name
    return (path.startswith("pip/_vendor/") and not name.endswith((".py", ".pyc", ".pyi"))
            and VENDOR_NOTICE.fullmatch(name) is not None)


def pip_notices(stdlib: Path) -> dict[str, object]:
    dist = distribution("pip")
    files = dist.files
    require(bool(files), "Installed pip is missing its distribution RECORD")
    assert files is not None
    vendor_file = "pip/_vendor/vendor.txt"
    installed_vendors = [file for file in files if str(file) == vendor_file]
    require(len(installed_vendors) == 1, "Installed pip is missing its vendor manifest")
    vendor_path = str(installed_vendors[0].locate())
    vendors = vendor_versions(read_text_bytes(vendor_path))
    prefix = f"pip-{dist.version}.dist-info/licenses/"
    installed = {}
    for file in files:
        if is_pip_attribution(str(file), prefix):
            path = str(file.locate())
            installed[str(file)] = text_digest(path, read_text_bytes(path))
    require(any(item.startswith(prefix) for item in installed), f"{prefix}: no installed pip attribution files")
    copies = []
    for wheel in sorted((stdlib / "ensurepip/_bundled").glob("*.whl")):
        with zipfile.ZipFile(wheel) as archive:
            members = archive.namelist()
            require(len(set(members)) == len(members), f"{wheel}: duplicate members")
            metadata, = (item for item in members if item.endswith(".dist-info/METADATA"))
            message = message_from_bytes(archive.read(metadata))
            require(message["Name"] == "pip" and message["Version"] == dist.version,
                    f"{wheel}: unexpected ensurepip wheel identity")
            require(vendor_versions(archive.read(vendor_file)) == vendors,
                    f"{wheel}: vendored packages differ from installed pip")
            embedded = {
                item: text_digest(f"{wheel}!{item}", archive.read(item))
                for item in members if is_pip_attribution(item, prefix)
            }
            for item in sorted(installed.keys() | embedded.keys()):
                require(installed.get(item) == embedded.get(item),
                        f"{wheel}!{item}: attribution differs from the installed pip copy")
        copies.append({"wheel": {"path": str(wheel), "sha256": sha256(wheel.read_bytes())}, "notices": embedded})
    require(bool(copies), f"{stdlib}/ensurepip/_bundled: no bundled pip wheel")
    return {
        "version": dist.version,
        "installed_root": str(installed_vendors[0].locate().parents[2]),
        "installed_notices": installed,
        "vendor_manifest": text_record(vendor_path, read_text_bytes(vendor_path)),
        "vendors": vendors,
        "bundled": copies,
    }


def main() -> None:
    platform, = sys.argv[1:]
    require(os.getuid() == 10001, f"Expected serving UID 10001, got {os.getuid()}")
    architecture = subprocess.check_output(["dpkg", "--print-architecture"], text=True, timeout=5).strip()
    require(platform == f"linux/{architecture}", f"Expected {platform}, container reports linux/{architecture}")
    stdlib = Path(sysconfig.get_path("stdlib"))
    debian = debian_notices(installed_packages(read_text_bytes(STATUS)), read_text_bytes)
    print(json.dumps({
        "platform": platform,
        "uid": os.getuid(),
        "debian": debian,
        "gzip_alias": gzip_alias(debian),
        "cpython": cpython_notices(stdlib),
        "pip": pip_notices(stdlib),
    }))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        sys.exit(str(error))
