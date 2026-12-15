"""Install the image's pinned Debian packages from frozen, signed snapshot sources.

Runs as root in the runtime base image during the build, from a read-only bind of deploy/debian:
    python3 install.py install       replace the inherited sources, then install exactly the pins in `packages`
    python3 install.py transaction   replace the sources, then print the unpinned transaction for REQUEST
`scripts/image-inputs` runs the transaction mode on each target architecture to resolve and check the pins.
"""

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUEST = ("openssl",)
KEYRING = "/usr/share/keyrings/debian-archive-keyring.gpg"
SOURCES = Path("/etc/apt/sources.list.d/snapshot.sources")
SNAPSHOT = re.compile(r"https://snapshot\.debian\.org/archive/(debian|debian-security)/(\d{8}T\d{6}Z)/")
PIN = re.compile(r"([a-z0-9][a-z0-9+.-]+)=([A-Za-z0-9.+~:-]+)")
# apt-get -s prints one line per action: "Inst <name> [<old>] (<new> <release> [<arch>])".
ACTION = re.compile(r"(Inst|Remv|Purg|Conf) (\S+)(?: \[([^]]+)\])?(?: \((\S+) .*\))?")


class InputError(Exception):
    """The build inputs or the apt state do not match the frozen sources and pins."""


def read_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for number, line in enumerate((HERE / "packages").read_text(encoding="ascii").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        if match is None or match[1] in pins:
            raise InputError(f"packages:{number} must be one unique name=version pin")
        pins[match[1]] = match[2]
    for name in REQUEST:
        if name not in pins:
            raise InputError(f"missing pin: requested package {name} has no exact version in packages")
    return pins


def frozen_sources() -> str:
    """Validate the tracked deb822 sources: signed by the archive keyring, one snapshot date, no trust override."""
    text = (HERE / "snapshot.sources").read_text(encoding="ascii")
    dates = set()
    stanzas = [stanza for stanza in text.split("\n\n") if stanza.strip() and not stanza.lstrip().startswith("#")]
    if not stanzas:
        raise InputError("snapshot.sources has no source stanza")
    for stanza in stanzas:
        fields = dict(line.split(": ", 1) for line in stanza.splitlines() if not line.startswith("#"))
        if fields.get("Signed-By") != KEYRING or "Trusted" in fields:
            raise InputError(f"snapshot source must be signed by {KEYRING} without a trust override")
        if fields.get("Check-Valid-Until") != "no":
            raise InputError("snapshot source must scope Check-Valid-Until: no to the frozen archive")
        for uri in fields.get("URIs", "").split():
            match = SNAPSHOT.match(uri + "/")
            if match is None:
                raise InputError(f"snapshot source URI is not a dated snapshot archive: {uri}")
            dates.add(match[2])
    if len(dates) != 1:
        raise InputError(f"snapshot sources must share one date, found {sorted(dates)}")
    return text


def apt(*arguments: str) -> str:
    result = subprocess.run(["apt-get", *arguments], capture_output=True, text=True, check=False)
    sys.stderr.write(result.stderr)
    if result.returncode:
        sys.stderr.write(result.stdout)
        raise InputError(f"apt-get {arguments[0]} exited {result.returncode}")
    return result.stdout


def replace_sources() -> None:
    text = frozen_sources()
    inherited = [Path("/etc/apt/sources.list"), *Path("/etc/apt/sources.list.d").iterdir()]
    for path in inherited:
        path.unlink(missing_ok=True)
    SOURCES.write_text(text, encoding="ascii")
    apt("update", "--error-on=any", "-o", "Acquire::Retries=3")
    check_active_sources()


def check_active_sources() -> None:
    """Every package index apt will consume comes from the frozen snapshot."""
    policy = subprocess.run(["apt-cache", "policy"], capture_output=True, text=True, check=True).stdout
    active = re.findall(r"^ *-?\d+ (\S+) \S+ \S+ Packages$", policy, re.M)
    if not active:
        raise InputError("apt policy lists no package index")
    for uri in active:
        if SNAPSHOT.match(uri.rstrip("/") + "/") is None:
            raise InputError(f"active apt source is not a frozen snapshot: {uri}")
    print(f"active apt sources: {len(active)} frozen snapshot indexes", file=sys.stderr)


def transaction(*packages: str) -> dict[str, str]:
    actions: dict[str, str] = {}
    for line in apt("install", "--simulate", "--no-install-recommends", *packages).splitlines():
        match = ACTION.fullmatch(line)
        if match is None:
            continue
        kind, name, _, version = match.groups()
        if kind in ("Remv", "Purg"):
            raise InputError(f"the apt transaction removes {name}")
        if kind == "Inst":
            actions[name.split(":", 1)[0]] = version
    return actions


def install() -> None:
    pins = read_pins()
    replace_sources()
    requested = [f"{name}={version}" for name, version in pins.items()]
    planned = transaction(*requested)
    for name, version in sorted(planned.items()):
        if name not in pins:
            raise InputError(f"missing pin: the apt transaction installs or upgrades {name} {version}")
        if pins[name] != version:
            raise InputError(f"the apt transaction installs {name} {version}, pinned {pins[name]}")
    apt("install", "--yes", "--no-install-recommends", *requested)
    query = subprocess.run(
        ["dpkg-query", "--show", "--showformat", "${Package}=${Version}\\n", *pins],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    if sorted(query) != sorted(requested):
        raise InputError(f"installed versions {sorted(query)} differ from the pins {sorted(requested)}")
    for path in Path("/var/lib/apt/lists").iterdir():
        if path.is_file():
            path.unlink()
    print(f"installed {' '.join(requested)} from the frozen snapshot", file=sys.stderr)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    try:
        if mode == "install":
            install()
        elif mode == "transaction":
            replace_sources()
            planned = transaction(*REQUEST)
            # A requested package the base already holds at the snapshot's version is pinned at that version.
            for name in REQUEST:
                if name not in planned:
                    planned[name] = subprocess.run(
                        ["dpkg-query", "--show", "--showformat", "${Version}", name],
                        capture_output=True, text=True, check=True,
                    ).stdout
            for name, version in sorted(planned.items()):
                print(f"{name}={version}")
        else:
            print("Usage: install.py install|transaction", file=sys.stderr)
            return 2
    except InputError as error:
        print(f"debian inputs: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
