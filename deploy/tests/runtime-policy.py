"""Check a running hub container's runtime policy from the Engine and from inside its namespaces.

Host:      python3 runtime-policy.py container <container> <artifact prefix> <serving argv JSON> [<mount>:<rw|ro>]...
Container: the host mode pipes this file to `python -` for the `process` and `root-write` probes.

The serving process is the one process whose argv equals the given argv exactly, so neither the init process
nor a health check invocation matches. Zero or several matches, a probe result without a resolved serving PID,
a mount table and a failure map, or output that is not JSON is a named failure.

The host mode reads the Engine configuration, then runs a probe as the service user and a probe as UID 0 in
the container. It prints every failure, so a broken setting shows both its configuration and its observed
effect, and exits 1 if any check failed. The read-only root, the tmpfs /tmp and every listed mount are the
expected application mounts. Engine-managed proc, dev, sys, resolver and init mounts are excluded.
"""

import errno
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

SERVICE_ID = 10001
TMPFS_OPTIONS = {"size=64m", "mode=1777", "noexec", "nosuid", "nodev"}
TMPFS_SIZE = 64 * 1024 * 1024
# The Engine binds its init at /sbin/docker-init or, in newer releases, /usr/sbin/docker-init.
ENGINE_FILES = {"/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/sbin/docker-init", "/usr/sbin/docker-init"}
ENGINE_TREES = ("/proc", "/sys", "/dev")
ROOT_PROBE = "/usr/local/lib/portsnplugs-policy-probe"
# The process probe reads these; deploy/tests/runtime-policy-cases.py points them at a synthetic container.
PROC = Path("/proc")
ROOT = Path("/")


def mounts(pid: str) -> dict[str, dict[str, object]]:
    table = {}
    for line in (PROC / pid / "mountinfo").read_text().splitlines():
        before, after = line.split(" - ", 1)
        fields = before.split()
        fstype, _, superoptions = after.split(" ", 2)
        point = fields[4].replace("\\040", " ")
        if point in ENGINE_FILES or any(point == tree or point.startswith(tree + "/") for tree in ENGINE_TREES):
            continue
        table[point] = {"fstype": fstype, "options": sorted(fields[5].split(",")),
                        "super": sorted(superoptions.split(","))}
    return table


def status(pid: str) -> dict[str, str]:
    lines = (PROC / pid / "status").read_text().splitlines()
    return {key: value.strip() for key, _, value in (line.partition(":") for line in lines)}


def privilege_failures(label: str, fields: dict[str, str], uid: int) -> dict[str, object]:
    failures: dict[str, object] = {}
    ids = [fields["Uid"].split(), fields["Gid"].split()]
    if any(int(value) != uid for value in (*ids[0], *ids[1])):
        failures[f"{label}-uid-gid"] = ids
    capabilities = {name: fields[name] for name in ("CapEff", "CapPrm", "CapBnd", "CapAmb")}
    if any(int(value, 16) for value in capabilities.values()):
        failures[f"{label}-capabilities"] = capabilities
    if fields.get("NoNewPrivs") != "1":
        failures[f"{label}-no-new-privileges"] = fields.get("NoNewPrivs")
    return failures


def process_probe(command: list[str], expected: dict[str, str]) -> dict[str, object]:
    me = str(os.getpid())
    pids = [entry.name for entry in PROC.iterdir() if entry.name.isdigit() and entry.name != me]
    commands = {pid: (PROC / pid / "cmdline").read_bytes().decode().split("\0")[:-1] for pid in pids}
    serving = sorted(pid for pid, argv in commands.items() if argv == command)
    if len(serving) != 1:
        listing = {pid: " ".join(argv) for pid, argv in commands.items()}
        return {"serving": None, "mounts": None,
                "failures": {"serving-process": {"expected": command, "matches": serving, "processes": listing}}}
    failures: dict[str, object] = {}
    for pid in pids:
        failures |= privilege_failures(f"process-{pid}", status(pid), SERVICE_ID)
    failures |= privilege_failures("probe", status(me), SERVICE_ID)
    table = mounts(serving[0])
    if table != mounts(me):
        failures["mountinfo-namespace"] = {"serving": table, "probe": mounts(me)}
    root = table.get("/", {})
    if "ro" not in root.get("options", []):
        failures["mount-root-read-only"] = root
    actual = {point: ("ro" if "ro" in entry["options"] else "rw") for point, entry in table.items()}
    wanted = {"/": "ro", "/tmp": "rw", **expected}
    if actual != wanted:
        failures["mount-set"] = {"expected": wanted, "observed": actual}
    tmp = table.get("/tmp", {})
    flags = set(tmp.get("options", []))
    if tmp.get("fstype") != "tmpfs" or not {"noexec", "nosuid", "nodev"} <= flags:
        failures["tmpfs-mount-options"] = tmp
    info = os.statvfs(ROOT / "tmp")
    observed = {"tmpfs-bytes": info.f_blocks * info.f_frsize,
                "tmpfs-mode": oct(stat.S_IMODE(os.stat(ROOT / "tmp").st_mode))}
    if observed["tmpfs-bytes"] != TMPFS_SIZE:
        failures["tmpfs-size"] = observed["tmpfs-bytes"]
    if observed["tmpfs-mode"] != oct(0o1777):
        failures["tmpfs-mode"] = observed["tmpfs-mode"]
    for point in ("/tmp", *(point for point, mode in expected.items() if mode == "rw")):
        probe = ROOT / point.lstrip("/") / f".policy-probe-{me}"
        try:
            probe.write_text("policy\n")
            probe.unlink()
        except OSError as error:
            failures[f"write-{point}"] = errno.errorcode.get(error.errno or 0, str(error))
    return {"serving": serving[0], "mounts": table, "observed": observed, "failures": failures}


def root_write_probe() -> dict[str, object]:
    failures = privilege_failures("root-probe", status(str(os.getpid())), 0)
    try:
        with open(ROOT_PROBE, "x") as handle:
            handle.write("policy\n")
    except OSError as error:
        if error.errno != errno.EROFS:
            failures["root-write"] = errno.errorcode.get(error.errno or 0, str(error))
        else:
            return {"root-write": "EROFS", "failures": failures}
    else:
        os.unlink(ROOT_PROBE)
        failures["root-write"] = "UID 0 wrote to the image root"
    return {"root-write": None, "failures": failures}


def mount_record(entry: object) -> bool:
    """A mount record as mounts() emits it: a filesystem type and lists of mount and superblock options."""
    return isinstance(entry, dict) and isinstance(entry.get("fstype"), str) and all(
        isinstance(entry.get(key), list) and all(isinstance(option, str) for option in entry[key])
        for key in ("options", "super"))


def malformed(mode: str, result: object) -> str | None:
    """Name what a probe result lacks; a policy success needs every part of a success-shaped result."""
    if not isinstance(result, dict) or not isinstance(result.get("failures"), dict):
        return "no failure map"
    if mode == "process":
        serving, table = result.get("serving"), result.get("mounts")
        if not (isinstance(serving, str) and serving.isdigit()):
            return "no resolved serving PID"
        if not isinstance(table, dict) or not {"/", "/tmp"} <= set(table):
            return "no mount table with / and /tmp"
        if not all(mount_record(entry) for entry in table.values()):
            return "a mount record without its filesystem type and option lists"
    elif result.get("root-write") != "EROFS" and not result["failures"]:
        return "no root write result"
    return None


def engine_failures(record: dict, expected: dict[str, str]) -> dict[str, object]:
    host = record["HostConfig"]
    failures: dict[str, object] = {}
    if host.get("ReadonlyRootfs") is not True:
        failures["engine-read-only-root"] = host.get("ReadonlyRootfs")
    if host.get("CapDrop") != ["ALL"] or host.get("CapAdd") or host.get("Privileged"):
        failures["engine-capabilities"] = {key: host.get(key) for key in ("CapDrop", "CapAdd", "Privileged")}
    if "no-new-privileges:true" not in (host.get("SecurityOpt") or []):
        failures["engine-no-new-privileges"] = host.get("SecurityOpt")
    tmpfs = host.get("Tmpfs") or {}
    if set(tmpfs) != {"/tmp"} or set(tmpfs["/tmp"].split(",")) != TMPFS_OPTIONS:
        failures["engine-tmpfs"] = tmpfs
    declared = {mount["Destination"]: ("rw" if mount["RW"] else "ro") for mount in record["Mounts"]}
    if declared != expected:
        failures["engine-mounts"] = {"expected": expected, "observed": declared}
    return failures


def container(name: str, prefix: str, command: str, specs: list[str]) -> int:
    expected = dict(spec.rsplit(":", 1) for spec in specs)
    source = Path(__file__).read_text()
    record, = json.loads(subprocess.check_output(["docker", "inspect", name], timeout=30))
    failures = engine_failures(record, expected)
    results = {}
    for mode, user in (("process", []), ("root-write", ["--user", "0"])):
        run = subprocess.run(
            ["docker", "exec", "-i", *user, name, "python", "-", mode, command, *specs],
            input=source, capture_output=True, text=True, timeout=30, check=False,
        )
        if run.returncode:
            failures[f"{mode}-probe"] = run.stderr.strip()[-400:]
            continue
        try:
            result = json.loads(run.stdout)
        except ValueError:
            result = None
        problem = malformed(mode, result)
        if problem:
            failures[f"{mode}-result"] = {"problem": problem, "stdout": run.stdout[-400:]}
        if isinstance(result, dict):
            probe_failures = result.pop("failures", {})
            results[mode] = result
            if isinstance(probe_failures, dict):
                failures |= probe_failures
    Path(f"{prefix}-policy.json").write_text(json.dumps(
        {"engine": record["HostConfig"], "mounts": record["Mounts"], **results, "failures": failures},
        indent=2, sort_keys=True))
    for key, value in sorted(failures.items()):
        print(f"runtime policy failure {key}: {json.dumps(value, sort_keys=True)}", file=sys.stderr)
    if failures:
        print(f"runtime policy: {len(failures)} failures for {name}", file=sys.stderr)
        return 1
    mounted = " ".join(f"{point}:{mode}" for point, mode in sorted(expected.items()))
    print(f"runtime policy: read-only root (UID 0 write EROFS), capabilities 0, NoNewPrivs 1, UID/GID "
          f"{SERVICE_ID}, tmpfs /tmp size=64m mode=1777 noexec nosuid nodev, mounts / /tmp {mounted}")
    return 0


def main() -> int:
    mode, *rest = sys.argv[1:]
    if mode == "container":
        return container(rest[0], rest[1], rest[2], rest[3:])
    if mode == "process":
        print(json.dumps(process_probe(json.loads(rest[0]), dict(spec.rsplit(":", 1) for spec in rest[1:]))))
        return 0
    if mode == "root-write":
        print(json.dumps(root_write_probe()))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
