"""Check a running hub container's runtime policy from the Engine and from inside its namespaces.

Host:      python3 runtime-policy.py container <container> <artifact prefix> <serving marker> [<mount>:<rw|ro>]...
Container: the host mode pipes this file to `python -` for the `process` and `root-write` probes.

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


def mounts(pid: str) -> dict[str, dict[str, object]]:
    table = {}
    for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines():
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
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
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


def process_probe(marker: str, expected: dict[str, str]) -> dict[str, object]:
    me = str(os.getpid())
    pids = [entry.name for entry in Path("/proc").iterdir() if entry.name.isdigit() and entry.name != me]
    commands = {pid: Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode() for pid in pids}
    # The init process's command line repeats the service command after "--".
    serving = [pid for pid, command in commands.items()
               if marker in command and not command.split(" ", 1)[0].endswith("docker-init")]
    if len(serving) != 1:
        return {"serving-process": {"marker": marker, "processes": commands}}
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
    info = os.statvfs("/tmp")
    if info.f_blocks * info.f_frsize != TMPFS_SIZE:
        failures["tmpfs-size"] = info.f_blocks * info.f_frsize
    if stat.S_IMODE(os.stat("/tmp").st_mode) != 0o1777:
        failures["tmpfs-mode"] = oct(stat.S_IMODE(os.stat("/tmp").st_mode))
    for point in ("/tmp", *(point for point, mode in expected.items() if mode == "rw")):
        probe = Path(point) / f".policy-probe-{me}"
        try:
            probe.write_text("policy\n")
            probe.unlink()
        except OSError as error:
            failures[f"write-{point}"] = errno.errorcode.get(error.errno or 0, str(error))
    return {"serving": serving[0], "mounts": table, "failures": failures}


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


def container(name: str, prefix: str, marker: str, specs: list[str]) -> int:
    expected = dict(spec.rsplit(":", 1) for spec in specs)
    source = Path(__file__).read_text()
    record, = json.loads(subprocess.check_output(["docker", "inspect", name], timeout=30))
    failures = engine_failures(record, expected)
    results = {}
    for mode, user in (("process", []), ("root-write", ["--user", "0"])):
        run = subprocess.run(
            ["docker", "exec", "-i", *user, name, "python", "-", mode, marker, *specs],
            input=source, capture_output=True, text=True, timeout=30, check=False,
        )
        if run.returncode:
            failures[f"{mode}-probe"] = run.stderr.strip()[-400:]
            continue
        results[mode] = json.loads(run.stdout)
        failures |= results[mode].pop("failures", {})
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
        print(json.dumps(process_probe(rest[0], dict(spec.rsplit(":", 1) for spec in rest[1:]))))
        return 0
    if mode == "root-write":
        print(json.dumps(root_write_probe()))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
