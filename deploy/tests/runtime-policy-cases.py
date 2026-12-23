#!/usr/bin/env python3
"""Run runtime-policy.py's host mode end to end against a synthetic container.

A fake `docker` first on PATH answers `inspect` with the recorded valid declaration. For `exec ... process` it
runs the probe source the wrapper pipes to it against a synthetic /proc and root: the recorded PDU process
shape is docker-init (PID 1), the serving process (PID 7) and a health check invocation (PID 22). The
`root-write` probe returns the recorded UID 0 response. Each case changes one input and checks the wrapper's
exit status, its success line, its named failures and its artifact.
"""

import json
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace

POLICY = Path(__file__).with_name("runtime-policy.py")
SERVING = ["python", "-m", "hub.serve"]
SUCCESS = "runtime policy: read-only root (UID 0 write EROFS)"
MIB = 1024 * 1024
# The recorded PDU hub's processes; the probe itself runs as PID 99.
PROCESSES = {"1": ["/sbin/docker-init", "--", *SERVING], "7": SERVING, "22": [*SERVING, "ready"]}
PROBE_PID = 99
TMP_OPTIONS = "rw,nosuid,nodev,noexec,relatime"
# Engine fields and the mount record as the deploy case recorded them.
RECORD = {
    "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"], "CapAdd": None, "Privileged": False,
                   "SecurityOpt": ["no-new-privileges:true"],
                   "Tmpfs": {"/tmp": "size=64m,mode=1777,noexec,nosuid,nodev"}},
    "Mounts": [{"Destination": "/data", "Driver": "local", "Mode": "rw", "Name": "synthetic_inventory",
                "Propagation": "", "RW": True, "Type": "volume",
                "Source": "/var/lib/docker/volumes/synthetic_inventory/_data"}],
}
KEY_MOUNT = "/run/portsnplugs/snmpv3"
ROOT_RESPONSE = {"root-write": "EROFS", "failures": {}}
STATUS = "".join(f"{key}:\t{value}\n" for key, value in (
    ("Name", "python"), ("Uid", "10001\t10001\t10001\t10001"), ("Gid", "10001\t10001\t10001\t10001"),
    ("CapInh", "0" * 16), ("CapPrm", "0" * 16), ("CapEff", "0" * 16), ("CapBnd", "0" * 16), ("CapAmb", "0" * 16),
    ("NoNewPrivs", "1"),
))


def mountinfo(tmp_options: str, tmp_size_kib: int, key_mode: str | None) -> str:
    key = () if key_mode is None else (
        f"1008 1001 0:105 /synthetic/snmpv3-key {KEY_MOUNT} {key_mode},relatime - virtiofs virtiofs0 rw",)
    return "".join(f"{line}\n" for line in (
        "1001 1000 0:100 / / ro,relatime master:1 - overlay overlay rw,lowerdir=/synthetic/lower,upperdir=/up",
        "1002 1001 0:101 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw",
        "1003 1001 0:102 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755",
        f"1004 1001 0:103 / /tmp {tmp_options} - tmpfs tmpfs rw,size={tmp_size_kib}k",
        "1005 1001 254:1 /docker/volumes/synthetic_inventory/_data /data rw,relatime - ext4 /dev/vda1 rw,discard",
        "1006 1001 254:1 /docker/containers/synthetic/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/vda1 rw",
        "1007 1001 0:104 /docker-init /sbin/docker-init ro,relatime - overlay overlay ro",
        *key,
    ))


def fake_docker(arguments: list[str]) -> int:
    """Stand in for `docker inspect` and `docker exec -i [--user 0] <name> python - <mode> ...`."""
    case = Path(os.environ["RUNTIME_POLICY_CASE"])
    scenario = json.loads((case / "scenario.json").read_text())
    if arguments[0] == "inspect":
        key_mode = scenario["key-mode"]
        key = [] if key_mode is None else [
            {"Destination": KEY_MOUNT, "Mode": "", "Propagation": "rprivate", "RW": key_mode == "rw", "Type": "bind",
             "Source": "/synthetic/snmpv3-key"}]
        print(json.dumps([{**RECORD, "Mounts": [*RECORD["Mounts"], *key]}]))
        return 0
    if arguments[0] != "exec":
        print(f"fake docker: unexpected {arguments}", file=sys.stderr)
        return 2
    rest = arguments[2:]
    if rest[0] == "--user":
        rest = rest[2:]
    mode, probe_arguments = rest[3], rest[4:]
    source = sys.stdin.read()
    if mode == "root-write":
        print(json.dumps(ROOT_RESPONSE))
        return 0
    if "process-stdout" in scenario:
        print(scenario["process-stdout"])
        return 0
    real_statvfs = os.statvfs

    def statvfs(path):
        if Path(path) == case / "root" / "tmp":
            return SimpleNamespace(f_blocks=scenario["tmp-bytes"] // 4096, f_frsize=4096)
        return real_statvfs(path)

    namespace = {"__name__": "runtime_policy_probe"}
    exec(compile(source, "runtime-policy.py", "exec"), namespace)
    namespace["PROC"] = case / "proc"
    namespace["ROOT"] = case / "root"
    os.getpid = lambda: PROBE_PID
    os.statvfs = statvfs
    sys.argv = ["-", mode, *probe_arguments]
    return namespace["main"]()


def build_case(case: Path, processes: dict[str, list[str]], tmp_options: str, tmp_bytes: int, tmp_mode: int,
               process_stdout: str | None, key_mode: str | None) -> None:
    for pid, argv in {**processes, str(PROBE_PID): ["python", "-", "process"]}.items():
        directory = case / "proc" / pid
        directory.mkdir(parents=True)
        (directory / "cmdline").write_bytes(b"".join(arg.encode() + b"\0" for arg in argv))
        (directory / "status").write_text(STATUS)
        (directory / "mountinfo").write_text(mountinfo(tmp_options, tmp_bytes // 1024, key_mode))
    for point in ("tmp", "data"):
        (case / "root" / point).mkdir(parents=True)
    (case / "root" / "tmp").chmod(tmp_mode)
    scenario: dict[str, object] = {"tmp-bytes": tmp_bytes, "key-mode": key_mode}
    if process_stdout is not None:
        scenario["process-stdout"] = process_stdout
    (case / "scenario.json").write_text(json.dumps(scenario))
    shim = case / "bin" / "docker"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" fake-docker "$@"\n')
    shim.chmod(0o700)


def run_case(root: Path, name: str, *, processes=None, tmp_options=TMP_OPTIONS, tmp_bytes=64 * MIB,
             tmp_mode=0o1777, process_stdout=None, key_mode=None) -> tuple[subprocess.CompletedProcess, dict]:
    case = root / name
    build_case(case, PROCESSES if processes is None else processes, tmp_options, tmp_bytes, tmp_mode,
               process_stdout, key_mode)
    environment = {**os.environ, "PATH": f"{case / 'bin'}:{os.environ['PATH']}", "RUNTIME_POLICY_CASE": str(case)}
    run = subprocess.run(
        [sys.executable, str(POLICY), "container", "synthetic-hub", str(case / "hub"), json.dumps(SERVING),
         "/data:rw", *([] if key_mode is None else [f"{KEY_MOUNT}:ro"])], capture_output=True, text=True, timeout=60, check=False, env=environment,
    )
    (case / "wrapper.log").write_text(f"exit {run.returncode}\n--- stdout\n{run.stdout}--- stderr\n{run.stderr}")
    artifact = json.loads((case / "hub-policy.json").read_text())
    shutil.rmtree(case / "root")
    return run, artifact


def refused(run: subprocess.CompletedProcess, artifact: dict, names: set[str]) -> str:
    """A refused policy: exit 1, no success line, exactly the named failures, each printed by name."""
    assert run.returncode == 1, f"wrapper exited {run.returncode}"
    assert SUCCESS not in run.stdout + run.stderr, "wrapper printed the policy success line"
    assert set(artifact["failures"]) == names, f"failures {sorted(artifact['failures'])}, expected {sorted(names)}"
    for name in names:
        assert f"runtime policy failure {name}: " in run.stderr, f"stderr does not name {name}"
    assert f"runtime policy: {len(names)} failures for synthetic-hub" in run.stderr, run.stderr
    return f"exit 1 with {', '.join(sorted(names))}"


def accepted(run: subprocess.CompletedProcess, artifact: dict, *extra: str) -> str:
    assert run.returncode == 0, f"wrapper exited {run.returncode}: {run.stderr}"
    assert run.stdout.startswith(SUCCESS), run.stdout
    assert artifact["failures"] == {}, artifact["failures"]
    process = artifact["process"]
    assert process["serving"] == "7", process["serving"]
    assert set(process["mounts"]) == {"/", "/tmp", "/data", *extra}, sorted(process["mounts"])
    assert process["mounts"]["/tmp"]["fstype"] == "tmpfs", process["mounts"]["/tmp"]
    assert process["observed"] == {"tmpfs-bytes": 64 * MIB, "tmpfs-mode": "0o1777"}, process["observed"]
    return "serving PID 7 of docker-init 1, hub.serve 7 and hub.serve ready 22; mount table / /data /tmp" + "".join(f" {point}" for point in extra)


def main(run_directory: Path) -> int:
    root = run_directory / "runtime-policy"
    root.mkdir()
    two = {**PROCESSES, "8": SERVING}
    zero = {pid: argv for pid, argv in PROCESSES.items() if pid != "7"}
    no_table = json.dumps({"serving": "7", "observed": {"tmpfs-bytes": 64 * MIB, "tmpfs-mode": "0o1777"},
                           "failures": {}})
    null_entries = json.dumps({"serving": "7", "mounts": {"/": None, "/tmp": None},
                               "observed": {"tmpfs-bytes": 64 * MIB, "tmpfs-mode": "0o1777"}, "failures": {}})
    cases = [
        ("pdu-three-process", lambda: accepted(*run_case(root, "pdu-three-process"))),
        ("key-mount-read-only", lambda: accepted(*run_case(root, "key-mount-read-only", key_mode="ro"), KEY_MOUNT)),
        ("key-mount-writable", lambda: refused(*run_case(root, "key-mount-writable", key_mode="rw"),
                                               {"engine-mounts", "mount-set"})),
        ("zero-serving", lambda: refused(*run_case(root, "zero-serving", processes=zero),
                                         {"serving-process", "process-result"})),
        ("two-serving", lambda: refused(*run_case(root, "two-serving", processes=two),
                                        {"serving-process", "process-result"})),
        ("missing-mount-table", lambda: refused(*run_case(root, "missing-mount-table", process_stdout=no_table),
                                                {"process-result"})),
        ("null-mount-entries", lambda: refused(*run_case(root, "null-mount-entries", process_stdout=null_entries),
                                               {"process-result"})),
        ("not-json", lambda: refused(*run_case(root, "not-json", process_stdout="probe output"),
                                     {"process-result"})),
        ("tmpfs-32mib", lambda: refused(*run_case(root, "tmpfs-32mib", tmp_bytes=32 * MIB), {"tmpfs-size"})),
        ("tmpfs-mode-0755", lambda: refused(*run_case(root, "tmpfs-mode-0755", tmp_mode=0o755), {"tmpfs-mode"})),
    ]
    for flag in ("noexec", "nosuid", "nodev"):
        options = ",".join(option for option in TMP_OPTIONS.split(",") if option != flag)
        cases.append((f"tmpfs-without-{flag}", lambda flag=flag, options=options: refused(
            *run_case(root, f"tmpfs-without-{flag}", tmp_options=options), {"tmpfs-mount-options"})))
    failures = []
    for name, check in cases:
        try:
            print(f"ok {name}: {check()}", flush=True)
        except Exception as error:
            failures.append(name)
            print(f"FAILED {name}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
            traceback.print_exc()
    if failures:
        print(f"{len(failures)} of {len(cases)} runtime policy cases failed: {' '.join(failures)}", file=sys.stderr)
        return 1
    print(f"{len(cases)} cases passed: runtime policy wrapper on the recorded PDU process shape, ambiguous, "
          "missing and malformed serving-process results, a read-only and a writable key mount, and each invalid /tmp observation")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "fake-docker":
        sys.exit(fake_docker(sys.argv[2:]))
    sys.exit(main(Path(sys.argv[1])))
