import argparse
import gzip
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

RAW_LIMIT = 1 << 30
COMPRESSED_LIMIT = 100 << 20
PHASE_ROW = re.compile(r"([a-z][a-z0-9-]*) exit=([0-9]+) wall=[0-9]+s last=(.*)")
CASE_COUNT = re.compile(r"(?:^|\s)[1-9][0-9]* (?:[a-z -]*\b(?:cases?|checks?) )?passed\b", re.M)
SOURCE_TOTALS = re.compile(r"[1-9][0-9]* shipped components: [0-9]+ ordinary, [0-9]+ listed")
CASE_PHASES = frozenset({
    "image-workflow", "runtime-policy", "image-metadata", "image-inputs", "image-promotion", "hub-tests",
    "browser", "demo", "container", "container-setup-firefox", "container-machine", "deploy", "authenticated-profiles",
    "recovery", "export", "live", "readers", "readers-pdu", "readers-switch", "readers-snmpv3",
    "readers-switch-v3", "readers-redfish", "readers-bmc", "portability", "docs-smoke", "release-check", "control-browser", "control-baseline",
    "control-containment",
})
REPORT_FILES = ("platform", "rows.md", "THIRD-PARTY-NOTICES.txt", "THIRD-PARTY-WEB-NOTICES.txt")
SOURCE_FILES = ("release-sources.json", "release-sources-debian.json")
ROOT = Path(__file__).resolve().parents[1]


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_regular(file: Path) -> str:
    require(stat.S_ISREG(file.lstat().st_mode), f"expected regular file: {file}")
    return file.read_bytes().decode("utf-8", errors="replace")


def check_directory(directory: Path) -> None:
    require(stat.S_ISDIR(directory.lstat().st_mode), f"expected regular directory: {directory}")


def sequence_phases(case: str) -> list[str]:
    rows = subprocess.check_output(
        ["scripts/sequence", "--list-cases"], cwd=ROOT, text=True, timeout=15,
    ).splitlines()
    matching = [phases for name, phases, _ in (row.split("\t") for row in rows) if name == case]
    require(len(matching) == 1, f"expected one sequence selector: {case}")
    return matching[0].split()


def check_run(run: Path, revision: str, tree: str, phases: list[str]) -> None:
    check_directory(run)
    lines = read_regular(run / "summary.txt").split("\n")
    header = f"revision {revision} tree {tree}"
    require(lines[0] == header, "summary revision or tree differs from the expected pin")
    require(lines[-3:] == [f"steps: {len(phases)}/{len(phases)} completed", "result: ok", ""],
            "summary is incomplete or failed")
    rows = [match.groups() for line in lines if (match := PHASE_ROW.fullmatch(line))]
    require([phase for phase, _, _ in rows] == phases, "summary phases differ from the ordered plan")
    for phase, rc, last in rows:
        require(rc == "0", f"{phase}: exit {rc}")
        output = read_regular(run / f"{phase}.log")
        require(output.removesuffix("\n").rsplit("\n", 1)[-1] == last, f"{phase}: summary last line differs from log")
        timing = read_regular(run / f"{phase}.time")
        for field in ("real", "user", "sys"):
            require(re.search(rf"^{field} [0-9]+(?:\.[0-9]+)?$", timing, re.M), f"{phase}: missing {field} timing")
        if phase in CASE_PHASES:
            require(CASE_COUNT.search(output), f"{phase}: missing passing case count")
        if phase == "checkout":
            require(last == "Source gitlinks 0", "checkout did not confirm zero source gitlinks")
        if phase == "dependency-advisories":
            check_directory(run / "osv")
            for name in ("report.json", "scanner.stderr", "scanner.exit"):
                read_regular(run / "osv" / name)
        if phase == "published-sources":
            require(SOURCE_TOTALS.fullmatch(last), f"{phase}: missing component totals")
            total, ordinary, listed = map(int, re.findall(r"[0-9]+", last))
            require(total == ordinary + listed, f"{phase}: inconsistent component totals")
            check_directory(run / phase)
            count = 0
            for name in SOURCE_FILES:
                text = read_regular(run / phase / name)
                require(text.strip(), f"{phase}: empty {name}")
                manifest = json.loads(text)
                require(isinstance(manifest, dict) and manifest.get("schema") == 1
                        and isinstance(manifest.get("artifacts"), dict)
                        and isinstance(manifest.get("rows"), dict), f"{phase}: invalid {name}")
                require(all(key.startswith("Debian ") == (name == "release-sources-debian.json")
                            for key in manifest["rows"]), f"{phase}: wrong component type in {name}")
                count += len(manifest["rows"])
            require(count == ordinary, f"{phase}: ordinary count differs from the manifests")

    for platform in ("arm64", "amd64"):
        if {f"dependency-licenses-{platform}", f"dependency-license-report-{platform}"}.intersection(phases):
            report = run / "dependency-licenses" / f"linux-{platform}"
            check_directory(report.parent)
            check_directory(report)
            require(read_regular(report / "platform") == f"linux/{platform}\n", f"{report}: incorrect platform")
            for name in REPORT_FILES[1:]:
                require(read_regular(report / name).strip(), f"{report}: empty {name}")


def check_job(job: dict[str, Any], revision: str, tree: str, case: str, base: str | None, merges: list[str]) -> None:
    result = job["last_attempt"]["result"]
    require(job["state"] == "passed" and result["rc"] == 0, "Switchboard job did not pass")
    spec = job["spec"]
    code = spec["code"]
    require(code["mode"] == "git" and code["repo"] == "simonliu99/portsnplugs", "job repository differs")
    require((code["commit"], code["tree"]) == (revision, tree), "Switchboard revision or tree differs")
    require(result["code"] == revision, "worker result revision differs")
    expected_base = revision if base is None else base
    require((code.get("base"), code.get("merges", [])) == (expected_base, merges), "job merge inputs differ")
    require(spec["head"] == (merges[-1] if merges else revision), "job head differs")
    task = ("gate" if base else "sequence") if case == "full" else "sequence-step"
    argv = ["scripts/sequence"] if case == "full" else ["scripts/sequence", "--case", case]
    require((spec["task"], spec["argv"]) == (task, argv), "job task or case differs")


def walk_failed(error: OSError) -> None:
    raise error


def artifact_sizes(out: Path) -> tuple[int, int]:
    check_directory(out)
    files = []
    raw_bytes = 0
    for parent, directories, names in os.walk(out, onerror=walk_failed):
        directories.sort()
        for name in sorted(names):
            file = Path(parent) / name
            info = file.lstat()
            if stat.S_ISREG(info.st_mode):
                raw_bytes += info.st_size
                require(raw_bytes <= RAW_LIMIT, f"regular files exceed {RAW_LIMIT} bytes")
                files.append(file)
    with tempfile.TemporaryFile() as archive_file:
        with gzip.GzipFile(fileobj=archive_file, mode="wb", compresslevel=6, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as archive:
                for file in files:
                    archive.add(file, arcname=str(file.relative_to(out)), recursive=False)
                    require(archive_file.tell() <= COMPRESSED_LIMIT, f"compressed archive exceeds {COMPRESSED_LIMIT} bytes")
        archive_size = archive_file.tell()
    require(archive_size <= COMPRESSED_LIMIT, f"compressed archive exceeds {COMPRESSED_LIMIT} bytes")
    return raw_bytes, archive_size


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Ports and Plugs sequence evidence")
    parser.add_argument("--case", default="full")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="complete artifact root for a local upload-size measurement")
    receipt = parser.add_mutually_exclusive_group(required=True)
    receipt.add_argument("--local-result", type=Path, help="run-queue result for a Mac local job")
    receipt.add_argument("--job", type=Path, help="job.json from a retrieved Switchboard Git job")
    parser.add_argument("--base")
    parser.add_argument("--merge", action="append", default=[])
    args = parser.parse_args()
    if bool(args.base) != bool(args.merge) or (args.local_result and args.base):
        parser.error("--base and --merge are paired Git job inputs")
    try:
        if args.job:
            check_job(json.loads(read_regular(args.job)), args.revision, args.tree, args.case, args.base, args.merge)
            retrieved = args.job.parent / "out"
            check_directory(retrieved)
            require(args.run.absolute() == (retrieved / "sequence").absolute(), "run must be from the retrieved job")
        else:
            result = json.loads(read_regular(args.local_result))
            require((result["reason"], result["rc"]) == ("exit", 0), "Mac local job did not exit successfully")
        check_run(args.run, args.revision, args.tree, sequence_phases(args.case))
        print(f"revision {args.revision} tree {args.tree}")
        if args.out:
            require(args.run.resolve() == (args.out / "sequence").resolve(), "run is outside the default artifact layout")
            raw, compressed = artifact_sizes(args.out)
            print(f"regular bytes {raw} compressed tar bytes {compressed}")
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"sequence evidence: {error}", file=sys.stderr)
        return 1
    print("result: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
