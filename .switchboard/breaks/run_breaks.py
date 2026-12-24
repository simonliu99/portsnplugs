"""Apply each deliberate break to its own clean copy of one commit, and require exactly its listed failures."""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TESTS = "hub/tests/test_release_source.py"


def run(args: list[str], cwd: Path, log: Path, **env: str) -> int:
    with log.open("a") as stream:
        try:
            return subprocess.run(args, cwd=cwd, stdout=stream, stderr=stream, stdin=subprocess.DEVNULL, timeout=400,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"} | env).returncode
        except subprocess.TimeoutExpired:
            return 124


def attempt(name: str, tests: list[str], checkout: Path, head: str, out: Path, work: Path) -> tuple[str, list[Any]]:
    folder, copy, log = out / name, work / name, out / name / "log"
    folder.mkdir(parents=True)
    if run(["git", "clone", "-q", "--no-hardlinks", "--no-checkout", str(checkout), str(copy)], work, log):
        return "setup", []
    if run(["git", "checkout", "-q", "--detach", head], copy, log):
        return "setup", []
    if name != "control":
        patch = HERE / "patches" / f"{name}.diff"
        (folder / "break.diff").write_bytes(patch.read_bytes())
        if run(["git", "apply", "--check", str(patch)], copy, log) or run(["git", "apply", str(patch)], copy, log):
            return "apply", []
    if run([sys.executable, "-c", "import ast,sys; [ast.parse(open(p).read()) for p in sys.argv[1:]]; "
            "import scripts.check_release_source", "scripts/check_release_source.py", TESTS], copy, log):
        return "compile", []
    failures = folder / "failures.jsonl"
    code = run([sys.executable, "-m", "pytest", "-q", "-c", "hub/pyproject.toml", "--rootdir", ".", "-p", "failures",
                "-p", "no:cacheprovider", "--basetemp", str(work / f"{name}-tmp"), *(f"{TESTS}::{test}" for test in tests)],
               copy, log, FAILURES=str(failures), PYTHONPATH=str(HERE))
    (folder / "exit").write_text(f"{code}\n")
    records = [json.loads(line) for line in failures.read_text().splitlines()] if failures.exists() else []
    return str(code), records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--only", nargs="*")
    parser.add_argument("--propose", action="store_true", help="print the observed failures instead of checking them")
    args = parser.parse_args()
    listed = json.loads((HERE / "breaks.json").read_text())
    chosen = {name: item for name, item in listed.items() if not args.only or name in args.only}
    selected = sorted({test for item in chosen.values() for test in item["tests"]})
    args.out.mkdir(parents=True)
    args.work.mkdir(parents=True)
    tree = subprocess.check_output(["git", "-C", str(args.checkout), "rev-parse", f"{args.head}^{{tree}}"], text=True).strip()
    print(f"revision {args.head} tree {tree}", flush=True)
    code, records = attempt("control", selected, args.checkout, args.head, args.out, args.work)
    print(f"control exit {code} failures {len(records)} tests {len(selected)}", flush=True)
    if (code, records) != ("0", []):
        print("result FAIL control")
        return 1

    def one(name: str) -> tuple[str, str, list[Any]]:
        return (name, *attempt(name, chosen[name]["tests"], args.checkout, args.head, args.out, args.work))

    bad = 0
    observed = {}
    with ThreadPoolExecutor(4) as pool:
        for name, code, records in pool.map(one, chosen):
            clean = code == "1" and all(item["when"] == "call" and item["type"] in ("AssertionError", "Failed")
                                        for item in records)
            seen = {item["test"]: item["line"] for item in records}
            observed[name] = seen
            red = clean and (args.propose or seen == chosen[name]["expect"])
            bad += not red
            print(f"{'red' if red else 'WRONG'} {name} exit {code} failures {len(records)}", flush=True)
            if args.propose or not red:
                for item in records:
                    print(f"    {item['test']} | {item['line']} | {item['message']}", flush=True)
    if args.propose:
        (args.out / "observed.json").write_text(json.dumps(observed, indent=1))
    print(f"result {'FAIL' if bad else 'PASS'} breaks {len(chosen)} wrong {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
