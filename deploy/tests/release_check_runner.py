from __future__ import annotations

import argparse
import io
import os
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter
from collections.abc import Callable, Mapping
from contextlib import redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO
from unittest.mock import patch

from scripts import release_check as rc

if TYPE_CHECKING:
    from deploy.tests.release_check import Fixture

ROOT = Path(__file__).resolve().parents[2]
JOBS = 4
STOP_WAIT = 10
type Cases = Mapping[str, Callable[[Fixture, str], None]]
type FixtureType = Callable[[Path, Path, Path], Fixture]
STOPS: dict[int, str] = {
    signal.SIGALRM: "its time limit", signal.SIGTERM: "SIGTERM", signal.SIGINT: "SIGINT", signal.SIGHUP: "SIGHUP",
}

CANDIDATE = "v1.2.3"
TAG_REF = f"refs/tags/{CANDIDATE}"
type Case = Callable[[Fixture, str], None]
CASES: dict[str, Case] = {}


def case(*names: str) -> Callable[[Case], Case]:
    def register(test: Case) -> Case:
        for name in names:
            assert name not in CASES
            CASES[name] = test
        return test
    return register


def call(args: list[str | Path], cwd: Path, env: dict[str, str],
         *, data: bytes | None = None, expected: int = 0) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(args, cwd=cwd, env=env, input=data, capture_output=True, timeout=60)
    assert result.returncode == expected, (
        f"{Path(args[0]).name} exit {result.returncode}, expected {expected}: "
        f"{result.stderr.decode(errors='replace')}"
    )
    return result


def python_header() -> str:
    return f"#!/bin/sh\n'''exec' {shlex.quote(sys.executable)} \"$0\" \"$@\"\n' '''"


def spaced(test: Case, name: str) -> Case:
    def run(f: Fixture, label: str) -> None:
        python = f.directory / "python folder/python"
        python.parent.mkdir()
        python.symlink_to(sys.executable)
        with patch.object(sys, "executable", str(python)):
            test(f, name)
    return run


def rewrite_env(f: Fixture, other: Path) -> dict[str, str]:
    source, target = f.remote.as_uri(), other.as_uri()
    key = f"url.{target}.insteadOf"
    xdg = f.home / "xdg"
    (xdg / "git").mkdir(parents=True, exist_ok=True)
    lines = f'[url "{target}"]\n\tinsteadOf = {source}\n\tpushInsteadOf = {source}\n'
    (f.home / ".gitconfig").write_text(lines)
    (xdg / "git/config").write_text(lines)
    f.git("config", "--local", key, source)
    return {
        "HOME": str(f.home), "XDG_CONFIG_HOME": str(xdg),
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": key, "GIT_CONFIG_VALUE_0": source,
        "GIT_CONFIG_PARAMETERS": f"'{key}={source}'",
    }


def run_case(name: str, cases: Cases, fixture: FixtureType, run: Path, archive: Path) -> int:
    stopped: list[int] = []

    def stop(signum: int, frame: object) -> None:
        if not stopped:
            stopped.append(signum)
            raise SystemExit(128 + signum)

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop)
    try:
        cases[name](fixture(run / name, run / "gitleaks", archive), name)
    except Exception as error:
        (run / name / "failure.txt").write_text(traceback.format_exc())
        print(f"FAIL {name}\n{traceback.format_exception_only(error)[0].splitlines()[0]}", flush=True)
        return 1
    print(f"PASS {name}", flush=True)
    return 0


@dataclass
class Running:
    name: str
    child: subprocess.Popen[bytes]
    output: BinaryIO


def stop_cases(running: list[Running]) -> list[str]:
    killed = []
    for case in running:
        case.child.terminate()
    deadline = time.monotonic() + STOP_WAIT
    for case in running:
        try:
            case.child.wait(max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            case.child.kill()
            case.child.wait()
            killed.append(case.name)
    return killed


def report(selected: list[str], finished: list[str], passed: int) -> int:
    want, got = Counter(selected), Counter(finished)
    wrong = sorted((want - got) + (got - want))
    total = f"release-check cases: {passed} passed, {len(finished) - passed} failed"
    if wrong:
        total += f", not run exactly once: {' '.join(wrong)}"
    print(total, flush=True)
    return int(passed != len(selected) or bool(wrong))


def run_cases(selected: list[str], run: Path, archive: Path, stops: list[int]) -> int:
    waiting, finished, passed = list(selected), [], 0
    running: list[Running] = []
    try:
        try:
            rc.install_scanner(archive, run / "gitleaks", rc.archive_pin()[1])
        except rc.Refusal as error:
            if not stops:
                print(f"release-check scanner: {error}")
                return 2
        while not stops and (waiting or running):
            if waiting and len(running) < JOBS:
                name, output = waiting.pop(0), tempfile.TemporaryFile()
                running.append(Running(name, subprocess.Popen(
                    [sys.executable, "-P", Path(sys.argv[0]).resolve(), "--worker", "--case", name, "--run", run,
                     "--scanner-archive", archive],
                    env={**os.environ, "PYTHONPATH": str(ROOT)}, stdout=output, stderr=subprocess.STDOUT), output))
                continue
            time.sleep(0.05)
            for case in [case for case in running if case.child.poll() is not None]:
                if stops:
                    break
                running.remove(case)
                finished.append(case.name)
                case.output.seek(0)
                text = case.output.read().decode(errors="replace")
                if case.child.returncode == 0 and text == f"PASS {case.name}\n":
                    passed += 1
                elif case.child.returncode != 1 or not text.startswith(f"FAIL {case.name}\n"):
                    text = f"FAIL {case.name}\nexit {case.child.returncode} without one valid result: {text!r}\n"
                print(text, end="", flush=True)
        if not stops:
            signal.alarm(0)
        if stops:
            unfinished = [case.name for case in running]
            killed = stop_cases(running)
            running.clear()
            print(f"release-check stopped by {STOPS[stops[0]]}: {passed} passed, {len(finished) - passed} failed, "
                  f"{len(waiting)} not started, unfinished: {' '.join(unfinished) or 'none'}, "
                  f"killed: {' '.join(killed) or 'none'}", flush=True)
            return 128 + stops[0]
        return report(selected, finished, passed)
    finally:
        stop_cases(running)


def main(cases: Cases, fixture: FixtureType) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--case", action="append", choices=tuple(cases))
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--scanner-archive", type=Path,
                        default=os.environ.get("PORTSNPLUGS_GITLEAKS_ARCHIVE"))
    args = parser.parse_args()
    run = args.run.resolve()
    archive = Path(args.scanner_archive).resolve() if args.scanner_archive else rc.cached_archive()
    if args.worker:
        return run_case(args.case[0], cases, fixture, run, archive)
    selected = args.case or sorted(cases)
    if repeated := sorted(Counter(selected) - Counter(set(selected))):
        parser.error(f"selected more than once: {' '.join(repeated)}")
    stops: list[int] = []
    for signum in STOPS:
        signal.signal(signum, lambda signum, frame: stops.append(signum))
    run.mkdir(mode=0o700)
    return run_cases(selected, run, archive, stops)


def runner_outcome(f: Fixture, label: str) -> None:
    import fcntl

    event, lock, ran = (f.directory / name for name in ("event", "lock", "ran"))
    os.mkfifo(event, 0o600)
    waiter = f.directory / "waiter"
    waiter.write_text(f"""{python_header()}
import fcntl, signal, sys
if sys.argv[1:] == ["version"]:
    print({rc.VERSION!r})
    raise SystemExit(0)
signal.alarm(120)
alive = open({str(lock)!r}, "a")
fcntl.flock(alive, fcntl.LOCK_SH)
with open({str(event)!r}, "w") as ready:
    print("ready", file=ready)
signal.pause()
""")
    waiter.chmod(0o700)
    driver = f.directory / "driver.py"
    driver.write_text(f"""
import fcntl, os, select, signal, subprocess, sys, time
from pathlib import Path
from deploy.tests import release_check as harness, release_check_runner as runner
event, waiter, ran = Path({str(event)!r}), Path({str(waiter)!r}), Path({str(ran)!r})
alive = open({str(lock)!r}, "a")
fcntl.flock(alive, fcntl.LOCK_SH)
def checker(f, label):
    f.check(0, scanner=waiter)
def tidy(f, label):
    try:
        harness.call([waiter], f.directory, f.env)
    finally:
        signal.raise_signal(signal.SIGTERM)
        mark(f, "tidied")
def stubborn(f, label):
    signal.alarm(120)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    with event.open("w") as ready:
        print("ready", file=ready)
    signal.pause()
def after_ready(f, label):
    deadline, seen = time.monotonic() + ready_wait, b""
    reader = os.open(event, os.O_RDONLY | os.O_NONBLOCK)
    try:
        while not seen.endswith(b"\\n"):
            left = deadline - time.monotonic()
            assert left > 0 and select.select([reader], [], [], left)[0], "no readiness record in time"
            part = os.read(reader, 80)
            assert part, "the readiness writer went away"
            seen += part
        assert seen == b"ready\\n", seen
    finally:
        os.close(reader)
def mark(f, label):
    with ran.open("a") as log:
        print(label, file=log)
def fail(f, label):
    raise AssertionError("ordinary failure\\n")
def output(text, status=0):
    def write(f, label):
        os.write(1, text.encode())
        if status is not None:
            os._exit(status)
    return write
def crash(f, label):
    os.kill(os.getpid(), signal.SIGKILL)
def before(owner, name, action):
    original = getattr(owner, name)
    def changed(*args, **kwargs):
        action()
        return original(*args, **kwargs)
    setattr(owner, name, changed)
def expire():
    signal.raise_signal(signal.SIGALRM)
def refuse():
    expire()
    raise harness.rc.Refusal("scanner-digest")
label = {label!r}
ready_wait = 1 if label == "H-lost" else 45
runner.JOBS = 2
plans = {{
    "H-limit": dict(A=checker, B=tidy, C=mark), "H-stubborn": dict(A=stubborn, B=tidy),
    "H-launch": dict(A=checker, B=mark, C=mark), "H-pipe": dict(A=after_ready, B=checker, C=mark),
    "H-lost": dict(A=after_ready, B=checker, C=mark),
    "H-results": dict(bypass=output("BYPASS bypass\\n"), crash=crash, fail=fail, good=mark, other=output("PASS good\\n"),
                      silent=output(""), status=output("PASS status\\n", 3), twice=output("PASS twice\\n", None)),
}}
harness.CASES.clear()
harness.CASES.update(plans.get(label, dict(A=mark, B=mark, C=mark)))
if "--worker" not in sys.argv:
    if label == "H-stubborn":
        runner.STOP_WAIT = 1
        sleep = time.sleep
        def first_exit(seconds):
            time.sleep = sleep
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT)
        time.sleep = first_exit
    elif label == "H-setup":
        before(harness.rc, "install_scanner", refuse)
    elif label == "H-finish":
        before(signal, "alarm", expire)
    elif label == "H-skip":
        runner.list = lambda names: names[1:]
    elif label == "H-launch":
        launched = []
        original = subprocess.Popen
        def start(*args, **kwargs):
            if launched:
                after_ready(None, None)
                raise OSError("synthetic launch failure")
            launched.append(original(*args, **kwargs))
            return launched[-1]
        subprocess.Popen = start
    elif label == "H-lost":
        original = subprocess.Popen
        def start(*args, **kwargs):
            original(*args, **kwargs, pass_fds=[os.dup(2)])
            os.kill(os.getpid(), signal.SIGKILL)
        subprocess.Popen = start
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
raise SystemExit(harness.main())
""")
    waits = {"H-limit": 2, "H-stubborn": 2}.get(label, 0)
    args: list[str | Path] = [sys.executable, "-P", driver, "--run", f.directory / "nested", "--scanner-archive", f.archive]
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    event_fd = os.open(event, os.O_RDWR | os.O_NONBLOCK)
    try:
        with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=label == "H-stubborn") as child:
            try:
                seen = b""
                while seen.count(b"ready\n") < waits:
                    assert select.select([event_fd], [], [], 45)[0], "waiting processes never became ready"
                    seen += os.read(event_fd, 80)
                if label == "H-pipe":
                    assert child.stdout is not None
                    child.stdout.close()
                    child.stdout = None
                if label == "H-stubborn":
                    os.killpg(child.pid, signal.SIGTERM)
                elif waits:
                    child.send_signal(signal.SIGALRM)
                try:
                    raw, raw_err = child.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    raise AssertionError("the harness or a reading case did not end") from None
            finally:
                child.kill()
        with lock.open("a") as alive:
            try:
                fcntl.flock(alive, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise AssertionError("a harness, case or waiting process survived") from None
    finally:
        os.close(event_fd)
    out, err = (raw or b"").decode(), raw_err.decode()
    marked = sorted(ran.read_text().split()) if ran.exists() else []
    stopped = {
        "H-limit": (142, "its time limit", "0 passed, 0 failed, 1 not started, unfinished: A B, killed: none"),
        "H-stubborn": (143, "SIGTERM", "0 passed, 0 failed, 0 not started, unfinished: A B, killed: A"),
        "H-setup": (142, "its time limit", "0 passed, 0 failed, 3 not started, unfinished: none, killed: none"),
        "H-finish": (142, "its time limit", "3 passed, 0 failed, 0 not started, unfinished: none, killed: none"),
    }
    if label in stopped:
        status, cause, counts = stopped[label]
        assert child.returncode == status, f"exit {child.returncode}, expected {status}: {out}{err}"
        assert out.endswith(f"release-check stopped by {cause}: {counts}\n"), out + err
        assert "release-check cases:" not in out and not err, out + err
        assert marked == {"H-limit": ["tidied"], "H-stubborn": ["tidied"], "H-finish": ["A", "B", "C"]}.get(label, []), marked
    elif label in ("H-launch", "H-pipe"):
        assert child.returncode > 0 and not marked, f"exit {child.returncode}: {out}{err}"
        assert ("synthetic launch failure" if label == "H-launch" else "BrokenPipeError") in err, err
    elif label == "H-lost":
        assert child.returncode == -signal.SIGKILL and not marked, f"exit {child.returncode}: {out}{err}"
        assert "no readiness record in time" in (f.directory / "nested/A/failure.txt").read_text()
    elif label == "H-results":
        assert child.returncode == 1 and marked == ["good"], out + err
        assert out.endswith("release-check cases: 1 passed, 7 failed\n"), out + err
        for name, reason in {
            "bypass": "exit 0 without one valid result: 'BYPASS bypass\\n'",
            "crash": "exit -9 without one valid result: ''", "fail": "AssertionError: ordinary failure",
            "other": "exit 0 without one valid result: 'PASS good\\n'",
            "silent": "exit 0 without one valid result: ''",
            "status": "exit 3 without one valid result: 'PASS status\\n'",
            "twice": "exit 0 without one valid result: 'PASS twice\\nPASS twice\\n'",
        }.items():
            assert out.count(f"FAIL {name}\n{reason}\n") == 1, out
    elif label == "H-skip":
        assert child.returncode == 1 and marked == ["B", "C"], out + err
        assert out.endswith("release-check cases: 2 passed, 0 failed, not run exactly once: A\n"), out + err
        printed = io.StringIO()
        with redirect_stdout(printed):
            status = report(["A", "B"], ["A", "A"], 2)
        assert status == 1, f"exit {status}, expected 1 for A run twice and B skipped"
        assert printed.getvalue() == "release-check cases: 2 passed, 0 failed, not run exactly once: A B\n"
    else:
        assert child.returncode == 0 and marked == ["A", "B", "C"], out + err
        assert sorted(out.splitlines()) == ["PASS A", "PASS B", "PASS C", "release-check cases: 3 passed, 0 failed"], out
        repeat = subprocess.run([*args, "--case", "A", "--case", "A"], env=env, capture_output=True, timeout=60)
        assert repeat.returncode == 2 and repeat.stderr.endswith(b"selected more than once: A\n"), str(repeat)
