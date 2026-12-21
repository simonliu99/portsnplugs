import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import check_hub_log_age

ROOT = Path(__file__).resolve().parents[2]
FULL_ROW = b"." * 72 + b" [ 90%]\n"
FINAL_ROW = b"." * 8 + b" " * 65 + b"[100%]"
CANARY = b"synthetic-private-canary"
RESULT = b"hub-tests last visible write age: "
RAW_TIMEOUT = b"hub-tests exit=142 last="


@pytest.mark.parametrize(("suffix", "mtime", "ctime", "after_ctime", "expected"), [
    (FINAL_ROW + b"\n", 99, 99, 99, 1),
    (FINAL_ROW + b"\n", 55, 56, 56, 45),
    (FINAL_ROW, 55, 56, 56, 45),
    (b"." * 8, 55, 56, 56, 45),
    (FINAL_ROW, 55, 101, 101, None),
    (FINAL_ROW, 55, 56, 57, None),
    (FINAL_ROW, 101, 56, 56, None),
    (FINAL_ROW + b"\n" + CANARY, 55, 56, 56, None),
    (b"." * 8 + b"\n", 55, 56, 56, None),
    (b"...F [100%]", 55, 56, 56, None),
    (b"... [101%]", 55, 56, 56, None),
    (b"\x1b[32m... [100%]", 55, 56, 56, None),
])
def test_log_age_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: bytes,
    mtime: int, ctime: int, after_ctime: int, expected: int | None,
) -> None:
    capture = tmp_path / "capture"
    data = b"older text\n" * 80 + FULL_ROW + suffix
    capture.write_bytes(data)
    snapshots = iter(SimpleNamespace(
        st_mode=stat.S_IFREG, st_size=len(data),
        st_mtime_ns=mtime * 10**9, st_ctime_ns=stamp * 10**9,
    ) for stamp in (ctime, after_ctime))
    pread = os.pread
    reads: list[tuple[int, int]] = []

    def read(fd: int, length: int, offset: int) -> bytes:
        reads.append((length, offset))
        return pread(fd, length, offset)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", lambda fd: next(snapshots))
        patch.setattr(os, "pread", read)
        age = check_hub_log_age.age_seconds(str(capture), "100.000000")
    assert reads == [(512, len(data) - 512)]
    assert age == expected


def test_log_age_rejects_missing_metadata_and_ambiguous_rows(tmp_path: Path) -> None:
    capture = tmp_path / "capture"
    sample = "999999999999.000000"
    assert check_hub_log_age.age_seconds(str(capture), sample) is None
    assert check_hub_log_age.age_seconds(str(tmp_path), sample) is None
    capture.write_bytes(FULL_ROW + FINAL_ROW)
    assert check_hub_log_age.age_seconds(str(capture), "") is None
    for content in (FINAL_ROW, b"." * 8, b"x" * 512 + FULL_ROW + FINAL_ROW):
        capture.write_bytes(content)
        assert check_hub_log_age.age_seconds(str(capture), sample) is None


@pytest.fixture
def portable(tmp_path: Path) -> Path:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copyfile(ROOT / "scripts/check", scripts / "check")
    shutil.copyfile(ROOT / "scripts/check-steps.sh", scripts / "check-steps-real.sh")
    shutil.copyfile(ROOT / "scripts/check_hub_log_age.py", scripts / "check_hub_log_age.py")
    (scripts / "check-steps.sh").write_text('''
portable_phases=(hub-tests)
record_step() {
    printf '%s\\n' "$@" > dispatch
    step "$@"
}
run_portable_phase() {
    case "$1" in
        python-env)
            mkdir -p "$4/venv/bin"
            cat > "$4/venv/bin/python" <<'PYTHON'
#!/bin/sh
if [ "${TEST_EXPECT_ENVIRONMENT-}" = 1 ] && [ "${1-}" = -m ] && [ "${2-}" = pytest ]; then
    if [ "${observe-}" != sentinel-observe ] || [ "${sample-}" != sentinel-sample ] || [ "${age-}" != sentinel-age ]; then
        printf 'Synthetic inherited environment mismatch: observe=%s sample=%s age=%s\\n' \
            "${observe-}" "${sample-}" "${age-}" >&2
        exit 96
    fi
    : > child-environment-preserved
fi
exec "$TEST_PYTHON" "$@"
PYTHON
            chmod +x "$4/venv/bin/python"
            ;;
        hub-tests)
            source scripts/check-steps-real.sh
            run_portable_phase "$1" record_step "$3" "$4"
            ;;
    esac
}
''')
    (tmp_path / "hub/tests").mkdir(parents=True)
    (tmp_path / "spool").mkdir()
    subprocess.run(["git", "init", "--quiet", "--template="], cwd=tmp_path, check=True, timeout=5)
    subprocess.run([
        "git", "-c", "user.name=Portable tests", "-c", "user.email=portable@example.invalid",
        "-c", f"core.hooksPath={os.devnull}", "commit", "--quiet", "--allow-empty", "--no-gpg-sign",
        "-m", "Create synthetic checkout",
    ], cwd=tmp_path, check=True, timeout=5)
    return tmp_path


def write_suite(checkout: Path, outcome: str) -> None:
    (checkout / "hub/tests/test_synthetic.py").write_text('''
import signal
from pathlib import Path
from threading import Event

import pytest


@pytest.fixture
def finalizer(request):
    yield
    capture = Path(request.config.getoption("basetemp")).parent / "hub-tests.log"
    assert capture.read_bytes().splitlines()[-2:] == [
        b"." * 72 + b" [ 90%]", b"." * 8,
    ], "passing call must have reached the stock reporter before finalization"
    Path("finalizer-entered").touch()
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(1)
    Event().wait()


@pytest.mark.parametrize("index", range(79))
def test_pass(index):
    assert index < 79


''' + {
        "timeout": "def test_last(finalizer):\n    pass\n",
        "pass": "def test_last():\n    pass\n",
        "fail": "def test_last():\n    assert False\n",
    }[outcome])


def bash_has_clock(bash: str) -> bool:
    result = subprocess.run(
        [bash, "-c", '(( BASH_VERSINFO[0] >= 5 )) && [[ -n ${EPOCHREALTIME-} ]]'],
        env={"PATH": os.environ["PATH"]}, timeout=5,
    )
    return result.returncode == 0


@pytest.fixture(scope="module")
def modern_bash() -> str | None:
    candidates = dict.fromkeys(shutil.which("bash", path=directory) for directory in os.get_exec_path())
    return next((bash for bash in candidates if bash is not None and bash_has_clock(bash)), None)


@pytest.fixture
def clock_bash(modern_bash: str | None) -> str:
    if modern_bash is None:
        pytest.skip("Observation controls require Bash 5 with EPOCHREALTIME")
    return modern_bash


def run_portable(
    checkout: Path, actions: str, runner_os: str, *, bash: str | None = None,
    extra_env: dict[str, str] | None = None, release_helper: bool = False,
) -> tuple[int, bytes]:
    bash = bash or shutil.which("bash")
    assert bash is not None
    release, sender = os.pipe()
    try:
        with subprocess.Popen(
            [bash, "scripts/check"], cwd=checkout, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={
                "PATH": os.environ["PATH"], "HOME": str(checkout), "TMPDIR": str(checkout / "spool"),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "TEST_PYTHON": sys.executable, "GITHUB_ACTIONS": actions, "RUNNER_OS": runner_os,
                "COLUMNS": "80", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "RELEASE_FD": str(release),
                **(extra_env or {}),
            }, pass_fds=(release,), start_new_session=True,
        ) as process, selectors.DefaultSelector() as selector:
            try:
                assert process.stdout is not None
                selector.register(process.stdout, selectors.EVENT_READ)
                output = bytearray()
                deadline = time.monotonic() + 20
                while selector.select(timeout=max(0, deadline - time.monotonic())):
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if release_helper and RAW_TIMEOUT in output and FULL_ROW in output:
                        os.write(sender, b"1")
                        release_helper = False
                else:
                    pytest.fail("Timed out waiting for the portable runner to replay or finish")
                status = process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
    finally:
        os.close(release)
        os.close(sender)
    assert list((checkout / "spool").iterdir()) == [], "portable runner did not remove its capture"
    args = (checkout / "dispatch").read_text().splitlines()
    assert args[:2] == ["hub-tests", "420"]
    assert args[3:9] == ["-m", "pytest", "-q", "--durations=3", "--basetemp", str(Path(args[2]).parents[2] / "pytest")]
    assert args[9:] == ["hub/tests"]
    return status, bytes(output)


def assert_timed_out(checkout: Path, status: int, output: bytes) -> None:
    assert (checkout / "finalizer-entered").is_file(), output
    assert FULL_ROW + b"." * 8 in output, output
    assert RAW_TIMEOUT in output, output
    assert status == 1 and output.endswith(b"Portable checks failed\n"), output


def test_hosted_timeout_observes_after_replay(portable: Path, clock_bash: str) -> None:
    assert pytest.__version__ == "9.0.3"
    write_suite(portable, "timeout")
    status, output = run_portable(portable, "true", "Linux", bash=clock_bash)
    assert_timed_out(portable, status, output)
    observations = [line for line in output.splitlines() if RESULT in line]
    assert len(observations) == 1, "expected one post-replay observation after the original timeout"
    assert re.fullmatch(RESULT + rb"approximately (?:0|[1-9][0-9]{0,2}) s", observations[0]), output
    assert output.index(RAW_TIMEOUT) < output.index(RESULT), output


@pytest.mark.parametrize(("reply", "exit_code"), [
    (None, 0), (CANARY, 7), (b"45\n\n", 0), (b"4\x005", 0), (b"1000", 0),
], ids=["missing", "failure", "extra-lines", "nul-byte", "out-of-range"])
def test_unavailable_helper_keeps_replay_and_status(
    portable: Path, clock_bash: str, reply: bytes | None, exit_code: int,
) -> None:
    write_suite(portable, "timeout")
    source = portable / "scripts/check_hub_log_age.py"
    if reply is None:
        source.unlink()
    else:
        source.write_text(f'''
import os
import sys

assert os.read(int(os.environ["RELEASE_FD"]), 1) == b"1"
open("helper-released", "w").close()
sys.stderr.buffer.write({CANARY!r})
sys.stdout.buffer.write({reply!r})
sys.exit({exit_code})
''')
    status, output = run_portable(portable, "true", "Linux", bash=clock_bash, release_helper=reply is not None)
    assert_timed_out(portable, status, output)
    if reply is not None:
        assert (portable / "helper-released").is_file(), output
    assert [line for line in output.splitlines() if RESULT in line] == [RESULT + b"unavailable"], output
    for leaked in (CANARY, b"check_hub_log_age.py", b"null byte"):
        assert leaked not in output, output


@pytest.mark.parametrize("disable_clock", [True, False], ids=["disabled", "stock"])
def test_timeout_without_clock_keeps_replay_and_skips_helper(
    portable: Path, modern_bash: str | None, disable_clock: bool,
) -> None:
    if disable_clock:
        bash = modern_bash
        startup = portable / "disable-clock.sh"
        startup.write_text("unset EPOCHREALTIME\n")
        extra_env = {"BASH_ENV": str(startup)}
    else:
        bash = "/bin/bash"
        if bash_has_clock(bash):
            pytest.skip("System Bash has EPOCHREALTIME")
        extra_env = {"EPOCHREALTIME": "100.000000", "PATH": "/usr/bin:/bin"}
    write_suite(portable, "timeout")
    (portable / "scripts/check_hub_log_age.py").write_text(
        'from pathlib import Path\nPath("helper-called").touch()\nraise SystemExit(1)\n',
    )
    status, output = run_portable(portable, "true", "Linux", bash=bash, extra_env=extra_env)
    assert_timed_out(portable, status, output)
    assert [line for line in output.splitlines() if RESULT in line] == [RESULT + b"unavailable"], output
    assert output.index(RAW_TIMEOUT) < output.index(RESULT), output
    assert not (portable / "helper-called").exists(), "clockless portable runner invoked helper"


@pytest.mark.parametrize("outcome", ["pass", "timeout"])
def test_original_child_keeps_environment(portable: Path, outcome: str) -> None:
    write_suite(portable, outcome)
    status, output = run_portable(portable, "true", "Linux", extra_env={
        "TEST_EXPECT_ENVIRONMENT": "1", "observe": "sentinel-observe", "sample": "sentinel-sample",
        "age": "sentinel-age",
    })
    assert (portable / "child-environment-preserved").is_file(), f"original pytest child lost inherited variables: {output!r}"
    if outcome == "timeout":
        assert_timed_out(portable, status, output)
    else:
        assert b"80 passed" in output and b"hub-tests exit=0 last=" in output, output
        assert status == 0 and output.endswith(b"Portable checks passed\n"), output
        assert RESULT not in output, output


@pytest.mark.parametrize(("outcome", "actions", "runner_os", "expected"), [
    ("pass", "true", "Linux", 0),
    ("fail", "true", "Linux", 1),
    ("timeout", "", "Linux", 142),
    ("timeout", "true", "macOS", 142),
])
def test_other_portable_results_have_no_observation(
    portable: Path, outcome: str, actions: str, runner_os: str, expected: int,
) -> None:
    write_suite(portable, outcome)
    status, output = run_portable(portable, actions, runner_os)
    if expected == 142:
        assert_timed_out(portable, status, output)
    else:
        assert f"hub-tests exit={expected} last=".encode() in output, output
        assert status == expected, output
        assert (b"80 passed" if expected == 0 else b"1 failed, 79 passed") in output, output
    assert RESULT not in output, output
