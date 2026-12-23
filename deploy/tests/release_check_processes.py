from __future__ import annotations

import io
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import call as sent
from unittest.mock import patch

from deploy.tests.release_check_runner import (
    CANDIDATE,
    ROOT,
    TAG_REF,
    call,
    case,
    python_header,
    rewrite_env,
    spaced,
)
from scripts import release_check as rc

if TYPE_CHECKING:
    from deploy.tests.release_check import Fixture

STAND_IN_LIFE = 120
BOUND = ["perl", "-e", 'alarm shift; exec @ARGV or die "exec: $!"']
kill_group = os.killpg


def kill_live_group(group: int, signum: int) -> None:
    if signum:
        try:
            os.waitid(os.P_PID, group, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            raise AssertionError(f"signal {signum} sent to group {group}, not an uncollected child") from None
    kill_group(group, signum)


def waiting(ready: Path | None = None, *, setup: str = "") -> str:
    announce = "" if ready is None else f"""\
with open({str(ready)!r}, 'w') as event:
    print('ready', file=event)
"""
    return f"import signal\nsignal.alarm({STAND_IN_LIFE})\n{setup}{announce}signal.pause()\n"


def push_source() -> str:
    document = (ROOT / "docs/ENGINEERING.md").read_text()
    section = document.split("### Publish the approved tag\n", 1)[1]
    return section.split("```sh\n", 1)[1].split("\n```", 1)[0]


def confirmed_script(f: Fixture, source: str, approved: str, *, override: str = "") -> str:
    shim = f.directory / "confirm-shim.py"
    shim.write_text(
        "import sys\nfrom pathlib import Path\nfrom scripts import release_check as rc\n"
        "stage = sys.argv[1]\n"
        f"run = Path({str(f.last_run)!r})\n"
        f"remote = {f.remote.as_uri()!r}\n"
        f"{override}\n"
        f"with Path({str(f.directory / 'confirm-remotes')!r}).open('a') as log:\n"
        "    print(remote, file=log)\n"
        f"raise SystemExit(rc.confirm(run, {approved!r}, stage, remote=remote, production=False,"
        f"checkout=Path({str(f.repo)!r})))\n"
    )
    prefix = (f"confirm_stage() {{ PYTHONPATH={shlex.quote(str(ROOT))} "
              f"{shlex.quote(sys.executable)} {shlex.quote(str(shim))} \"$1\"; }}\n")
    return prefix + re.sub(
        r"(?m)^perl .* confirm --stage (pre|post) .*$", r"confirm_stage \1", source,
    )


def read_confirm_remotes(f: Fixture) -> list[str]:
    return (f.directory / "confirm-remotes").read_text().splitlines()


def configure_recorder(f: Fixture, *, ready: Path | None = None) -> dict[str, str]:
    real_git = shutil.which("git")
    assert real_git
    bin_dir = f.directory / "bin"
    bin_dir.mkdir(exist_ok=True)
    executable = bin_dir / "git"
    log = f.directory / "git-calls"
    executable.write_text(f"""{python_header()}
import os
import sys

args = sys.argv[1:]
index, repo = 0, '-'
while index < len(args) and args[index] in ('-c', '-C'):
    if args[index] == '-C':
        repo = args[index + 1]
    index += 2
command = args[index] if index < len(args) else '-'
with open({str(log)!r}, 'a') as log:
    print(command, repo, sep='\\t', file=log)
if {ready is None} or command != 'push':
    os.execv({real_git!r}, [{real_git!r}, *args])
{waiting(ready)}""")
    executable.chmod(0o700)
    return {**f.env, "PATH": f"{bin_dir}:{f.env['PATH']}"}


def recorder_pushes(f: Fixture) -> list[Path]:
    return [Path(line.split("\t", 1)[1]) for line in
            (f.directory / "git-calls").read_text().splitlines() if line.startswith("push\t")]


def add_after(script: str, marker: str, insertion: str) -> str:
    lines = script.splitlines()
    indices = [i for i, line in enumerate(lines) if marker in line]
    assert len(indices) == 1, f"render point {marker} occurs {len(indices)} times"
    lines.insert(indices[0] + 1, insertion)
    return "\n".join(lines) + "\n"


def render_push(f: Fixture, *, production_dest: bool = False) -> str:
    script = re.sub(r"(?m)^checkout=.*$", "checkout=" + shlex.quote(str(f.repo)), push_source())
    if not production_dest:
        script = re.sub(r"(?m)^dest=.*$", "dest=" + shlex.quote(f.remote.as_uri()), script)
    return script


def execute_push(f: Fixture, script: str, env: dict[str, str], expected: int) -> bytes:
    result = call(["zsh", "-c", script], f.repo, env, expected=expected)
    remotes = read_confirm_remotes(f)
    assert remotes and set(remotes) == {f.remote.as_uri()}
    return result.stdout + result.stderr


def remote_refs(f: Fixture, remote: Path | None = None) -> rc.RefListing:
    raw = f.git("for-each-ref", "--format=%(objectname)%09%(refname)", cwd=remote or f.remote)
    return rc.parse_refs(raw + b"\n") if raw else {}


@case("R11", "R16a", "R16b", "R21", "P1", "P2a", "P2b", "P3", "P4", "P4b",
      "P5", "P6", "P7", "P8", "P9a", "P9b", "P10")
def documented_push(f: Fixture, label: str) -> None:
    f.ready_to_confirm()
    original = f.receipt().read_bytes()
    approved = f.approved()
    prior = remote_refs(f)
    oid = f.rev(TAG_REF)
    script = render_push(f, production_dest=label == "P6")
    override = ""
    if label == "R21":
        alternate = "v4.5.6"
        alternate_oid = f.tag(alternate)
        f.receipt().write_bytes(original.replace(CANDIDATE.encode(), alternate.encode()).replace(
            oid.encode(), alternate_oid.encode()))
        override = f"if stage == 'pre': rc.write_record(run / 'receipt.txt', {original!r})"
    if label in ("P4", "P4b"):
        pre_actions = ('git -C "$checkout" tag -d "$version" && '
                       'git -C "$checkout" tag -a "$version" -m moved')
        script = add_after(script, "tag_object=${handoff##* }", pre_actions)
    if label in ("P5", "P9a"):
        alternate_oid = f.tag("other", "competing tag")
        fixture_git = shutil.which("git")
        assert fixture_git
        fixture_remote = shlex.quote(f.remote.as_uri())
        script = add_after(
            script, "tag_object=${handoff##* }",
            f'{shlex.quote(fixture_git)} -C "$checkout" push -q {fixture_remote} '
            '"refs/tags/other:refs/tags/${version}"',
        )
        prior[TAG_REF] = alternate_oid
    other = f.directory / "rewrite.git"
    if label in ("P1", "P2a", "P3", "P6", "P7", "P10"):
        other.mkdir()
        f.git("init", "-q", "--bare", "--template=", cwd=other)
    env = configure_recorder(f)
    env.update(RUN=str(f.last_run), RECEIPT_SHA256=approved)
    if label in ("P1", "P2a", "P3"):
        rewrite = rewrite_env(f, other)
        if label == "P1":
            f.git("config", "--unset", f"url.{other.as_uri()}.insteadOf")
            env.update({key: value for key, value in rewrite.items() if not key.startswith("GIT_")})
        else:
            f.git("config", "--local", f"url.{other.as_uri()}.pushInsteadOf", f.remote.as_uri())
            if label == "P3":
                env.update({
                    "GIT_DIR": str(f.repo / ".git"), "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": f"url.{other.as_uri()}.pushInsteadOf",
                    "GIT_CONFIG_VALUE_0": f.remote.as_uri(),
                })
    if label == "P2b":
        f.tag("extra")
        script = add_after(
            script, "fetch -q --no-tags",
            'isolated -C "$push_dir/push.git" config push.followTags true\n'
            'isolated -C "$push_dir/push.git" fetch -q --no-tags "$checkout" refs/tags/extra:refs/tags/extra',
        )
    if label == "P6":
        target = "ssh://" + "synthalias/simonliu99/portsnplugs.git"
        env.update({
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{target}.insteadOf",
            "GIT_CONFIG_VALUE_0": rc.PUBLIC_URL, "GIT_SSH_COMMAND": str(f.directory / "ssh-recorder"),
        })
        (f.home / ".gitconfig").write_text(f'[url "{target}"]\n\tinsteadOf = {rc.PUBLIC_URL}\n')
        recorder = f.directory / "ssh-recorder"
        invoked = f.directory / "ssh-invoked"
        recorder.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(invoked))}\nexit 1\n")
        recorder.chmod(0o700)
        script = re.sub(r"(?m)^isolated .* push .*$", "echo push-reached", script)
        script = re.sub(
            r"(?m)^(?:perl .* confirm --stage post .*|cat .+confirm\.txt.*)\n?", "", script)
    if label in ("P7", "P10"):
        wrong = other.as_uri() if label == "P7" else (
            "https://" + "synthuser" + ":" + "synthmarker" + "@" + "synthhost.invalid/x.git"
        )
        script = add_after(script, "remote add public", (
            'isolated -C "$push_dir/push.git" config '
            + shlex.quote(f"url.{wrong}.pushInsteadOf") + ' "$dest"'
        ))
    if label == "P8":
        script = script.replace('env -i HOME=', 'env -i GIT_CONFIG_PARAMETERS="\'synthetic.flag=1\'" HOME=')
    script = confirmed_script(f, script, approved, override=override)
    if label in ("R16a", "R16b"):
        interrupted = script.split("\nconfirm_stage post")[0]
        execute_push(f, interrupted, env, 0)
        assert remote_refs(f) == prior | {TAG_REF: oid}
    if label == "P9b":
        from signal import SIGTERM
        mark = f.directory / "push-ready"
        os.mkfifo(mark, 0o600)
        waiter = configure_recorder(f, ready=mark)["PATH"]
        interrupted_env = {**env, "PATH": waiter}
        async_call = ["zsh", "-c", script]
        result, _, _ = wait_then_signal(async_call, f.repo, interrupted_env, mark, SIGTERM)
        assert result == 2, f"interrupted push exited {result}"
        assert remote_refs(f) == prior
        interrupted_paths = recorder_pushes(f)
        assert len(interrupted_paths) == 1 and not interrupted_paths[0].exists()
        configure_recorder(f)
        execute_push(f, script, env, 0)
        paths = recorder_pushes(f)
        assert len(paths) == 2 and paths[0] != paths[1] and not paths[1].exists()
        assert remote_refs(f) == prior | {TAG_REF: oid}
        return
    expected = 2 if label in ("P4", "P4b", "P7", "P8", "P10") else (
        1 if label in ("P5", "P9a") else 0
    )
    output = execute_push(f, script, env, expected)
    attempts = recorder_pushes(f)
    if label == "P6":
        assert b"push-reached" in output and not attempts and not invoked.exists()
        assert remote_refs(f) == prior
    elif label in ("P4", "P4b", "P7", "P8", "P10"):
        diagnostic = {
            "P4": b"local tag differs from the receipt", "P4b": b"local tag differs from the receipt",
            "P7": b"push endpoint differs from the public repository",
            "P8": b"push config has a non-local scope",
            "P10": b"push endpoint differs from the public repository",
        }[label]
        assert output.splitlines()[-1] == diagnostic and not attempts
        assert remote_refs(f) == prior
        if label == "P10":
            assert all(marker not in output for marker in (b"synthuser", b"synthmarker", b"synthhost"))
        if label == "P7":
            assert str(other).encode() not in output and not remote_refs(f, other)
    elif label in ("P5", "P9a"):
        assert remote_refs(f) == prior and attempts, "conflicting destination tag changed"
        if label == "P9a":
            assert not attempts[-1].exists(), "failed push repository retained"
    else:
        assert remote_refs(f) == prior | {TAG_REF: oid}, "destination tag differs from the approved object"
        lines = (f.last_run / "confirm.txt").read_text().splitlines()
        assert len(lines) == 2 and "case fresh" in lines[-1]
        if other.exists():
            assert not remote_refs(f, other)


@case("D3e")
def git_input_transport(f: Fixture, label: str) -> None:
    payload = bytes(range(256)) * 512 + b"\0partial last line"
    output = b"o" * (128 * 1024)
    source = """\
import hashlib, os, stat, sys
mode = os.fstat(0).st_mode
print(f"regular={stat.S_ISREG(mode)} mode={stat.S_IMODE(mode):o}", flush=True)
if not stat.S_ISREG(mode):
    raise SystemExit(7)
sys.stdout.buffer.write(b"o" * (128 * 1024))
sys.stdout.buffer.write(hashlib.sha256(sys.stdin.buffer.read()).hexdigest().encode() + b"\\n")
print("synthetic child stderr", file=sys.stderr)
"""
    with (f.directory / "transport.log").open("w+b", buffering=0) as log:
        with rc.sessions(f.work_root, log) as session:
            status, stdout = session.run((sys.executable, "-c", source), data=payload)
        transport, _, body = stdout.partition(b"\n")
        assert transport == b"regular=True mode=600", "buffered Git stdin must be a private regular file"
        expected = output + rc.digest(payload).encode() + b"\n"
        assert status == 0 and body == expected, "child did not return full output through EOF"
        log.seek(0)
        assert log.read() == b"synthetic child stderr\n" + stdout
    assert not any(f.work_root.iterdir())
    f.check(0)
    assert ("coverage commits 1 tags 0 trees 1 blobs 1 introductions 1 merge-introductions 0 "
            "names 2 refs 1 exports 8 gaps 0 local-links 0 unresolved-gaps 0\n") in f.output


@case("D3f", "D3g")
def git_input_failure(f: Fixture, label: str) -> None:
    f.prepare_remote()
    run = f.new_run()
    original = subprocess.Popen
    temporary_file = tempfile.TemporaryFile
    opened: list[io.BufferedRandom] = []
    launched: list[subprocess.Popen[bytes]] = []

    def open_input(*, mode: str, dir: Path) -> io.BufferedRandom:
        assert mode == "w+b" and dir.parent == f.work_root
        stream = temporary_file(mode="w+b", dir=dir)
        opened.append(stream)
        return stream

    def start(args: Sequence[str | Path], **kwargs: Any) -> subprocess.Popen[bytes]:
        if args[:3] != ("git", "cat-file", "--batch-check=%(objectname) %(objecttype)"):
            return original(args, **kwargs)
        if label == "D3g":
            return original((f.directory / "missing-git",), **kwargs)
        child: subprocess.Popen[bytes] = original((sys.executable, "-c", (
            "import sys; assert sys.stdin.buffer.read(); "
            "print('synthetic Git refusal', file=sys.stderr); raise SystemExit(7)"
        )), **kwargs)
        launched.append(child)
        return child

    out = io.StringIO()
    with (patch.object(tempfile, "TemporaryFile", side_effect=open_input),
          patch.object(subprocess, "Popen", side_effect=start), redirect_stdout(out)):
        status = rc.run_check(run, checkout=f.repo, remote=f.remote.as_uri(), production=False,
                              scanner=f.scanner, work_root=f.work_root, policy=f.policy)
    reason = "internal" if label == "D3g" else "missing-object"
    receipt = rc.parse_receipt(f.receipt().read_bytes(), "receipt-format")
    assert status == 2 and (receipt["result"], receipt["reason"]) == ("incomplete", reason), out.getvalue()
    assert out.getvalue().splitlines()[-1] == f"incomplete: {reason}"
    assert len(opened) == 1 and opened[0].closed, "failed Git input file remained open"
    assert not any(f.work_root.iterdir())
    log = (run / "private/error.log").read_bytes()
    if label == "D3g":
        assert b"FileNotFoundError" in log and b"missing-git" in log
    else:
        assert len(launched) == 1 and launched[0].returncode == 7
        assert b"synthetic Git refusal\n" in log and "synthetic Git refusal" not in out.getvalue()


def wait_then_signal(args: Sequence[str | Path], cwd: Path, env: dict[str, str], event: Path,
                     signum: int, *, group: bool = True) -> tuple[int, bytes, bytes]:
    read_fd = os.open(event, os.O_RDWR | os.O_NONBLOCK)
    try:
        with subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True) as child:
            try:
                ready, _, _ = select.select([read_fd], [], [], 30)
                assert ready and os.read(read_fd, 80) == b"ready\n", "child never reached readiness"
                if group:
                    os.killpg(child.pid, signum)
                else:
                    child.send_signal(signum)
                out, err = child.communicate(timeout=60)
                return child.returncode, out, err
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
    finally:
        os.close(read_fd)


@case("D3b", "D3c", "D3h")
def checker_interruption(f: Fixture, label: str) -> None:
    f.prepare_remote()
    event = f.directory / "scanner-ready"
    os.mkfifo(event, 0o600)
    pid = f.directory / "scanner-group"
    scanner = f.directory / "waiting-scanner"
    header = f"""{python_header()}
import os
from pathlib import Path
import sys
"""
    stand_in = waiting(event, setup=f"Path({str(pid)!r}).write_text(str(os.getpgrp()))\n")
    scanner.write_text(header + f"""\
if sys.argv[1:] == ["version"]:
    print({rc.VERSION!r})
    raise SystemExit(0)
""" + stand_in)
    scanner.chmod(0o700)
    run = f.new_run()
    env = {**f.env, "PYTHONPATH": str(ROOT)}
    prefix = "from pathlib import Path\nfrom scripts import release_check as rc\n"
    check = (
        f"rc.run_check(Path({str(run)!r}), checkout=Path({str(f.repo)!r}),"
        f"remote={f.remote.as_uri()!r}, production=False, scanner=Path({str(scanner)!r}),"
        f"work_root=Path({str(f.work_root)!r}), policy=Path({str(f.policy)!r}))"
    )
    source = prefix + f"raise SystemExit({check})"
    if label == "D3h":
        git = shutil.which("git", path=env["PATH"])
        assert git is not None
        wrapper = f.directory / "git"
        wrapper.write_text(header + f"""\
if sys.argv[1:3] != ["cat-file", "--batch-check=%(objectname) %(objecttype)"]:
    os.execv({git!r}, [{git!r}, *sys.argv[1:]])
assert sys.stdin.buffer.read(), "Git inventory input was empty"
""" + stand_in)
        wrapper.chmod(0o700)
        env["PATH"] = f"{f.directory}{os.pathsep}{env['PATH']}"
        source = prefix + f"""\
import tempfile
from unittest.mock import patch
opened = []
temporary_file = tempfile.TemporaryFile
def remember_input(**kwargs):
    stream = temporary_file(**kwargs)
    opened.append(stream)
    return stream
with patch.object(tempfile, "TemporaryFile", side_effect=remember_input):
    status = {check}
assert len(opened) == 1 and opened[0].closed, "interrupted Git input file remained open"
raise SystemExit(status)
"""
    args = [*BOUND, "600", sys.executable, "-c", source] if label == "D3c" else [sys.executable, "-c", source]
    sig = signal.SIGALRM if label == "D3c" else signal.SIGTERM
    result, out, err = wait_then_signal(args, f.repo, env, event, sig, group=False)
    assert result == 2 and out.endswith(b"incomplete: interrupted\n"), err.decode()
    assert not any(f.work_root.iterdir()), "interrupted work directory was retained"
    try:
        os.killpg(int(pid.read_text()), 0)
    except ProcessLookupError:
        pass
    else:
        if label == "D3h":
            raise AssertionError("interrupted Git group still exists")
        raise AssertionError("interrupted scanner group still exists")


@case("D3d")
def interrupt_during_launch(f: Fixture, label: str) -> None:
    scanner = f.directory / "scanner-launched"
    scanner.write_text(
        f"{python_header()}\n"
        "import sys\n"
        "if sys.argv[1:] == ['version']:\n"
        f"    print({rc.VERSION!r})\n"
        "    raise SystemExit(0)\n" + waiting()
    )
    scanner.chmod(0o700)
    original = subprocess.Popen
    launched: list[subprocess.Popen[bytes]] = []

    def start(args: Sequence[str | Path], **kwargs: Any) -> subprocess.Popen[bytes]:
        child: subprocess.Popen[bytes] = original(args, **kwargs)
        if args[0] == scanner and args[1] == "dir":
            launched.append(child)
            signal.raise_signal(signal.SIGTERM)
        return child

    try:
        with patch.object(subprocess, "Popen", side_effect=start):
            f.check(2, "interrupted", scanner=scanner)
        assert len(launched) == 1, "test did not interrupt the scanner launch"
        assert launched[0].returncode is not None, "scanner launched during interruption was not reaped"
        assert not any(f.work_root.iterdir()), "interrupted work directory was retained"
    finally:
        for child in launched:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()


@case("D3i", "D3j", "D3p")
def session_stop(f: Fixture, label: str) -> None:
    if label == "D3p":
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    disposition = signal.getsignal(signal.SIGCHLD)
    stubborn = waiting(Path("/dev/stderr"), setup="signal.signal(signal.SIGTERM, signal.SIG_IGN)\n")
    source = stubborn if label == "D3j" else (
        f"import subprocess, sys\nsubprocess.run([sys.executable, '-c', {stubborn!r}])")
    now = 0.0

    def sleep(seconds: float) -> None:
        nonlocal now
        now += seconds

    deliver = os.killpg

    def send(group: int, signum: int) -> None:
        deliver(group, signum)
        if label == "D3j" and signum == signal.SIGTERM:
            raise PermissionError("synthetic refusal")

    fake = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
    clock = patch.object(rc, "time", fake) if label == "D3j" else nullcontext()
    held, stderr = os.pipe()
    with (os.fdopen(held, "rb") as holders, (f.directory / "session.log").open("wb") as log,
          patch.object(os, "killpg", side_effect=send) as sender, clock):
        with rc.sessions(f.work_root, log) as session:
            session.active = child = subprocess.Popen(
                [sys.executable, "-c", source], stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
            os.close(stderr)
            assert holders.readline() == b"ready\n", "child never reached readiness"
        assert select.select([holders], [], [], 30)[0] and not holders.read(), "a process outlived the stop"
        assert child.returncode is not None and child.stdout is not None and child.stdout.closed
    assert sender.call_args_list == [sent(child.pid, signal.SIGTERM), sent(child.pid, signal.SIGKILL)]
    if label == "D3j":
        assert round(now, 1) == 5, f"waited {now} s before KILL"
    assert signal.getsignal(signal.SIGCHLD) == disposition, "SIGCHLD was not restored"


@case("D3o")
def ignored_child_signal(f: Fixture, label: str) -> None:
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    with ((f.directory / "session.log").open("wb") as log,
          patch.object(os, "killpg", side_effect=os.killpg) as sender):
        with rc.sessions(f.work_root, log) as session:
            status, _ = session.run((sys.executable, "-c", "raise SystemExit(7)"))
    assert status == 7, f"a child that exited 7 was reported as {status}"
    assert not sender.called, sender.call_args_list
    assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN, "SIGCHLD was not restored"


@case("D3q")
def interrupted_setup(f: Fixture, label: str) -> None:
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    for sig in rc.TERMINATION_SIGNALS:
        signal.signal(sig, lambda signum, frame: None)
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGCHLD, *rc.TERMINATION_SIGNALS)}
    install = signal.signal
    fired = entered = propagated = False

    def interrupted(sig: int, handler: Any) -> Any:
        nonlocal fired
        if sig == signal.SIGTERM and not fired:
            fired = True
            current = signal.getsignal(signal.SIGINT)
            assert callable(current)
            current(signal.SIGINT, None)
        return install(sig, handler)

    try:
        with patch.object(signal, "signal", interrupted), rc.sessions(f.work_root, io.BytesIO()):
            entered = True
    except rc.Interrupted:
        propagated = True
    assert fired, "the interrupt never reached the setup"
    assert not entered, "the session started after an interrupted setup"
    assert propagated, "the interrupt was not reported"
    changed = [sig.name for sig, handler in before.items() if signal.getsignal(sig) != handler]
    assert not changed, f"not restored after an interrupted setup: {' '.join(changed)}"


@case("D3k", "D3l")
def interrupted_collection(f: Fixture, label: str) -> None:
    survivor = waiting(setup="signal.signal(signal.SIGTERM, signal.SIG_IGN)\n")
    source = "" if label == "D3k" else (
        f"import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', {survivor!r}], stdout=subprocess.DEVNULL)")
    owner, name = (subprocess.Popen, "wait") if label == "D3k" else (os, "waitid")
    original = getattr(owner, name)
    fired = False

    def interrupted(*args: Any, **kwargs: Any) -> Any:
        nonlocal fired
        result = original(*args, **kwargs)
        if not fired:
            fired = True
            signal.raise_signal(signal.SIGTERM)
        return result

    held, output = os.pipe()
    with (os.fdopen(held, "rb") as holders, patch.object(os, "killpg", side_effect=os.killpg) as sender,
          patch.object(owner, name, interrupted)):
        with os.fdopen(output, "wb", buffering=0) as log:
            try:
                with rc.sessions(f.work_root, log) as session:
                    session.run((sys.executable, "-c", source))
            except rc.Interrupted:
                pass
        assert fired, "the interrupt never reached the collection"
        assert select.select([holders], [], [], 30)[0] and not holders.read(), "a process outlived the interrupt"
    signals = [] if label == "D3k" else [signal.SIGTERM, signal.SIGKILL]
    assert [entry.args[1] for entry in sender.call_args_list] == signals, sender.call_args_list


@case("D3m", "D3n")
def stand_in_lifetime(f: Fixture, label: str) -> None:
    event = f.directory / "event"
    os.mkfifo(event, 0o600)
    with patch.dict(globals(), STAND_IN_LIFE=3):
        env = configure_recorder(f, ready=event)
    reader = os.open(event, os.O_RDWR | os.O_NONBLOCK) if label == "D3n" else None
    launch = "import subprocess, sys\nsubprocess.Popen(sys.argv[1:], start_new_session=True)"
    with subprocess.Popen([sys.executable, "-c", launch, *BOUND, "60", "git", "push"], env=env,
                          stdout=subprocess.PIPE) as owner:
        assert owner.wait(30) == 0 and owner.stdout is not None
        if reader is not None:
            assert select.select([reader], [], [], 30)[0] and os.read(reader, 80) == b"ready\n"
            os.close(reader)
        ended = select.select([owner.stdout], [], [], 30)[0]
        assert ended and not owner.stdout.read(), "stand-in outlived its limit after losing its owner and reader"


case("D3r")(spaced(documented_push, "P9b"))
case("D3s")(spaced(checker_interruption, "D3h"))
case("D3t")(spaced(interrupt_during_launch, "D3d"))
