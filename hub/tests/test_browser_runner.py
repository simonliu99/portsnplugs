import os
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import closing, suppress
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
GUARD = 60

MEMBER = """
import os, signal, socket, subprocess, sys
role = sys.argv[1]
link = socket.create_connection(("127.0.0.1", int(os.environ["RUNNER_TEST_PORT"])))
if os.environ["RUNNER_TEST_RESIST"] == "1":
    signal.signal(signal.SIGTERM, lambda *_: link.sendall(b"term " + role.encode() + b"\\n"))
if role == "launcher":
    if signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        link.sendall(b"launched with SIGCHLD ignored\\n")
    subprocess.Popen([sys.executable, __file__, "member"])
link.sendall(b"ready " + role.encode() + b"\\n")
os._exit(3 if link.recv(1) == b"x" else 0)
"""

DRIVER = """
import os, signal, sys, time
from pathlib import Path
from hub.tests import browser
from hub.tests.operator_controls import browser as controls
assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
state = Path(sys.argv[1])
send = os.killpg
terminated = []
def checked(group, number):
    if number:
        try:
            os.waitid(os.P_PID, group, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            (state / "unreserved").touch()
    send(group, number)
    if number == signal.SIGTERM:
        terminated.append(group)
os.killpg = checked
def grace():
    if not terminated:
        return
    while not (state / "acknowledged").exists():
        time.sleep(0.02)
    if sys.argv[3] == "1":
        os.kill(os.getpid(), signal.SIGTERM)
        (state / "signaled").touch()
started = time.monotonic()
clock = lambda: time.monotonic() if (state / "ready").exists() else started
HOOK
run, target = (controls.run, state) if sys.argv[4] == "controls" else (browser.run, [])
raise SystemExit(run(state, target, limit=float(sys.argv[2]), clock=clock, grace=grace))
"""

SIGNAL_BEFORE_LAUNCH = """
install = signal.signal
def installed(number, handler):
    previous = install(number, handler)
    if number == signal.SIGCHLD:
        os.kill(os.getpid(), signal.SIGTERM)
    return previous
signal.signal = installed
def launch(*args, **kwargs):
    (state / "launched").touch()
    raise AssertionError("the suite was launched")
browser.subprocess.Popen = launch
"""

SIGNAL_ON_LAUNCHER_EXIT = """
wait = os.waitid
def observed(*args):
    found = wait(*args)
    if found and found.si_status == 0 and not (state / "observed").exists():
        (state / "observed").touch()
        os.kill(os.getpid(), signal.SIGTERM)
    return found
os.waitid = observed
"""


class Links:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.roles: dict[str, socket.socket] = {}
        self.partial: dict[socket.socket, bytes] = {}
        self.selector = selectors.DefaultSelector()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.selector.register(self.listener, selectors.EVENT_READ)
        self.port = self.listener.getsockname()[1]

    def read(self) -> None:
        for key, _ in self.selector.select(0.1):
            link = key.fileobj
            assert isinstance(link, socket.socket)
            if link is self.listener:
                accepted = self.listener.accept()[0]
                self.partial[accepted] = b""
                self.selector.register(accepted, selectors.EVENT_READ)
                continue
            data = b""
            with suppress(ConnectionResetError):
                data = link.recv(4096)
            if not data:
                self.selector.unregister(link)
                self.events.extend(f"gone {role}" for role, held in self.roles.items() if held is link)
            *lines, self.partial[link] = (self.partial[link] + data).split(b"\n")
            for line in lines:
                self.events.append(line.decode())
                if line.startswith(b"ready "):
                    self.roles[line.decode().removeprefix("ready ")] = link

    def close(self) -> None:
        for link in (*self.partial, self.listener):
            link.close()
        self.selector.close()


class Suite:
    def __init__(
        self, state: Path, limit: float, resist: bool, signal_during_grace: bool = False, hook: str = "",
        suite: str = "stock",
    ) -> None:
        self.state = state
        self.links = Links()
        self.events = self.links.events
        (state / "bin").mkdir()
        npm = state / "bin/npm"
        folder = state / "python folder"
        folder.symlink_to(Path(sys.executable).parents[1])
        python = folder / "bin" / Path(sys.executable).name
        npm.write_text(f"#!/bin/sh\n'''exec' {shlex.quote(str(python))} \"$0\" \"$@\"\n' '''\n" + MEMBER.replace("role = sys.argv[1]",
                       'role = "member" if sys.argv[1] == "member" else "launcher"'))
        assert npm.read_bytes().splitlines()[0] == b"#!/bin/sh"
        npm.chmod(0o755)
        self.runner = subprocess.Popen(
            ["perl", "-e", '$SIG{CHLD} = "IGNORE"; exec @ARGV or die "exec: $!"',
             sys.executable, "-c", DRIVER.replace("HOOK", hook), str(state), str(limit),
             str(int(signal_during_grace)), suite], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env=dict(os.environ, PATH=f"{state / 'bin'}:{os.environ['PATH']}", PYTHONWARNINGS="ignore",
                     RUNNER_TEST_PORT=str(self.links.port), RUNNER_TEST_RESIST=str(int(resist))),
        )

    def until(self, *wanted: str) -> bool:
        end = time.monotonic() + GUARD
        while not set(wanted) <= set(self.events) and time.monotonic() < end:
            self.links.read()
            if {"ready launcher", "ready member"} <= set(self.events):
                (self.state / "ready").touch()
            if {"term launcher", "term member"} <= set(self.events):
                (self.state / "acknowledged").touch()
            if self.runner.poll() is not None and not self.links.selector.select(1):
                break
        return set(wanted) <= set(self.events)

    def finish(self) -> tuple[int, str]:
        assert self.until("gone launcher", "gone member"), f"suite processes left running: {self.events}"
        output, _ = self.runner.communicate(timeout=GUARD)
        assert not (self.state / "unreserved").exists(), "signaled a group after reaping its leader"
        return self.runner.returncode, output.splitlines()[-1] if output else ""

    def close(self) -> None:
        self.links.close()
        if self.runner.poll() is None:
            self.runner.kill()
        self.runner.communicate(timeout=GUARD)


@pytest.fixture
def start(tmp_path: Path) -> Iterator[list[Suite]]:
    suites: list[Suite] = []
    yield suites
    for suite in suites:
        suite.close()


def test_timeout_kills_a_suite_that_survives_termination(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 0.2, True, signal_during_grace=True))
    code, last = suite.finish()
    assert (code, last) == (124, "Browser suite timed out after 0.2 seconds")
    assert {"term launcher", "term member"} <= set(suite.events)
    assert (tmp_path / "signaled").exists(), "the runner was not signaled during grace"


def test_controls_timeout_stops_a_suite_that_ignores_termination(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 0.2, True, suite="controls"))
    assert suite.finish() == (124, "Browser suite timed out after 0.2 seconds")
    assert {"term launcher", "term member"} <= set(suite.events)


def test_signaled_runner_stops_the_suite(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 600, True))
    assert suite.until("ready launcher", "ready member"), f"suite did not start: {suite.events}"
    suite.runner.send_signal(signal.SIGTERM)
    assert suite.finish() == (143, "Browser suite stopped by signal 15")


def test_launcher_exit_keeps_its_code_and_stops_the_rest(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 600, False))
    assert suite.until("ready launcher", "ready member"), f"suite did not start: {suite.events}"
    suite.links.roles["launcher"].sendall(b"x")
    assert suite.finish() == (3, "")
    assert "launched with SIGCHLD ignored" not in suite.events


def test_signal_before_launch_starts_nothing(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 600, False, hook=SIGNAL_BEFORE_LAUNCH))
    output, _ = suite.runner.communicate(timeout=GUARD)
    assert not (tmp_path / "launched").exists(), "the suite was launched after a recorded signal"
    assert (suite.runner.returncode, output) == (143, "Browser suite stopped by signal 15\n")


def test_signal_recorded_with_launcher_exit_wins(start: list[Suite], tmp_path: Path) -> None:
    start.append(suite := Suite(tmp_path, 600, False, hook=SIGNAL_ON_LAUNCHER_EXIT))
    assert suite.until("ready launcher", "ready member"), f"suite did not start: {suite.events}"
    suite.links.roles["launcher"].sendall(b"0")
    assert suite.finish() == (143, "Browser suite stopped by signal 15")
    assert (tmp_path / "observed").exists(), "the launcher's exit was not observed"


def read_until_held(links: Links, fragment: bytes) -> None:
    end = time.monotonic() + GUARD
    while fragment not in links.partial.values():
        assert time.monotonic() < end, f"no connection holds {fragment!r}: {links.events}"
        links.read()


def test_links_join_split_lines_and_release_unready_processes() -> None:
    links = Links()
    with closing(links), socket.create_connection(("127.0.0.1", links.port), timeout=GUARD) as fake:
        fake.sendall(b"ready laun")
        read_until_held(links, b"ready laun")
        assert links.events == []
        fake.sendall(b"cher\nterm laun")
        read_until_held(links, b"term laun")
        assert links.events == ["ready launcher"]
        with socket.create_connection(("127.0.0.1", links.port), timeout=GUARD) as unready:
            unready.sendall(b"ready mem")
            read_until_held(links, b"ready mem")
            accepted = next(link for link, held in links.partial.items() if held == b"ready mem")
            links.close()
            assert accepted.fileno() == -1, "unfinished connection still open"
            assert unready.recv(1) == b""
