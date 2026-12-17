"""Capture a command's controlling terminal in memory, without artifacts."""

import errno
import os
import pty
import select
import signal
import time
from collections.abc import Sequence
from pathlib import Path


def run_pty(
    argv: Sequence[str], *, stdout: Path | None = None, stderr: Path | None = None,
) -> tuple[int, bytes]:
    pid, terminal = pty.fork()
    if pid == 0:
        try:
            for fd, path in ((1, stdout), (2, stderr)):
                if path is not None:
                    output = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    os.dup2(output, fd)
                    os.close(output)
            os.execvpe(argv[0], list(argv), os.environ)
        finally:
            os._exit(127)
    output_bytes = bytearray()
    deadline = time.monotonic() + 30
    finished = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([terminal], [], [], remaining)[0]:
                raise TimeoutError("Credential command did not close its terminal")
            try:
                chunk = os.read(terminal, 4_096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            output_bytes.extend(chunk)
        _, status = os.waitpid(pid, 0)
        finished = True
        return os.waitstatus_to_exitcode(status), bytes(output_bytes)
    finally:
        os.close(terminal)
        if not finished:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
