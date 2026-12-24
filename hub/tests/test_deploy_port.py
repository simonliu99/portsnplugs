import errno
import runpy
import shlex
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCKER = """#!/bin/sh
echo "$*" >> "$0.calls"
case "$*" in
    *" config "*) echo '{"services": {"hub": {"image": "test-image"}}}' ;;
    *" up "*) exit 1 ;;
esac
"""


def run_deploy(root: Path, port: int) -> tuple[int, list[str], str]:
    shutil.copytree(ROOT / "deploy/tests", root / "deploy/tests")
    script = root / "deploy/tests/deploy-port.py"
    text = script.read_text()
    assert text.count("PORT = 8443\n") == 1
    script.write_text(text.replace("PORT = 8443\n", f"PORT = {port}\n"))
    python = f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n'
    for name, body in (("docker", DOCKER), ("python3", python), ("timeout", '#!/bin/sh\nshift 3\nexec "$@"\n')):
        (root / name).write_text(body)
        (root / name).chmod(0o755)
    calls = root / "docker.calls"
    calls.touch()
    (root / "run").mkdir()
    for utility in ("mkdir", "tee", "touch", "awk"):
        executable = shutil.which(utility)
        assert executable is not None
        (root / utility).symlink_to(executable)
    result = subprocess.run(["deploy/tests/deploy.sh", "test-image", str(root / "run"), "pn-test"], cwd=root,
                            env={"PATH": "."}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=300)
    return result.returncode, result.stdout.splitlines(), calls.read_text()


@pytest.mark.parametrize(("family", "host"), [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_held_port_stops_the_deploy_case_with_the_reason_last(tmp_path: Path, family: int, host: str) -> None:
    with socket.socket(family, socket.SOCK_STREAM) as holder:
        holder.bind((host, 0))
        holder.listen()
        port = holder.getsockname()[1]
        status, lines, calls = run_deploy(tmp_path, port)
    assert (status, lines[-1]) == (1, (
        f"deploy: host port {port} is in use. The cause may be a test container left by a forced stop, a real "
        "deployment or another program. To list the running containers on this host: docker container ls"))
    assert calls == ""


def test_free_port_starts_the_service(tmp_path: Path) -> None:
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    _, lines, calls = run_deploy(tmp_path, port)
    assert "up --detach --wait --wait-timeout 90 --pull never --no-build hub\n" in calls, "\n".join(lines)
    assert not any("is in use" in line for line in lines), "\n".join(lines)


def test_other_bind_error_is_not_reported_as_in_use(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object) -> None:
        raise OSError(errno.EACCES, "refused")

    port_free = runpy.run_path(str(ROOT / "deploy/tests/deploy-port.py"))["port_free"]
    monkeypatch.setattr(socket.socket, "bind", refuse)
    with pytest.raises(PermissionError):
        port_free()
