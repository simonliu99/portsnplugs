"""Launch the staff socket and check readiness on the configured transport."""

import argparse
import fcntl
import http.client
import json
import os
import socket
import stat
from pathlib import Path

from hub.auth.http import canonical_origin

SOCKET_DIR = Path("/run/portsnplugs/staff")
SOCKET_PATH = SOCKET_DIR / "hub.sock"
DIRECTORY_MODE = 0o2710
SOCKET_MODE = 0o660


class UnixConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(os.fspath(SOCKET_PATH))


def ready(transport: str) -> None:
    authority = canonical_origin(os.environ["PORTSNPLUGS_ORIGIN"]).authority
    connection_type = UnixConnection if transport == "unix" else http.client.HTTPConnection
    connection = connection_type("127.0.0.1", port=8000, timeout=1)
    try:
        connection.request("GET", "/readyz", headers={"Host": authority})
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read(128)) != {"status": "ready"}:
            raise SystemExit("Readiness failed at the configured Host and transport")
    finally:
        connection.close()


def serve_staff() -> None:
    import uvicorn

    directory = os.open(SOCKET_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(directory)
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != DIRECTORY_MODE:
            raise SystemExit("Staff socket directory must be owned by the runtime UID with mode 2710")

        # Only one launcher may bind or remove the socket in this directory.
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            stale = SOCKET_PATH.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(stale.st_mode) or stale.st_uid != metadata.st_uid:
                raise SystemExit("Refusing to replace an unexpected staff socket path")
            SOCKET_PATH.unlink()

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            old_mask = os.umask(0o117)
            try:
                listener.bind(os.fspath(SOCKET_PATH))
            finally:
                os.umask(old_mask)
            try:
                SOCKET_PATH.chmod(SOCKET_MODE)
                if SOCKET_PATH.stat().st_gid != metadata.st_gid:
                    raise SystemExit("Staff socket did not inherit the directory group")
                listener.listen()
                config = uvicorn.Config("hub.app:create_app", factory=True, proxy_headers=False, workers=1)
                server = uvicorn.Server(config)
                server.run(sockets=[listener])
                if not server.started:
                    raise SystemExit(3)
            finally:
                SOCKET_PATH.unlink(missing_ok=True)
    finally:
        os.close(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("staff")
    health = commands.add_parser("ready")
    health.add_argument("transport", choices=("tcp", "unix"))
    args = parser.parse_args()
    if args.command == "staff":
        serve_staff()
    else:
        ready(args.transport)
