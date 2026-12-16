"""Exercise the staged machine API with an in-memory credential and verified TLS."""

import http.client
import json
import re
import socket
import ssl
import subprocess
import sys
from pathlib import Path

from deploy.tests.machine_pty import run_pty

ORIGIN_HOST = "portsnplugs.localhost"
PATH = "/api/machine/v1/sources"
CLI = "python -m hub.cli --site /app/fixtures/generic/site.json machine-credentials"
OPERATOR = "--operator machine-test"
MARKER = re.compile(rb"Machine credential: ([0-9a-f]{32}\.[0-9a-f]{64})")


class HubConnection(http.client.HTTPSConnection):
    def __init__(self, port: int, context: ssl.SSLContext) -> None:
        super().__init__(ORIGIN_HOST, port, context=context, timeout=5)

    def connect(self) -> None:
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def run(args: list[str], data: bytes = b"", *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(args, input=data, capture_output=True, timeout=30, check=check)


def terminal_credential(compose: list[str], action: str) -> bytes:
    rc, tty = run_pty([*compose, "exec", "hub", "sh", "-c", f"{CLI} {action} {OPERATOR} >/tmp/out 2>/tmp/err"])
    match = MARKER.search(tty)
    if rc or match is None:
        raise AssertionError("Interactive CLI failed to deliver the credential on its terminal")
    return match[1]


def verify_isolation(compose: list[str], token: bytes) -> None:
    secret = token.partition(b".")[2]
    log = run([*compose, "logs", "--no-log-prefix", "hub"]).stdout
    if secret in log:
        raise AssertionError("Credential appeared in the container log")
    scan = run([*compose, "exec", "-T", "hub", "python", "-c", """
import sys
from pathlib import Path
secret = sys.stdin.buffer.read()
paths = [Path('/tmp/out'), Path('/tmp/err')]
paths += [p for p in Path('/data').iterdir() if p.is_file()]
if not secret or any(secret in p.read_bytes() for p in paths):
    raise SystemExit('Credential appeared in a redirected file or volume data')
"""], secret, check=False)
    assert scan.returncode == 0, "Credential isolation check failed"


def probe(port: int, leaf: Path, replacement: Path, compose: list[str]) -> None:
    exec_hub = [*compose, "exec", "-T", "hub"]
    leaf.write_bytes(run([*exec_hub, "cat", "/data/tls/cert.pem"]).stdout)
    trusted = ssl.create_default_context(cafile=str(leaf))
    assert trusted.check_hostname and trusted.verify_mode == ssl.CERT_REQUIRED

    def stored() -> tuple[int, int]:
        data = run([*exec_hub, "python", "-c", """
import sqlite3
with sqlite3.connect('file:/data/inventory.db?mode=ro', uri=True) as conn:
    print(conn.execute('SELECT count(*) FROM machine_credentials').fetchone()[0])
    print(conn.execute("SELECT count(*) FROM audit_events WHERE action LIKE 'machine_credential.%'").fetchone()[0])
"""]).stdout.splitlines()
        return int(data[0]), int(data[1])

    assert stored() == (0, 0)
    refused = run([*exec_hub, "sh", "-c", f"{CLI} issue no-terminal {OPERATOR}"], check=False)
    assert refused.returncode == 1 and b"Command refused: a terminal is required" in refused.stderr
    assert stored() == (0, 0), "Noninteractive issue changed credential or audit state"
    first = terminal_credential(compose, "issue machine-probe")
    verify_isolation(compose, first)
    assert stored() == (1, 1)
    public_id = first.partition(b".")[0].decode("ascii")
    rotated = terminal_credential(compose, f"rotate {public_id}")
    verify_isolation(compose, rotated)
    if first == rotated or not rotated.startswith(public_id.encode("ascii") + b"."):
        raise AssertionError("Rotation did not replace the secret while keeping the public ID")
    assert stored() == (1, 2)

    def fetch(token: bytes, *, host: str = ORIGIN_HOST, query: str = "") -> tuple[int, dict[str, str], bytes]:
        connection = HubConnection(port, trusted)
        try:
            connection.request(
                "GET", PATH + query, headers={"Host": f"{host}:{port}", "Authorization": "Bearer " + token.decode()},
            )
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    status, headers, body = fetch(rotated, query="?packaged-machine-query-marker")
    assert status == 200 and set(json.loads(body)) == {"site", "sources"}
    assert headers["cache-control"] == "no-store" and "set-cookie" not in headers
    assert fetch(first)[0] == 401
    assert fetch(rotated, host="other.localhost")[0] == 400

    untrusted = HubConnection(port, ssl.create_default_context(cafile=str(replacement)))
    try:
        untrusted.request("GET", PATH)
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise AssertionError("A client without the trusted leaf reached the machine listener")
    finally:
        untrusted.close()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        try:
            with trusted.wrap_socket(raw, server_hostname="other.localhost"):
                raise AssertionError("The trusted leaf also accepted a different hostname")
        except ssl.SSLCertVerificationError:
            pass
    plain = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        plain.request("GET", PATH)
        response = plain.getresponse()
        assert response.status >= 400
    except (OSError, http.client.RemoteDisconnected):
        pass
    finally:
        plain.close()

    log = run([*compose, "logs", "--no-log-prefix", "hub"]).stdout
    expected = f"client_id={public_id} route={PATH} status=200".encode()
    assert log.splitlines().count(expected) == 1
    assert b"packaged-machine-query-marker" not in log
    if any(token.partition(b".")[2] in log for token in (first, rotated)):
        raise AssertionError("Credential appeared in the container log")


if __name__ == "__main__":
    probe(int(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:])
