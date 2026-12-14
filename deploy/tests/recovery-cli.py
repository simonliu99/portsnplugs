import http.client
import json
import os
import pty
import re
import select
import ssl
import subprocess
import sys
import time
from http.cookies import SimpleCookie
from secrets import token_hex
from urllib.parse import urlsplit

ORIGIN, *COMPOSE = sys.argv[1:]
AUTHORITY = urlsplit(ORIGIN).netloc
PORT = int(os.environ["PORTSNPLUGS_PORT"])
CLI = ["python", "-m", "hub.cli", "--database", "/data/inventory.db"]
RESTORED = False


def environment():
    return dict(os.environ, PORTSNPLUGS_RECOVERY_DATA="restored" if RESTORED else "inventory")


def compose(*arguments, content=None, status=0):
    result = subprocess.run(
        [*COMPOSE, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, input=content or "",
        text=True, env=environment(), timeout=55,
    )
    if "AssertionError: Published SQLite retains a secret canary" in result.stderr:
        raise AssertionError("Published SQLite retains a secret canary")
    assert result.returncode == status, f"Compose {arguments[0]} returned {result.returncode}, wanted {status}"
    return result


def commands(*arguments, **options):
    return compose("run", "--rm", "--no-deps", "-T", "recovery", *arguments, **options)


def cli(*arguments, fixture="dual", **options):
    return commands(*CLI, "--fixture", fixture, *arguments, **options)


def request(path, *, body=None, cookie=None, csrf=None):
    # The staged hub serves a self-signed certificate.
    connection = http.client.HTTPSConnection(
        "127.0.0.1", PORT, timeout=8, context=ssl._create_unverified_context(),
    )
    headers = {"Host": AUTHORITY}
    if cookie:
        headers["Cookie"] = cookie
    if body is not None:
        headers.update({"Content-Type": "application/json", "Origin": ORIGIN, "X-CSRF-Token": csrf})
    try:
        connection.request("POST" if body is not None else "GET", path,
                           body=json.dumps(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        cookies = SimpleCookie()
        for key, value in response.getheaders():
            if key.lower() == "set-cookie":
                cookies.load(value)
        return response.status, json.loads(response.read()), cookies
    finally:
        connection.close()


def login(name, password, expected):
    status, bootstrap, cookies = request("/auth/bootstrap")
    assert status == 200
    cookie = "; ".join(f"{key}={entry.value}" for key, entry in cookies.items())
    status, result, cookies = request("/auth/login", body={"username": name, "password": password},
                                      cookie=cookie, csrf=bootstrap["csrf_token"])
    assert status == expected, f"Packaged login returned {status}, wanted {expected}"
    if status == 200:
        return cookies["__Host-pp-session"].value, result["csrf_token"]
    return None, None


def reenable(username):
    read_tty, child_tty = pty.openpty()
    try:
        child = subprocess.Popen(
            [*COMPOSE, "exec", "hub", *CLI, "--fixture", "dual", "login", "re-enable", username,
             "--operator", "fixture-operator"],
            stdin=child_tty, stdout=child_tty, stderr=child_tty, env=environment(),
        )
    finally:
        os.close(child_tty)
    output = bytearray()
    confirmed = False
    deadline = time.monotonic() + 30
    try:
        while (remaining := deadline - time.monotonic()) > 0 and select.select([read_tty], [], [], remaining)[0]:
            try:
                chunk = os.read(read_tty, 4096)
            except OSError:
                break
            if not chunk:
                break
            output.extend(chunk)
            if not confirmed and b"Type the exact role to confirm" in output:
                assert username.encode() in output and b"role editor" in output
                os.write(read_tty, b"editor\n")
                confirmed = True
        assert child.wait(timeout=5) == 0, "Protected TTY login re-enable failed"
        matches = re.findall(rb"New password: ([A-Za-z0-9_-]+)", output)
        assert confirmed and len(matches) == 1, "Recovery did not show exactly one newly generated password"
        return matches[0].decode("ascii")
    finally:
        os.close(read_tty)
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def assert_no_canaries(artifact, password, cookie, csrf, credential=None):
    result = commands("python", "-c", """
import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

artifact, password, token, csrf, credential = json.load(sys.stdin)
db = Path('/data/inventory.db')
if credential:
    raw = db.read_bytes()
    with sqlite3.connect(db) as conn:
        assert conn.execute('SELECT count(*) FROM sessions').fetchone()[0] == 0
else:
    with sqlite3.connect(db) as conn:
        credential, = conn.execute('SELECT credential_hash FROM accounts').fetchone()
        assert conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0] == 0
    assert credential.encode() in db.read_bytes()
    encrypted = Path(artifact).read_bytes()
    assert encrypted.startswith(b'age-encryption.org/v1')
    raw = subprocess.run(['age', '-d', '-i', '/keys/recovery.age', artifact],
                         stdout=subprocess.PIPE, check=True, timeout=20).stdout
assert raw.startswith(b'SQLite format 3\\x00') and raw[18:20] == b'\\x01\\x01'
for secret in (password, credential, token, csrf, hashlib.sha256(token.encode()).hexdigest()):
    assert secret.encode() not in raw, 'Published SQLite retains a secret canary'
print(credential)
""", content=json.dumps([artifact, password, cookie, csrf, credential]))
    return result.stdout.strip()


assert request("/readyz")[:2] == (200, {"status": "ready"})
assert request("/api/v1/nodes/compute")[0] == 401
username, password = "editor" + token_hex(6), token_hex(24)
cli("accounts", "create", username, "--role", "editor", "--operator", "fixture-operator", content=password + "\n")
old_cookie, csrf = login(username, password, 200)
assert old_cookie and csrf
assert request("/api/v1/nodes/compute", cookie=f"__Host-pp-session={old_cookie}")[0] == 200
compose("run", "--rm", "--no-deps", "-T", "--user", "0:0", "recovery", "sh", "-ec",
        "chown 10001:10001 /vault /keys; chmod 700 /vault /keys")
commands("age-keygen", "-o", "/keys/recovery.age")
commands("age-keygen", "-o", "/keys/wrong.age")
recipient = commands("age-keygen", "-y", "/keys/recovery.age").stdout.strip()
result = cli("backup", "--staging-dir", "/vault", "--recipient", recipient, "--nfs-dir", "/vault",
             "--nfs-source", "fixture.test:/backup", status=1)
assert "expected NFS mount" in result.stderr
paths = re.findall(r"^Backup: (/vault/[^\n]+)$", result.stdout, re.M)
assert len(paths) == 1, "NFS refusal did not preserve one local ciphertext artifact"
artifact = paths[0]
credential = assert_no_canaries(artifact, password, old_cookie, csrf)
assert credential.startswith("$argon2id$")
cli("accounts", "disable", username, "--operator", "fixture-operator")
assert request("/api/v1/nodes/compute", cookie=f"__Host-pp-session={old_cookie}")[0] == 401
compose("stop", "--timeout", "10", "hub")

RESTORED = True
command = ("restore", "--artifact", artifact, "--operator", "fixture-operator", "--identity")
wrong_key = cli(*command, "/keys/wrong.age", status=1)
assert "age could not process" in wrong_key.stderr
wrong_site = cli(*command, "/keys/recovery.age", fixture="minimal", status=1)
assert "site or profile does not match" in wrong_site.stderr
cli(*command, "/keys/recovery.age")
assert assert_no_canaries(artifact, password, old_cookie, csrf, credential) == credential
refused = cli(*command, "/keys/recovery.age", status=1)
assert "occupied" in refused.stderr
for ordinary in ("enable", "reset"):
    pending = cli("accounts", ordinary, username, "--operator", "fixture-operator", status=1)
    assert "login re-enable" in pending.stderr
compose("up", "--detach", "--wait", "--wait-timeout", "35", "--no-build", "--pull", "never", "hub")
assert request("/readyz")[:2] == (200, {"status": "ready"})
commands("python", "-c", """
import sqlite3
from contextlib import closing
with closing(sqlite3.connect('file:/data/inventory.db?mode=rw', uri=True)) as conn:
    assert conn.execute('PRAGMA journal_mode').fetchone() == ('wal',)
""")
assert request("/api/v1/nodes/compute", cookie=f"__Host-pp-session={old_cookie}")[0] == 401
login(username, password, 401)
new_password = reenable(username)
fresh, _ = login(username, new_password, 200)
status, data, _ = request("/api/v1/nodes/compute", cookie=f"__Host-pp-session={fresh}")
assert status == 200 and data["node"]["asset"]["id"] == "compute"
logs = compose("logs", "--no-color", "hub")
assert 'POST /auth/login HTTP/1.1" 200 OK' in logs.stdout, "Recovered hub log lacks its successful login"
assert new_password not in logs.stdout + logs.stderr, "Recovered hub log contains the new password"
print("Packaged restore rejected old credentials, accepted the recovered account, and kept its password out of the hub log")
