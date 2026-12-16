import http.client
import json
import os
import re
import ssl
import subprocess
import sys
from http.cookies import SimpleCookie
from pathlib import Path
from secrets import token_hex
from urllib.parse import urlsplit

PROJECT, FRESH_PROJECT, ARTIFACT = sys.argv[1:]
ORIGIN = os.environ["PORTSNPLUGS_ORIGIN"]
AUTHORITY = urlsplit(ORIGIN).netloc
PORT = int(os.environ["PORTSNPLUGS_PORT"])
SITE = "/app/fixtures/generic/site.json"
CLI = ("python", "-m", "hub.cli", "--site", SITE)
ONE_OFF = ("run", "--rm", "--no-deps", "-T", "--pull", "never", "hub")
# A maintenance one-off that waits, so its runtime policy can be checked while it runs.
WAITING = ["python", "-c", "from threading import Event; Event().wait(120)"]
BACKUP = "deploy/compose.backup.yaml"
RESTORE = "deploy/compose.restore.yaml"
TLS = "deploy/compose.tls.yaml"
MARKER = "Snapshot marker"
OLD_MARKER = "Stopped target marker"
OPERATOR = "fixture-operator"


def compose(project, *arguments, override=None, content=None, status=0):
    command = ["docker", "compose", "-p", project, "-f", "deploy/compose.yaml", "-f", "deploy/tests/compose.test.yaml"]
    if override:
        for path in (override,) if isinstance(override, str) else override:
            command.extend(("-f", path))
    result = subprocess.run(
        [*command, *arguments], input=content or "", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=55, check=False,
    )
    assert result.returncode == status, (
        f"Compose {arguments[0]} returned {result.returncode}, wanted {status}. {result.stderr.strip()}"
    )
    return result


def run(project, *arguments, **options):
    return compose(project, *ONE_OFF, *arguments, **options)


def maintenance_network(project, overrides, mount, readonly):
    name = f"{project}-isolation"
    compose(project, *ONE_OFF[:-1], "--detach", "--name", name, "hub", *WAITING, override=overrides)
    try:
        mode = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", name], text=True, timeout=15,
        ).strip()
        probe = Path(__file__).with_name("maintenance-network.py").read_text()
        output = subprocess.check_output(
            ["docker", "exec", name, "python", "-c", probe, mount, str(readonly)], text=True, timeout=15,
        )
        failures = json.loads(output)
        if mode != "none":
            failures["engine-network-mode"] = mode
        # The maintenance one-off inherits the shipped runtime policy; its only addition is the declared bind.
        last = overrides if isinstance(overrides, str) else overrides[-1]
        policy = subprocess.run(
            ["python3", str(Path(__file__).with_name("runtime-policy.py")), "container", name,
             str(Path(ARTIFACT) / Path(last).stem), json.dumps(WAITING), "/data:rw",
             f"{mount}:{'ro' if readonly else 'rw'}"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        print(policy.stdout + policy.stderr, end="", flush=True)
        if policy.returncode:
            failures["runtime-policy"] = policy.stderr.strip().splitlines()[-1:]
        return failures
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, check=True, timeout=15)


def inspect_maintenance(project, override, expected_mount, readonly):
    config = json.loads(compose(project, "config", "--format", "json", override=override).stdout)
    hub = config["services"]["hub"]
    assert hub["user"] == "10001:10001", "Maintenance Compose UID must be 10001:10001"
    assert hub["network_mode"] == "none" and not hub.get("networks"), "Maintenance must have no network"
    assert not hub.get("ports"), "Maintenance must have no published ports"
    mounts = {item["target"]: item for item in hub["volumes"]}
    assert set(mounts) == {"/data", expected_mount}, "Maintenance mounts include serving-only TLS or omit data"
    assert mounts["/data"]["source"] == "inventory" and mounts["/data"]["type"] == "volume"
    bind = mounts[expected_mount]
    assert bind["type"] == "bind" and bind.get("read_only", False) is readonly
    assert bind["bind"]["create_host_path"] is False
    assert hub["environment"]["PORTSNPLUGS_SITE"] == SITE
    assert hub["image"] == os.environ["PORTSNPLUGS_IMAGE"]
    failures = maintenance_network(project, override, expected_mount, readonly)
    assert not failures, f"Maintenance isolation assertions failed for {override}: {failures}"
    print(f"Maintenance isolation passed for {override}", flush=True)


def verify_network_control():
    control = Path(ARTIFACT) / "network-control.yaml"
    control.write_text("services:\n  hub:\n    network_mode: bridge\n")
    failures = maintenance_network(PROJECT, (BACKUP, str(control)), "/backups", False)
    assert failures.get("engine-network-mode") == "bridge", failures
    expected = {"interface-down", "interface-addresses", "IPv4-routes", "IPv4-UDP-connect"}
    assert expected <= failures.keys(), f"Networked control missed its expected isolation failures: {failures}"
    print(f"Networked control failed isolation checks: {', '.join(sorted(failures))}", flush=True)


def save(project, name):
    result = run(project, *CLI, "backup", "--directory", "/backups", override=BACKUP)
    [basename] = re.findall(r"^Backup: /backups/(portsnplugs-[0-9a-f]{32}\.db)$", result.stdout, re.M)
    run(project, "python", "-c", """
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path

artifact, marker = sys.argv[1:]
path = Path("/backups", artifact)
info = path.stat()
assert (info.st_uid, stat.S_IMODE(info.st_mode)) == (10001, 0o600)
with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
    assert conn.execute("SELECT name FROM site").fetchone() == (marker,), "Backup captured the wrong volume marker"
""", basename, name, override=BACKUP)
    return str(Path(os.environ["PORTSNPLUGS_BACKUP_DIR"], basename))


def start(project, *, override=None):
    compose(project, "up", "-d", "--wait", "--wait-timeout", "35", "--no-build", "--pull", "never", "hub",
            override=override)
    assert request("/readyz")[:2] == (200, {"status": "ready"})


def stop(project):
    compose(project, "stop", "hub")
    assert not compose(project, "ps", "-q", "--status", "running", "hub").stdout.strip()


def set_marker(project, marker):
    run(project, "python", "-c", """
import sqlite3
import sys
from contextlib import closing

with closing(sqlite3.connect("file:/data/inventory.db?mode=rw", uri=True)) as conn, conn:
    conn.execute("UPDATE site SET name = ?", (sys.argv[1],))
""", marker)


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


def assert_recovered(old_session, username, password):
    session_cookie = f"__Host-pp-session={old_session}"
    assert request("/api/v1/site", cookie=session_cookie)[0] == 401
    new_session, _ = login(username, password, 200)
    assert new_session and new_session != old_session
    status, site, _ = request("/api/v1/site", cookie=f"__Host-pp-session={new_session}")
    assert status == 200 and site["name"] == MARKER, "Recovered hub did not read the restored marker"


def main():
    assert "--directory" in run(PROJECT, *CLI, "backup", "--help", override=BACKUP).stdout
    inspect_maintenance(PROJECT, BACKUP, "/backups", False)
    verify_network_control()
    run(PROJECT, *CLI, "init")
    username, password = "editor" + token_hex(6), token_hex(24)
    run(PROJECT, *CLI, "accounts", "create", username, "--role", "editor", "--operator", OPERATOR,
        content=password + "\n")
    start(PROJECT)
    old_session, _ = login(username, password, 200)
    assert old_session
    set_marker(PROJECT, MARKER)
    chosen = save(PROJECT, MARKER)
    os.environ["PORTSNPLUGS_RESTORE_FILE"] = chosen

    assert "--replace" in run(FRESH_PROJECT, *CLI, "restore", "--help", override=RESTORE).stdout
    inspect_maintenance(FRESH_PROJECT, RESTORE, "/restore/backup.db", True)
    restore = (*CLI, "restore", "--artifact", "/restore/backup.db", "--operator", OPERATOR)
    refused = run(PROJECT, *restore, "--replace", override=RESTORE, status=1)
    refusals = [line for line in refused.stderr.splitlines() if line.startswith("Command refused:")]
    assert refusals == ["Command refused: Restore volume is in use"], (
        "The running hub did not give the exact restore interlock diagnostic"
    )

    set_marker(PROJECT, OLD_MARKER)
    stop(PROJECT)
    os.environ["PORTSNPLUGS_BACKUP_DIR"] = str(Path(ARTIFACT, "stopped-backup"))
    prior = save(PROJECT, OLD_MARKER)
    assert prior != chosen
    run(PROJECT, *restore, "--replace", override=RESTORE)
    start(PROJECT, override=TLS)
    assert_recovered(old_session, username, password)
    subprocess.run([sys.executable, "deploy/tests/tls-probe.py", "der-equal", str(PORT),
                    os.environ["PORTSNPLUGS_TLS_CERT"]], check=True, timeout=12)
    stop(PROJECT)

    run(FRESH_PROJECT, *restore, override=RESTORE)
    start(FRESH_PROJECT, override=TLS)
    assert_recovered(old_session, username, password)
    subprocess.run([sys.executable, "deploy/tests/tls-probe.py", "der-equal", str(PORT),
                    os.environ["PORTSNPLUGS_TLS_CERT"]], check=True, timeout=12)


if __name__ == "__main__":
    main()
