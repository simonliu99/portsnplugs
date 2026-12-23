"""SNMPv3 switch sources: stored credentials, the key file, dispatch, restore and the engine time record."""

import json
import os
import shutil
import sqlite3
from base64 import b64encode
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub import backup as recovery
from hub.audit.write import host_actor
from hub.db import connect
from hub.inventory.seed import export_seed
from hub.live import LiveVolume, load_site
from hub.readers import sentry, store, usm, vault
from hub.readers.vault import SnmpV3Credential, SnmpV3Options, Vault
from hub.tests.readers import (
    READERS,
    SITE_ID,
    ReaderCase,
    change,
    create,
    enable,
    observation,
    query,
    write,
)
from hub.tests.sentry import add_pdu, poll
from hub.tests.sim import switch_table as table
from hub.tests.sim import usm as sim
from hub.tests.sim.snmp import FIXTURES, Simulator, load_walk
from hub.tests.sim.usm import Account, Agent, Server
from hub.tests.support import INVENTORY, write_headers
from hub.tests.test_backup import local_storage

__all__ = ["local_storage"]
pytestmark = pytest.mark.usefixtures("local_storage")

ENGINE, OTHER_ENGINE = "800000000473796e74683536", "800000000473796e74683537"
USERNAME, AUTHENTICATION, PRIVACY = "synth-v3-source-user", "synth auth phrase 56", "synth priv phrase 56"
OTHER_IDENTITY = "02:15:00:00:00:02"
CREDENTIAL = {
    "username": USERNAME, "authentication_passphrase": AUTHENTICATION, "privacy_passphrase": PRIVACY,
}
KEY, OTHER_KEY = "5a" * 32, "a5" * 32
PDU_SERIAL = "SYNTH-S4-0001"


@pytest.fixture(autouse=True)
def engines(monkeypatch: pytest.MonkeyPatch) -> dict[bytes, usm.EngineTime]:
    records: dict[bytes, usm.EngineTime] = {}
    monkeypatch.setattr(usm, "ENGINES", records)
    return records


@pytest.fixture(autouse=True)
def key(readers: ReaderCase) -> None:
    put_key(readers)


def put_key(readers: ReaderCase, content: str = KEY) -> None:
    readers.key_file.parent.mkdir(exist_ok=True)
    readers.key_file.unlink(missing_ok=True)
    readers.key_file.write_text(content + "\n")
    readers.key_file.chmod(0o400)


@pytest.fixture
def v3_server() -> Iterator[Callable[..., Server]]:
    started: list[Server] = []

    def start(engine: str = ENGINE, *, identity: str = table.IDENTITY, boots: int = 3) -> Server:
        walk = table.switch_walk()
        walk[table.BRIDGE_ADDRESS] = bytes.fromhex(identity.replace(":", ""))
        account = Account(bytes.fromhex(engine), USERNAME.encode(), AUTHENTICATION, PRIVACY)
        server = Server(Agent(account, walk, boots=boots))
        started.append(server)
        return server

    yield start
    for server in started:
        server.close()


def draft(port: int, **fields: Any) -> dict[str, Any]:
    result = {
        "adapter": "snmp-switch-v3", "name": "Synthetic v3 switch", "host": "127.0.0.1", "port": port,
        "options": {"engine_id": ENGINE}, "credential": CREDENTIAL, "timeout_seconds": 5, **fields,
    }
    if "asset_id" in fields:
        del result["name"]
    return result


def add(client: TestClient, security: dict[str, str], port: int, **fields: Any) -> dict[str, Any]:
    response = client.post(READERS, headers=security, json=draft(port, **fields))
    assert response.status_code == 201, response.text
    result: dict[str, Any] = response.json()
    return result


def view(client: TestClient, source_id: str) -> dict[str, Any]:
    response = client.get(READERS)
    assert response.status_code == 200, response.text
    found: dict[str, Any]
    found, = [source for source in response.json()["sources"] if source["id"] == source_id]
    return found


def failure(readers: ReaderCase, source_id: str) -> str | None:
    row = observation(readers.database, source_id)
    assert row is not None, "The source was not read"
    code: str | None = row["failure"]
    return code


def secret(readers: ReaderCase, source_id: str) -> str:
    row, = query(readers.database, "SELECT secret_json FROM reader_credentials WHERE source_id = ?", source_id)
    return str(row[0])


def alter(readers: ReaderCase, source_id: str) -> None:
    stored = json.loads(secret(readers, source_id))
    stored["ciphertext"] = format(int(stored["ciphertext"][0], 16) ^ 1, "x") + stored["ciphertext"][1:]
    write(readers.database, "UPDATE reader_credentials SET secret_json = ? WHERE source_id = ?",
          json.dumps(stored), source_id)


def forms(*values: bytes) -> tuple[bytes, ...]:
    return tuple(form for value in values for form in (value, value.hex().encode(), b64encode(value)))


def private_markers(engine: str = ENGINE) -> tuple[bytes, ...]:
    auth, priv = (sim.stretch(phrase, bytes.fromhex(engine)) for phrase in (AUTHENTICATION, PRIVACY))
    return forms(AUTHENTICATION.encode(), PRIVACY.encode(), auth, priv, priv[:16], USERNAME.encode())


def assert_private(surface: str, payload: bytes, markers: tuple[bytes, ...] | None = None) -> None:
    if any(marker in payload for marker in (private_markers() if markers is None else markers)):
        raise AssertionError(f"SNMPv3 secret found in {surface}")


def files(database: Path) -> bytes:
    return database.read_bytes() + Path(f"{database}-wal").read_bytes()


def test_v3_secrets_stay_sealed(
    readers: ReaderCase, v3_server: Callable[..., Server], snmp_server: Callable[..., Simulator], tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG")
    community = "SYNTH-SCAN-CONTROL-56"
    server, pdu = v3_server(), snmp_server(load_walk(FIXTURES / "sentry4.walk"), community=community)
    surfaces: dict[str, bytes] = {}
    with readers.app() as client, closing(connect(readers.database)) as held:
        held.execute("SELECT count(*) FROM site").fetchone()
        security = readers.signed_in(client)

        def call(method: str, path: str, status: int, revision: int = 1, **body: Any) -> Any:
            response = client.request(
                method, path, headers={**security, "If-Match": f'"reader-{revision}"'}, **body,
            )
            assert response.status_code == status, (method, path, response.status_code)
            surfaces[f"{len(surfaces)} {method} {path}"] = response.content
            return response.json() if response.content else None

        control = add_pdu(client, security, pdu)
        assert PDU_SERIAL in call("POST", f"{READERS}/{control['id']}/discover", 200)["identities"]
        created = call("POST", READERS, 201, json=draft(server.port))
        path = f"{READERS}/{created['id']}"
        call("POST", READERS, 422, json=draft(server.port, credential={**CREDENTIAL, "extra": AUTHENTICATION}))
        call("PATCH", path, 422, json={"credential": {**CREDENTIAL, "privacy_passphrase": "short"}})
        call("PATCH", path, 200, json={"credential": CREDENTIAL})
        assert call("POST", path + "/discover", 200)["identities"] == [table.IDENTITY]
        call("POST", path + "/enable", 409, 2, json={"identity": OTHER_IDENTITY})
        call("POST", path + "/enable", 200, 2, json={"identity": table.IDENTITY})
        poll(readers)
        assert failure(readers, created["id"]) is None
        for route in (READERS, INVENTORY, "/api/v1/audit", "/api/v1/networking", "/api/v1/nodes", "/api/v1/power"):
            call("GET", route, 200)
        listed = view(client, created["id"])
        assert (listed["credential_set"], listed["credential_available"]) == (True, True)
        assert listed["options"] == {"engine_id": ENGINE}
        assert not {"credential", "username"} & listed.keys()

        surfaces["write-ahead log"] = Path(f"{readers.database}-wal").read_bytes()
        assert community.encode() in surfaces["write-ahead log"]
        held.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        surfaces["database"] = readers.database.read_bytes()
        assert community.encode() in surfaces["database"]
    stored = json.loads(secret(readers, created["id"]))
    assert stored.keys() == {"version", "nonce", "ciphertext"} and stored["version"] == 1
    backups = tmp_path / "backups"
    backups.mkdir(mode=0o700)
    surfaces["backup"] = recovery.backup(readers.database, backups, SITE_ID, f"live:{SITE_ID}").read_bytes()
    assert community.encode() in surfaces["backup"] and stored["ciphertext"].encode() in surfaces["backup"]
    exported = tmp_path / "export.yaml"
    export_seed(readers.database, exported, "synthetic operator", readers.clock(), LiveVolume(load_site(readers.site)).verify)
    surfaces["export"] = exported.read_bytes()
    surfaces["logs"] = caplog.text.encode()
    assert f"Reader source {created['id']} discover: ok".encode() in surfaces["logs"]
    assert any("credential" in name or "audit" in name for name in surfaces) and len(surfaces) >= 18
    for surface, payload in surfaces.items():
        assert_private(surface, payload)
        assert KEY.encode() not in payload, f"Key file content found in {surface}"
    for marker in private_markers():
        with pytest.raises(AssertionError, match="secret found in control"):
            assert_private("control", b"before " + marker + b" after")
    assert query(readers.database, "SELECT count(*) FROM audit_events WHERE after_json LIKE '%snmp-switch-v3%'")[0][0] == 3
    for value in (SnmpV3Credential.model_validate(CREDENTIAL), readers.dispatch(created["id"])):
        assert_private("repr", repr(value).encode())


COMMUNITY_PAIR = {"community": "SYNTH-MISPLACED-56"}
BMC_PAIR = {"ipmi": {"username": "synth-misplaced", "password": "synth-misplaced-56"}}


@pytest.mark.parametrize(("adapter", "options", "own", "wrong"), [
    ("snmp-switch", {}, COMMUNITY_PAIR, CREDENTIAL),
    ("snmp-sentry", {}, COMMUNITY_PAIR, CREDENTIAL),
    ("bmc", {"protocol": "ipmi"}, BMC_PAIR, CREDENTIAL),
    ("nut", {"ups_name": "ups"}, None, CREDENTIAL),
    ("snmp-switch-v3", {"engine_id": ENGINE}, CREDENTIAL, COMMUNITY_PAIR),
    ("snmp-switch-v3", {"engine_id": ENGINE}, CREDENTIAL, BMC_PAIR),
], ids=["switch", "pdu", "bmc", "nut", "v3-community", "v3-bmc"])
@pytest.mark.parametrize("operation", ["create", "edit"])
def test_each_adapter_accepts_one_credential_type(
    readers: ReaderCase, adapter: str, options: dict[str, Any], own: dict[str, Any] | None, wrong: dict[str, Any],
    operation: str,
) -> None:
    body = draft(9, adapter=adapter, options=options, credential=own)
    rows = "SELECT * FROM reader_sources r LEFT JOIN reader_credentials c ON c.source_id = r.id"
    with readers.app() as client, closing(connect(readers.database)) as held:
        held.execute("SELECT count(*) FROM site").fetchone()
        security = readers.signed_in(client)
        if operation == "create":
            response = client.post(READERS, headers=security, json={**body, "credential": wrong})
            assert response.status_code == 422, "A mismatched credential was accepted on create"
            assert query(readers.database, rows) == []
        else:
            created = client.post(READERS, headers=security, json=body)
            assert created.status_code == 201, created.text
            before = [tuple(row) for row in query(readers.database, rows)]
            response = client.patch(
                f"{READERS}/{created.json()['id']}", headers={**security, "If-Match": '"reader-1"'},
                json={"credential": wrong},
            )
            assert response.status_code == 422, "A mismatched credential was accepted on edit"
            assert [tuple(row) for row in query(readers.database, rows)] == before
        contents = files(readers.database)
        assert b"reader_sources" in contents
        assert_private("database and write-ahead log", contents)
        assert b"SYNTH-MISPLACED-56" not in contents or adapter in ("snmp-switch", "snmp-sentry")


@pytest.mark.parametrize("fault", ["wrong-key", "missing-key", "altered"])
@pytest.mark.parametrize("recovery_step", ["right-key", "re-entry"])
def test_unavailable_credential_sends_nothing(
    readers: ReaderCase, v3_server: Callable[..., Server], fault: str, recovery_step: str,
) -> None:
    server, ups = v3_server(), readers.nut()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, server.port)
        enable(client, security, source["id"], 1, table.IDENTITY)
        other = create(client, security, ups)
        enable(client, security, other["id"], 1)
    original = secret(readers, source["id"])
    if fault == "wrong-key":
        put_key(readers, OTHER_KEY)
    elif fault == "missing-key":
        readers.key_file.unlink()
    else:
        alter(readers, source["id"])
    sent = server.received
    assert sent > 0
    with readers.app() as client:
        security = readers.signed_in(client)
        poll(readers)
        assert failure(readers, source["id"]) == "credential_unavailable"
        assert failure(readers, other["id"]) is None
        listed = view(client, source["id"])
        assert (listed["enabled"], listed["credential_set"], listed["credential_available"]) == (True, True, False)
        path = f"{READERS}/{source['id']}"
        assert client.post(path + "/disable", headers=security).status_code == 200
        for action in ("discover", "enable"):
            response = client.post(f"{path}/{action}", headers={**security, "If-Match": '"reader-1"'})
            assert (response.status_code, response.json()) == (409, {"detail": "credential_unavailable"}), action
        assert server.received == sent, "The hub contacted the switch without a usable credential"

    revision = 1
    if recovery_step == "right-key":
        put_key(readers)
        write(readers.database, "UPDATE reader_credentials SET secret_json = ? WHERE source_id = ?", original, source["id"])
    elif fault == "missing-key":
        put_key(readers, OTHER_KEY)
    with readers.app() as client:
        security = readers.signed_in(client)
        if recovery_step == "re-entry":
            change(client, security, source["id"], 1, credential=CREDENTIAL)
            revision = 2
        response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert (response.status_code, response.json()["identities"]) == (200, [table.IDENTITY])
        enable(client, security, source["id"], revision, None)
        poll(readers)
        assert failure(readers, source["id"]) is None
        assert view(client, source["id"])["credential_available"] is True


@pytest.mark.parametrize("damage", ["altered", "not-json", "not-utf8", "wrong-version"])
def test_one_unreadable_row_leaves_the_sources_list(readers: ReaderCase, damage: str) -> None:
    with readers.app() as client:
        security = readers.signed_in(client)
        good = add(client, security, 9)["id"]
        ids = {"v3": add(client, security, 9, options={"engine_id": OTHER_ENGINE})["id"]}
        for adapter, options, own in (
            ("snmp-switch", {}, COMMUNITY_PAIR), ("bmc", {"protocol": "ipmi"}, BMC_PAIR),
        ):
            ids[adapter] = add(client, security, 9, adapter=adapter, options=options, credential=own)["id"]
        update = "UPDATE reader_credentials SET secret_json = {} WHERE source_id = ?"
        write(readers.database, update.format("'unreadable'"), ids["snmp-switch"])
        broken = "'unreadable'" if damage == "not-json" else """'{"ipmi":{"username":1}}'"""
        write(readers.database, update.format(broken), ids["bmc"])
        if damage == "altered":
            alter(readers, ids["v3"])
        elif damage == "wrong-version":
            write(readers.database, update.format("json_set(secret_json, '$.version', 2)"), ids["v3"])
        else:
            write(readers.database, update.format({
                "not-json": "'unreadable'", "not-utf8": "CAST(x'ff' AS TEXT)",
            }[damage]), ids["v3"])
        response = client.get(READERS)
        assert response.status_code == 200, "One unreadable credential hid the Sources list"
        available = {source["id"]: source["credential_available"] for source in response.json()["sources"]}
        assert available == {good: True, ids["v3"]: False, ids["snmp-switch"]: None, ids["bmc"]: None}


@pytest.mark.parametrize("state", ["unbound", "disabled", "restore-inhibited"])
def test_availability_needs_no_binding_or_traffic(
    readers: ReaderCase, v3_server: Callable[..., Server], state: str,
) -> None:
    server = v3_server()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, server.port)
        if state != "unbound":
            enable(client, security, source["id"], 1, table.IDENTITY)
            assert client.post(f"{READERS}/{source['id']}/disable", headers=security).status_code == 200
        if state == "restore-inhibited":
            write(readers.database, "UPDATE source_bindings SET restore_inhibited = 1")
        sent = server.received
        assert view(client, source["id"])["credential_available"] is True
        alter(readers, source["id"])
        assert view(client, source["id"])["credential_available"] is False
        change(client, security, source["id"], 1, credential=CREDENTIAL)
        listed = view(client, source["id"])
        assert (listed["credential_available"], listed["enabled"]) == (True, False)
        assert listed["restore_inhibited"] is (state == "restore-inhibited")
        change(client, security, source["id"], 2, credential=None)
        listed = view(client, source["id"])
        assert (listed["credential_set"], listed["credential_available"]) == (False, False)
        response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert (response.status_code, response.json()) == (409, {"detail": "credential_missing"})
        assert server.received == sent


def test_saving_needs_the_key(readers: ReaderCase) -> None:
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, 9)
    before = secret(readers, source["id"])
    readers.key_file.unlink()
    with readers.app() as client:
        security = readers.signed_in(client)
        refused = client.post(READERS, headers=security, json=draft(9, options={"engine_id": OTHER_ENGINE}))
        edited = client.patch(
            f"{READERS}/{source['id']}", headers={**security, "If-Match": '"reader-1"'}, json={"credential": CREDENTIAL},
        )
        for response in (refused, edited):
            assert (response.status_code, response.json()) == (409, {"detail": "key_unavailable"})
        assert len(query(readers.database, "SELECT id FROM reader_sources")) == 1
        assert secret(readers, source["id"]) == before
        assert change(client, security, source["id"], 1, interval_seconds=45)["revision"] == 2


def test_each_save_draws_a_new_nonce(readers: ReaderCase, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    drawn: list[bytes] = []

    def draw(size: int) -> bytes:
        assert size == 12
        drawn.append(len(drawn).to_bytes(size))
        return drawn[-1]

    monkeypatch.setattr(vault, "token_bytes", draw)
    nonces = []
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, 9)
        nonces.append(json.loads(secret(readers, source["id"]))["nonce"])
        change(client, security, source["id"], 1, credential=CREDENTIAL)
        nonces.append(json.loads(secret(readers, source["id"]))["nonce"])
    restored = restore(readers, tmp_path)
    with restored.app() as client:
        security = restored.signed_in(client)
        change(client, security, source["id"], 2, credential=CREDENTIAL)
        nonces.append(json.loads(secret(restored, source["id"]))["nonce"])
    assert nonces == [nonce.hex() for nonce in drawn], "A save reused a nonce"
    assert len(set(nonces)) == 3


def loaded(directory: Path, site: str = SITE_ID) -> Vault:
    path = directory / "vault-key"
    if not path.exists():
        path.write_text(KEY)
        path.chmod(0o600)
    keys = Vault(path)
    assert keys.load(site) is None
    return keys


@pytest.mark.parametrize("moved", ["source", "site", "engine"])
def test_credential_opens_only_where_it_was_saved(tmp_path: Path, moved: str) -> None:
    keys = loaded(tmp_path)
    stored = keys.seal("rs-1", ENGINE, SnmpV3Credential.model_validate(CREDENTIAL)).encode()
    user = keys.open("rs-1", ENGINE, stored)
    assert user is not None and user.name == USERNAME.encode()
    assert (user.engine_id, user.auth, user.priv) == (
        bytes.fromhex(ENGINE), sim.stretch(AUTHENTICATION, bytes.fromhex(ENGINE)),
        sim.stretch(PRIVACY, bytes.fromhex(ENGINE))[:16],
    )
    if moved == "site":
        keys = loaded(tmp_path, "another-site")
    result = keys.open(
        "rs-2" if moved == "source" else "rs-1", OTHER_ENGINE if moved == "engine" else ENGINE, stored,
    )
    assert result is None, f"The credential opened for another {moved}"
    assert Vault(tmp_path / "absent").open("rs-1", ENGINE, stored) is None


@pytest.mark.parametrize("case", [
    "mode-0400", "mode-0600", "no-newline", "missing", "group-readable", "other-readable", "wrong-owner", "short",
    "not-hex", "capitals", "two-newlines", "oversized", "link", "pipe", "directory", "unsearchable", "stat-error", "read-error",
])
def test_key_file_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    path = tmp_path / "key"
    contents = {
        "no-newline": KEY, "short": KEY[2:] + "\n", "not-hex": "z" * 64, "capitals": KEY.upper(),
        "two-newlines": KEY + "\n\n", "oversized": KEY + "\n" * 100_000,
    }
    if case == "link":
        (tmp_path / "real").write_text(KEY)
        (tmp_path / "real").chmod(0o400)
        path.symlink_to(tmp_path / "real")
    elif case == "pipe":
        os.mkfifo(path, 0o400)
    elif case == "directory":
        path.mkdir(mode=0o700)
    elif case == "unsearchable":
        path = tmp_path / "file" / "key"
        path.parent.write_text("")
    elif case != "missing":
        path.write_text(contents.get(case, KEY + "\n"))
        path.chmod({"mode-0600": 0o600, "group-readable": 0o440, "other-readable": 0o404}.get(case, 0o400))
    if case == "wrong-owner":
        owner = os.geteuid()
        monkeypatch.setattr("hub.readers.vault.os.geteuid", lambda: owner + 1)

    def refuse(*_arguments: object) -> None:
        raise OSError("synthetic key file error")

    if case in ("stat-error", "read-error"):
        monkeypatch.setattr(f"hub.readers.vault.os.{'fstat' if case == 'stat-error' else 'read'}", refuse)
    result = vault.read_key(path)
    monkeypatch.undo()
    expected = {
        "mode-0400": bytes.fromhex(KEY), "mode-0600": bytes.fromhex(KEY), "no-newline": bytes.fromhex(KEY),
        "missing": "missing", "group-readable": "unsafe", "other-readable": "unsafe", "wrong-owner": "unsafe",
        "pipe": "unsafe", "directory": "unsafe", "link": "unreadable", "unsearchable": "unreadable",
        "stat-error": "unreadable", "read-error": "unreadable",
    }.get(case, "malformed")
    assert result == expected


@pytest.mark.parametrize("fault", ["valid", "pipe", "link", "oversized", "missing", "group-readable"])
def test_key_fault_stays_with_v3(
    readers: ReaderCase, v3_server: Callable[..., Server], snmp_server: Callable[..., Simulator], fault: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    server, ups, pdu = v3_server(), readers.nut(), snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, server.port)
        enable(client, security, source["id"], 1, table.IDENTITY)
        others = [create(client, security, ups), add_pdu(client, security, pdu)]
        for other, identity in zip(others, (ups.serial, PDU_SERIAL), strict=True):
            enable(client, security, other["id"], 1, identity)
    path = readers.key_file
    if fault == "group-readable":
        path.chmod(0o440)
    elif fault == "oversized":
        put_key(readers, KEY + "\n" * 100_000)
    elif fault == "link":
        path.rename(path.with_name("real"))
        path.symlink_to(path.with_name("real"))
    elif fault != "valid":
        path.unlink()
        if fault == "pipe":
            os.mkfifo(path, 0o400)
    caplog.clear()
    with readers.app() as client:
        security = readers.signed_in(client)
        assert client.get("/readyz").json() == {"status": "ready"}
        poll(readers)
        assert [failure(readers, other["id"]) for other in others] == [None, None], "A key fault stopped another reader"
        assert failure(readers, source["id"]) == (None if fault == "valid" else "credential_unavailable")
        power = client.get("/api/v1/power").json()
        fresh = [item["observation"]["quality"] for item in (*power["ups"], *power["pdus"])]
        assert fresh == ["fresh", "fresh"]
    reasons = [record.getMessage() for record in caplog.records if record.name == "hub.app"]
    reason = {
        "valid": None, "pipe": "unsafe", "link": "unreadable", "oversized": "malformed", "missing": "missing",
        "group-readable": "unsafe",
    }[fault]
    assert reasons == ([] if reason is None else [f"SNMPv3 key file {path} is {reason}"])


@pytest.mark.parametrize(("fault", "logged"), [("missing", 0), ("malformed", 1)])
def test_key_fault_without_v3_sources(
    readers: ReaderCase, caplog: pytest.LogCaptureFixture, fault: str, logged: int,
) -> None:
    if fault == "missing":
        readers.key_file.unlink()
    else:
        put_key(readers, "short")
    readers.app()
    assert not [record for record in caplog.records if record.name == "hub.app"]
    with readers.app() as client:
        assert client.get("/readyz").status_code == 200
    assert len([record for record in caplog.records if record.name == "hub.app"]) == logged


def test_engine_record_outlives_the_source(
    readers: ReaderCase, v3_server: Callable[..., Server], engines: dict[bytes, usm.EngineTime],
) -> None:
    server = v3_server(boots=7)
    engine = bytes.fromhex(ENGINE)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, server.port)
        path = f"{READERS}/{source['id']}"
        enable(client, security, source["id"], 1, table.IDENTITY)
        server.agent.boots = 3
        change(client, security, source["id"], 1, interval_seconds=45)
        response = client.post(path + "/discover", headers=security)
        assert (response.status_code, response.json()) == (502, {"detail": "engine_time"}), "after an edit"
        server.agent.boots = 7
        enable(client, security, source["id"], 2, None)
        assert client.post(path + "/disable", headers=security).status_code == 200
        server.agent.boots = 3
        assert client.post(path + "/discover", headers=security).json() == {"detail": "engine_time"}, "after disable"
        assert client.delete(path, headers=security).status_code == 204
        source = add(client, security, server.port, asset_id=source["asset_id"])
        response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert response.json() == {"detail": "engine_time"}, "after a delete and re-add"
        assert engines[engine].boots == 7
        server.agent.boots = 7
        enable(client, security, source["id"], 1, table.IDENTITY)
        server.agent.boots = 3
        poll(readers)
        assert failure(readers, source["id"]) == "engine_time"

    engines.clear()
    with readers.app():
        poll(readers)
    assert failure(readers, source["id"]) is None
    assert engines[engine].boots == 3


def restore(readers: ReaderCase, tmp_path: Path) -> ReaderCase:
    backups, target = tmp_path / "backups", tmp_path / "restored" / "site"
    backups.mkdir(mode=0o700)
    target.mkdir(parents=True, mode=0o700)
    artifact = recovery.backup(readers.database, backups, SITE_ID, f"live:{SITE_ID}")
    recovery.restore(
        target / "inventory.db", artifact, SITE_ID, f"live:{SITE_ID}", "synthetic operator", readers.clock(),
    )
    if readers.key_file.exists():
        shutil.copytree(readers.key_file.parent, target.parent / "snmpv3")
    return ReaderCase(target / "inventory.db", readers.site, readers.clock, readers.editor, readers.nut)


def test_restore_pauses_only_v3(
    readers: ReaderCase, v3_server: Callable[..., Server], snmp_server: Callable[..., Simulator], tmp_path: Path,
) -> None:
    server, disabled = v3_server(), v3_server(OTHER_ENGINE, identity=OTHER_IDENTITY)
    ups, pdu = readers.nut(), snmp_server(load_walk(FIXTURES / "sentry4.walk"))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, server.port)
        idle = add(client, security, disabled.port, options={"engine_id": OTHER_ENGINE})
        others = [create(client, security, ups), add_pdu(client, security, pdu)]
        for item, identity in (
            (source, table.IDENTITY), (idle, OTHER_IDENTITY), (others[0], ups.serial), (others[1], PDU_SERIAL),
        ):
            enable(client, security, item["id"], 1, identity)
        assert client.post(f"{READERS}/{idle['id']}/disable", headers=security).status_code == 200
    assert sorted(readers.scheduled()) == sorted(item["id"] for item in (source, *others))
    restored = restore(readers, tmp_path)
    inhibited = "SELECT id FROM source_bindings WHERE restore_inhibited ORDER BY id"
    assert [row[0] for row in query(restored.database, inhibited)] == sorted((source["id"], idle["id"])), (
        "Restore did not pause exactly the SNMPv3 sources"
    )
    assert [row[0] for row in query(readers.database, inhibited)] == []
    assert sorted(restored.scheduled()) == sorted(item["id"] for item in others)
    sent = server.received, disabled.received
    with restored.app() as client:
        security = restored.signed_in(client)
        poll(restored)
        assert (server.received, disabled.received) == sent
        assert [failure(restored, other["id"]) for other in others] == [None, None]
        listed = view(client, source["id"])
        assert (listed["enabled"], listed["restore_inhibited"], listed["credential_available"]) == (False, True, True)
        change(client, security, source["id"], 1, interval_seconds=45)
        assert view(client, source["id"])["restore_inhibited"] is True
        server.agent.walk[table.BRIDGE_ADDRESS] = bytes.fromhex(OTHER_IDENTITY.replace(":", ""))
        assert enable(client, security, source["id"], 2, None, expected=409)["detail"] == "identity_mismatch"
        assert view(client, source["id"])["restore_inhibited"] is True
        assert source["id"] not in restored.scheduled()
        server.agent.walk[table.BRIDGE_ADDRESS] = bytes.fromhex(table.IDENTITY.replace(":", ""))
        enable(client, security, source["id"], 2, None)
        listed = view(client, source["id"])
        assert (listed["enabled"], listed["restore_inhibited"]) == (True, False)
        poll(restored)
        assert failure(restored, source["id"]) is None
        assert view(client, idle["id"])["restore_inhibited"] is True


def test_v2c_to_v3_keeps_ports_and_links(
    readers: ReaderCase, v3_server: Callable[..., Server], snmp_server: Callable[..., Simulator],
) -> None:
    old, new = snmp_server(table.switch_walk()), v3_server()
    with readers.app() as client:
        security = readers.signed_in(client)
        body = draft(old.port, adapter="snmp-switch", options={}, credential={"community": old.community.decode()})
        source = client.post(READERS, headers=security, json=body).json()
        enable(client, security, source["id"], 1, table.IDENTITY)
        poll(readers)
        asset = source["asset_id"]

        def ports() -> dict[str, str]:
            switch, = [item for item in client.get(INVENTORY).json()["assets"] if item["id"] == asset]
            return {part["label"]: part["id"] for part in switch["components"]}

        def post(path: str, body: dict[str, Any]) -> str:
            response = client.post(INVENTORY + path, headers=write_headers(client, security), json=body)
            assert response.status_code == 201, response.text
            return str(response.json()["id"])

        def linked() -> dict[str, Any]:
            port: dict[str, Any]
            port, = client.get(f"/api/v1/nodes/{node}").json()["node"]["switches"][0]["ports"]
            return port

        before = ports()
        node = post("/assets", {"kind": "node", "name": "Synthetic node"})
        nic = post(f"/assets/{node}/components", {"kind": "interface", "label": "NIC"})
        link = post("/links", {
            "kind": "ethernet", "a": {"asset_id": asset, "component_id": before[table.PORT_A]},
            "b": {"asset_id": node, "component_id": nic}, "confirmed": True, "evidence_note": "Synthetic link",
        })
        assert linked()["speed"]["value"] == 10000
        parallel = add(client, security, new.port)
        assert enable(
            client, security, parallel["id"], 1, table.IDENTITY, expected=409,
        ) == {"detail": "identity_in_use"}, "One switch was enabled over both protocols"
        assert client.delete(f"{READERS}/{parallel['id']}", headers=security).status_code == 204
        assert client.delete(f"{READERS}/{source['id']}", headers=security).status_code == 204
        added = add(client, security, new.port, asset_id=asset)
        result = enable(client, security, added["id"], 1, table.IDENTITY)
        assert (result["created"], result["adopted"], result["missing"]) == (0, 0, 0)
        assert ports() == before and linked()["speed"]["value"] is None
        poll(readers)
        port = linked()
        assert (port["id"], port["link"]["id"], port["speed"]["value"]) == (before[table.PORT_A], link, 10000)
        assert port["vlans"]["value"] == [10]


def test_interrupted_key_change(
    readers: ReaderCase, v3_server: Callable[..., Server], tmp_path: Path,
) -> None:
    servers = v3_server(), v3_server(OTHER_ENGINE, identity=OTHER_IDENTITY)
    with readers.app() as client:
        security = readers.signed_in(client)
        first = add(client, security, servers[0].port)
        second = add(client, security, servers[1].port, options={"engine_id": OTHER_ENGINE})
        enable(client, security, first["id"], 1, table.IDENTITY)
        enable(client, security, second["id"], 1, OTHER_IDENTITY)
    put_key(readers, OTHER_KEY)
    with readers.app() as client:
        security = readers.signed_in(client)
        change(client, security, first["id"], 1, credential=CREDENTIAL)
        enable(client, security, first["id"], 2, None)
        poll(readers)
        assert [failure(readers, item["id"]) for item in (first, second)] == [None, "credential_unavailable"]
    restored = restore(readers, tmp_path)
    with restored.app() as client:
        security = restored.signed_in(client)
        assert [view(client, item["id"])["credential_available"] for item in (first, second)] == [True, False]
        enable(client, security, first["id"], 2, None)
        refused = enable(client, security, second["id"], 1, None, expected=409)
        assert refused == {"detail": "credential_unavailable"}
        poll(restored)
        assert failure(restored, first["id"]) is None


@pytest.mark.parametrize(("given", "stored"), [
    ("0x800000000473796E74683536", ENGINE), ("80:00:00:00:04:73:79:6e:74:68:35:36", ENGINE), ("8000000001", "8000000001"),
    ("ab" * 32, "ab" * 32), ("80000000", None), ("ab" * 33, None), ("800000000", None), ("80:0:00:00:01:02", None),
    ("80000000zz", None), ("", None), (8000000001, None),
])
def test_engine_id_forms(given: object, stored: str | None) -> None:
    try:
        result = SnmpV3Options.model_validate({"engine_id": given}).engine_id
    except ValueError:
        result = None
    assert result == stored


@pytest.mark.parametrize(("field", "value", "accepted"), [
    ("username", "a", True), ("username", "u" * 32, True), ("username", "", False), ("username", "u" * 33, False),
    ("username", "syn\tth", False), ("username", "synth\u00e9", False),
    *((name, value, accepted) for name in ("authentication_passphrase", "privacy_passphrase") for value, accepted in (
        ("p" * 8, True), ("p" * 64, True), ("p" * 7, False), ("p" * 65, False), (None, False),
    )),
])
def test_credential_bounds(field: str, value: str | None, accepted: bool) -> None:
    try:
        SnmpV3Credential.model_validate({**CREDENTIAL, field: value})
        valid = True
    except ValueError:
        valid = False
    assert valid is accepted


def test_engine_change_needs_the_credential(readers: ReaderCase) -> None:
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add(client, security, 9, options={"engine_id": "0x" + ENGINE.upper()})
        assert view(client, source["id"])["options"] == {"engine_id": ENGINE}
        other = add(client, security, 9, options={"engine_id": OTHER_ENGINE})
        before = secret(readers, source["id"])

        def patch(status: int, **body: Any) -> str | None:
            response = client.patch(
                f"{READERS}/{source['id']}", headers={**security, "If-Match": '"reader-1"'}, json=body,
            )
            assert response.status_code == status, response.text
            detail: str | None = response.json().get("detail")
            return detail

        moved = {"engine_id": "8000000001"}
        for sent in ({}, {"credential": None}):
            assert patch(422, options=moved, **sent) == "credential_required", f"An engine change was saved with {sent}"
            kept = view(client, source["id"])
            assert (kept["revision"], kept["options"]) == (1, {"engine_id": ENGINE})
            assert secret(readers, source["id"]) == before
        assert patch(409, options={"engine_id": OTHER_ENGINE}, credential=CREDENTIAL) == "engine_in_use"
        assert patch(422, options={}) is not None
        assert patch(422, adapter="snmp-switch") is not None
        duplicate = client.post(READERS, headers=security, json=draft(9))
        assert (duplicate.status_code, duplicate.json()) == (409, {"detail": "engine_in_use"})
        assert secret(readers, source["id"]) == before
        assert view(client, source["id"])["options"] == {"engine_id": ENGINE}
        patch(200, options=moved, credential=CREDENTIAL)
        assert view(client, source["id"])["credential_available"] is True
        assert view(client, other["id"])["credential_available"] is True
        change(client, security, source["id"], 2, options={"engine_id": "80:00:00:00:01"}, interval_seconds=45)
        change(client, security, source["id"], 3, options={"engine_id": "0x8000000001"}, credential=None)
        cleared = view(client, source["id"])
        assert (cleared["credential_set"], cleared["credential_available"], cleared["options"]) == (False, False, moved)
        assert query(readers.database, "SELECT 1 FROM reader_credentials WHERE source_id = ?", source["id"]) == []
        assert view(client, other["id"])["credential_available"] is True


def test_store_refuses_a_v3_credential_outside_the_vault(readers: ReaderCase) -> None:
    with readers.app() as client:
        source = add(client, readers.signed_in(client), 9)
    before = secret(readers, source["id"])
    with closing(connect(readers.database)) as conn:
        site: sqlite3.Row = conn.execute("SELECT * FROM site").fetchone()
        context = store.Context(
            conn, host_actor("synthetic"), readers.clock(), site, frozenset(), lambda _address: True, readers.keys(),
        )
        for options, credential in (
            (sentry.SentryOptions(), SnmpV3Credential.model_validate(CREDENTIAL)),
            (SnmpV3Options(engine_id=ENGINE), store.Credential(community="SYNTH-MISPLACED-56")),
        ):
            with pytest.raises(ValueError, match="does not match the reader options"):
                store.write_credential(context, source["id"], options, credential)
    assert secret(readers, source["id"]) == before
