import asyncio
import json
import os
import select
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic

import pytest

from hub import backup as recovery
from hub import cli as cli_module
from hub.audit.write import host_actor
from hub.auth.http import SESSION_COOKIE
from hub.auth.store import reenable_login, review_recovery, token_digest
from hub.db import connect, transaction
from hub.demo import fixture_initialize, fixture_open
from hub.inventory.seed import import_seed
from hub.models import utc_now
from hub.readers.fixture import FIXTURES, Reply, Source, demo_seed, packaged_transport
from hub.readers.refresh import Refresh
from hub.tests.compat import materialize, provenance, provision_v2
from hub.tests.readers import (
    SITE_ID,
    ReaderCase,
    Simulators,
    change,
    create,
    enable,
    query,
    reader_site,
)
from hub.tests.sentry import add_pdu, community_echo_walk, poll
from hub.tests.sim.snmp import COMMUNITY, Simulator, load_walk
from hub.tests.sim.snmp import FIXTURES as SNMP_FIXTURES
from hub.tests.support import (
    INVENTORY,
    Account,
    TestClock,
    cli,
    cli_argv,
    fixture_client,
    login,
    provision,
    seeded,
    write_headers,
)

PROFILE = "demo:dual"
RECIPIENT = "age1" + "q" * 58


@pytest.fixture
def staged_files(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unit cases inspect the exact SQLite payload handed to age. The staged-image
    # suite exercises the real binary with freshly generated keys.
    def copy_payload(source: Path, destination: Path, *_options: str) -> None:
        with source.open("rb") as original, destination.open("xb") as output:
            shutil.copyfileobj(original, output)

    monkeypatch.setattr(recovery, "age", copy_payload)
    if sys.platform != "linux":
        monkeypatch.setattr(recovery, "directory_mount", lambda _fd: recovery.Mount("/", "local-test", "test"))


def directory(parent: Path, name: str) -> Path:
    child = parent / name
    child.mkdir(mode=0o700)
    return child


def snapshot_rows(database: Path) -> dict[str, list[tuple[object, ...]]]:
    with closing(connect(database)) as conn:
        return {
            "site": [tuple(row) for row in conn.execute("SELECT id, revision FROM site")],
            "links": [tuple(row) for row in conn.execute("SELECT * FROM links ORDER BY id")],
            "observations": [tuple(row) for row in conn.execute(
                "SELECT * FROM observations ORDER BY source_id, generation",
            )],
        }


def check_locked(database: Path, username: str) -> str:
    with closing(connect(database)) as conn:
        account = conn.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
        assert (account["enabled"], account["credential_hash"], account["recovery_pending"]) == (0, None, 1)
        assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
        assert conn.execute("SELECT min(restore_inhibited) FROM source_bindings").fetchone()[0] == 1
        recovery.integrity(conn)
        return str(account["id"])


def assert_removed(path: Path, canaries: tuple[str, ...]) -> None:
    raw = path.read_bytes()
    for canary in canaries:
        assert canary.encode() not in raw, "Credential canary remains in published SQLite bytes"


def test_online_scrub_and_restore(tmp_path: Path, staged_files: None, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(directory(tmp_path, "source"))
    volume = fixture_open(database, "dual")
    editor = provision(database, "editor")
    other = provision(database)
    clock = TestClock()

    async def collect() -> None:
        refresh = Refresh(database, volume, clock=clock)
        refresh.tick()
        await refresh.drain()

    asyncio.run(collect())
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        security = login(client, editor)
        old_cookie = client.cookies[SESSION_COOKIE]
        recorded = conn.execute("SELECT id, credential_hash FROM accounts WHERE username = ?", (editor.username,)).fetchone()
        account_id, credential_hash = recorded
        community = "SYNTH-BACKUP-SCRUB-COMMUNITY"
        conn.execute("""
            INSERT INTO reader_sources (
                id, asset_id, adapter, host, port, options_json, interval_seconds, timeout_seconds, freshness_seconds
            ) VALUES ('rs-000000000001', 'strip-a', 'snmp-sentry', '192.0.2.5', 161, '{}', 60, 5, 300)
        """)
        conn.execute("INSERT INTO reader_credentials VALUES ('rs-000000000001', ?)",
                     (json.dumps({"community": community}),))
        canaries = (editor.password, credential_hash, old_cookie, token_digest(old_cookie),
                    security["X-CSRF-Token"], community)
        assert len(snapshot_rows(database)["observations"]) == 5
        # Force at least two backup steps and put the committed credential in the main file.
        conn.execute("CREATE TABLE backup_padding (payload BLOB)")
        conn.execute("INSERT INTO backup_padding VALUES (zeroblob(1100000))")
        conn.execute("DROP TABLE backup_padding")
        assert conn.execute("PRAGMA page_count").fetchone()[0] > 128
        assert conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
        assert credential_hash.encode() in database.read_bytes()
        assert community.encode() in database.read_bytes()
        entered, written = Event(), Event()
        calls = 0

        def progress_clock() -> float:
            nonlocal calls
            calls += 1
            if calls == 2:
                entered.set()
                assert written.wait(20), "Inventory write did not complete between backup steps"
            return monotonic()

        monkeypatch.setattr(recovery, "monotonic", progress_clock)
        staging = directory(tmp_path, "staging")
        with ThreadPoolExecutor() as pool:
            job = pool.submit(recovery.backup, database, staging, RECIPIENT, volume.settings.site_id, PROFILE)
            try:
                assert entered.wait(20), "SQLite did not reach its online backup progress callback"
                assert client.get("/api/v1/nodes/compute").status_code == 200
                created = client.post(
                    INVENTORY + "/assets", json={"kind": "ups", "name": "During backup"},
                    headers=write_headers(client, security),
                )
                assert created.status_code == 201
            finally:
                written.set()
            artifact = job.result(timeout=30)

        assert_removed(artifact, canaries)
        assert len(list(staging.iterdir())) == 1
        assert snapshot_rows(artifact) == snapshot_rows(database)
        assert check_locked(artifact, editor.username) == account_id
        assert cli(database, "accounts", "disable", editor.username, "--operator", "operator").returncode == 0
        assert client.get("/api/v1/nodes/compute").status_code == 401

    target = directory(tmp_path, "restore") / database.name
    recovery.restore(target, artifact, tmp_path / "identity", volume.settings.site_id, PROFILE, "operator", utc_now())
    recovery.verify_closed_database(target)
    assert_removed(target, canaries)
    assert snapshot_rows(target) == snapshot_rows(artifact)
    assert check_locked(target, editor.username) == account_id
    check_locked(target, other.username)
    with closing(connect(target)) as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 2").fetchall()
        assert rows[0]["action"] == "restore"
        assert rows[1]["actor_id"] == account_id
        assert json.loads(rows[0]["after_json"]) == {
            "artifact_sha256": sha256(artifact.read_bytes()).hexdigest(), "prior_event_id": rows[1]["id"],
        }

    with fixture_client(target, clock=clock) as client:
        with closing(connect(target)) as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        response = client.get("/api/v1/nodes/compute", headers={"Cookie": f"{SESSION_COOKIE}={old_cookie}"})
        assert response.status_code == 401
        bootstrap = client.get("/auth/bootstrap")
        previous = client.post(
            "/auth/login", json={"username": editor.username, "password": editor.password},
            headers={"Origin": str(client.base_url).rstrip("/"), "X-CSRF-Token": bootstrap.json()["csrf_token"]},
        )
        assert previous.status_code == 401
        target_volume = fixture_open(target, "dual")
        account = review_recovery(target, editor.username, target_volume.verify)
        assert (account.id, account.role) == (account_id, "editor")
        new_password = reenable_login(target, account, "operator", clock(), target_volume.verify)
        revived = login(client, Account(editor.username, new_password))
        assert client.get("/api/v1/nodes/compute").json()["node"]["asset"]["id"] == "compute"
        response = client.get("/api/v1/audit", params={"actor_kind": "host", "actor_id": host_actor("operator").id})
        assert response.status_code == 200
        reenabled, restored = response.json()["events"]
        assert (reenabled["action"], reenabled["subject"]) == ("login.reenable", {"kind": "account", "id": account_id})
        assert reenabled["before"] == {"role": "editor", "enabled": False}
        assert reenabled["after"] == {"role": "editor", "enabled": True}
        assert restored["action"] == "restore" and restored["subject"] == {"kind": "site", "id": volume.settings.site_id}
        assert restored["after"] == json.loads(rows[0]["after_json"])
        updated = client.patch(
            INVENTORY + "/assets/fabric", json={"name": "After restore"}, headers=write_headers(client, revived),
        )
        assert updated.status_code == 200
    with closing(connect(target)) as conn:
        events = conn.execute("SELECT actor_id FROM audit_events WHERE action IN ('asset.create', 'asset.update')").fetchall()
        assert [row[0] for row in events] == [account_id, account_id]
        event = conn.execute("SELECT actor_kind, subject_id FROM audit_events WHERE action = 'login.reenable'").fetchone()
        assert tuple(event) == ("host", account_id)
        assert conn.execute("SELECT enabled FROM accounts WHERE username = ?", (other.username,)).fetchone()[0] == 0


def test_ordinary_credentials_cannot_unlock_recovery(tmp_path: Path, staged_files: None) -> None:
    database = seeded(directory(tmp_path, "source"))
    editor = provision(database, "editor")
    site_id = fixture_open(database, "dual").settings.site_id
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, site_id, PROFILE)
    manual = directory(tmp_path, "manual") / database.name
    shutil.copyfile(artifact, manual)
    restored = directory(tmp_path, "restored") / database.name
    recovery.restore(restored, artifact, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    for target in (manual, restored):
        with closing(connect(target)) as conn:
            count = conn.execute("SELECT count(*) FROM audit_events").fetchone()[0]
            for action in ("enable", "reset"):
                refusal = cli(target, "accounts", action, editor.username, "--operator", "operator", password=editor.password)
                assert refusal.returncode == 1, f"Ordinary {action} succeeded on a recovery-pending account"
                assert "login re-enable" in refusal.stderr
                check_locked(target, editor.username)
                assert conn.execute("SELECT count(*) FROM audit_events").fetchone()[0] == count


@pytest.mark.parametrize("entry", ["inventory.db", "inventory.db-wal", "inventory.db-shm", "inventory.db-journal", ".restore-x"])
def test_restore_refuses_each_occupant(
    tmp_path: Path, entry: str, staged_files: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    database = seeded(directory(tmp_path, "source"))
    site_id = fixture_open(database, "dual").settings.site_id
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, site_id, PROFILE)
    target = directory(tmp_path, "target") / database.name
    occupied = target.parent / entry
    if entry.startswith(".restore-"):
        occupied.mkdir()
        marker = occupied / "marker"
    else:
        marker = occupied
    if entry.endswith("-wal"):
        with closing(connect(database)) as conn:
            conn.execute("UPDATE site SET name = 'Uncheckpointed fixture'")
            shutil.copyfile(f"{database}-wal", marker)
    else:
        marker.write_bytes(b"Protected occupant")
    before = marker.read_bytes()

    arguments = ("restore", "--artifact", str(artifact), "--identity", str(tmp_path / "identity"), "--operator", "operator")
    monkeypatch.setattr(sys, "argv", cli_argv(target, *arguments)[2:])
    with pytest.raises(SystemExit) as refusal:
        cli_module.main()
    assert refusal.value.code == 1 and "occupied" in capsys.readouterr().err, "Restore CLI accepted an occupied target"
    assert target.exists() == (entry == target.name)
    assert marker.read_bytes() == before
    empty = directory(tmp_path, "empty") / database.name
    monkeypatch.setattr(sys, "argv", cli_argv(empty, *arguments)[2:])
    cli_module.main()
    assert empty.is_file()


def test_publication_guards_and_failed_restore(tmp_path: Path, staged_files: None, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(directory(tmp_path, "source"))
    site_id = fixture_open(database, "dual").settings.site_id
    output = tmp_path / "unsafe.age"
    assert database.read_bytes()[18:20] == b"\x02\x02"
    with pytest.raises(ValueError, match="DELETE-mode"):
        recovery.encrypt_snapshot(database, output, RECIPIENT)
    assert not output.exists()

    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, site_id, PROFILE)
    destination = directory(tmp_path, "destination")
    with pytest.raises(FileNotFoundError):
        recovery.publish_nfs(artifact, tmp_path / "missing-mount", "server:/export")
    assert artifact.is_file() and not (tmp_path / "missing-mount").exists()
    monkeypatch.setattr(recovery, "directory_mount", lambda _fd: recovery.Mount(str(destination), "ext4", "server:/export"))
    with pytest.raises(ValueError, match="expected NFS"):
        recovery.publish_nfs(artifact, destination, "server:/export")
    assert artifact.is_file() and not list(destination.iterdir())

    target = directory(tmp_path, "corrupt") / database.name
    bad_artifact = tmp_path / "corrupt.age"
    bad_artifact.write_bytes(b"invalid database")
    with pytest.raises(sqlite3.DatabaseError):
        recovery.restore(target, bad_artifact, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    assert [entry.name for entry in target.parent.iterdir()] == [".initialize.lock"]
    with pytest.raises(ValueError, match="site or profile"):
        recovery.restore(target, artifact, tmp_path / "identity", "different", PROFILE, "operator", utc_now())
    assert [entry.name for entry in target.parent.iterdir()] == [".initialize.lock"]

    def refuse_publication(_source: Path, _target: Path) -> None:
        with pytest.raises(sqlite3.OperationalError):
            fixture_open(target, "dual")
        assert not target.exists()
        raise OSError("Injected publication failure")

    monkeypatch.setattr(os, "link", refuse_publication)
    with pytest.raises(OSError, match="Injected publication failure"):
        recovery.restore(target, artifact, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    assert [entry.name for entry in target.parent.iterdir()] == [".initialize.lock"]


def test_restore_requires_the_shipped_schema(tmp_path: Path, staged_files: None) -> None:
    database = seeded(directory(tmp_path, "source"))
    provision(database, "editor")
    site_id = fixture_open(database, "dual").settings.site_id
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, site_id, PROFILE)
    control = directory(tmp_path, "control") / database.name
    recovery.restore(control, artifact, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    assert control.is_file()

    modified = tmp_path / "modified.age"
    shutil.copyfile(artifact, modified)
    with closing(connect(modified)) as conn:
        conn.execute("CREATE TRIGGER extra_account_trigger AFTER UPDATE ON accounts BEGIN SELECT 1; END")
        recovery.integrity(conn)
    recovery.verify_closed_database(modified)
    target = directory(tmp_path, "target") / database.name
    refused = None
    try:
        recovery.restore(target, modified, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    except ValueError as error:
        refused = str(error)
    assert not target.exists(), "Restore published a database with schema outside the shipped migrations"
    assert refused == "Snapshot schema does not match the shipped migrations"
    assert [entry.name for entry in target.parent.iterdir()] == [".initialize.lock"]


def test_restore_scrubs_v2_account_and_session(
    tmp_path: Path, staged_files: None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy = materialize("v2-session", tmp_path)
    username, password, cookie, csrf = provision_v2(legacy, "v2-session")
    assert cookie is not None and csrf is not None
    ciphertext = tmp_path / "legacy.age"
    with closing(connect(legacy)) as conn, closing(sqlite3.connect(ciphertext)) as artifact:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        credential, = conn.execute("SELECT password_hash FROM accounts").fetchone()
        conn.backup(artifact)
        assert artifact.execute("PRAGMA journal_mode = DELETE").fetchone()[0] == "delete"
        assert artifact.execute("PRAGMA user_version").fetchone()[0] == 2
    canaries = (password, credential, cookie, token_digest(cookie), csrf)
    for persisted in (credential, csrf, token_digest(cookie)):
        assert persisted.encode() in ciphertext.read_bytes(), "Legacy snapshot lacks a committed credential canary"
    target = directory(tmp_path, "target") / "inventory.db"
    monkeypatch.setattr(sys, "argv", cli_argv(
        target, "restore", "--artifact", str(ciphertext), "--identity", str(tmp_path / "identity"),
        "--operator", "operator",
    )[2:])
    cli_module.main()
    restored_id = check_locked(target, username)
    assert_removed(target, canaries)
    assert snapshot_rows(target)["observations"] == snapshot_rows(legacy)["observations"]
    clock = datetime.fromisoformat(provenance()["v2-session"]["clock"])
    with fixture_client(legacy, clock=lambda: clock) as client:
        old_session = client.get("/api/v1/nodes/compute", headers={"Cookie": f"{SESSION_COOKIE}={cookie}"})
        assert old_session.status_code == 200
        login(client, Account(username, password))
    with closing(connect(legacy)) as conn:
        assert conn.execute("SELECT id FROM accounts").fetchone()[0] == restored_id


def test_restored_readers_require_explicit_reconciliation(tmp_path: Path, staged_files: None) -> None:
    database = seeded(directory(tmp_path, "source"))
    original = fixture_open(database, "dual")
    source = next(item for item in original.settings.sources if item.id == "source-switch")
    clock = TestClock()
    future = TestClock()
    future.advance(86_400)

    async def record_future_clock() -> None:
        refresh = Refresh(database, original, clock=future)
        refresh.tick()
        await refresh.drain()

    asyncio.run(record_future_clock())
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, original.settings.site_id, PROFILE)
    mismatched_source = directory(tmp_path, "mismatched-source") / database.name
    fixture_initialize(mismatched_source, "dual")
    bindings = {item.id: (item.asset_id, item.object_id) for item in original.settings.sources}
    bindings[source.id] = (source.asset_id, "unknown-object")
    import_seed(
        mismatched_source, demo_seed("dual"), "fixture-operator", clock(), bindings=bindings, expected_profile=PROFILE,
    )
    observation_columns = (
        "source_id, generation, last_attempt_at, clock_high_water_at, collected_at, sample_at, sample_json, "
        "failure, identity_mismatch, time_uncertain, consecutive_failures"
    )
    with closing(connect(database)) as conn:
        observed = conn.execute(
            f"SELECT {observation_columns} FROM observations WHERE source_id = ?", (source.id,),
        ).fetchone()
        assert observed is not None and observed["generation"] == 1
    with closing(connect(mismatched_source)) as conn, transaction(conn, write=True):
        conn.execute(
            f"INSERT INTO observations ({observation_columns}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(observed),
        )
    mismatch_artifact = recovery.backup(
        mismatched_source, directory(tmp_path, "mismatched-staging"), RECIPIENT, original.settings.site_id, PROFILE,
    )
    official = FIXTURES / "settings" / "dual.json"
    calls: list[str] = []

    async def transport(checked: Source) -> Reply:
        calls.append(checked.id)
        return await packaged_transport(checked)

    def ticks(target: Path) -> None:
        async def collect() -> None:
            volume = fixture_open(target, "dual")
            narrowed = replace(volume, settings=volume.settings.model_copy(update={"sources": (source,)}))
            refresh = Refresh(target, narrowed, clock=clock, transport=transport)
            for _ in range(2):
                refresh.tick()
                await refresh.drain()
                clock.advance(source.interval_seconds)

        asyncio.run(collect())

    for condition in ("missing", "mismatched", "match"):
        target = directory(tmp_path, condition) / database.name
        selected_artifact = mismatch_artifact if condition == "mismatched" else artifact
        recovery.restore(
            target, selected_artifact, tmp_path / "identity", original.settings.site_id, PROFILE, "operator", utc_now(),
        )
        if condition == "mismatched":
            with closing(connect(target)) as conn:
                assert tuple(conn.execute(
                    "SELECT object_id, generation, restore_inhibited FROM source_bindings WHERE id = ?", (source.id,),
                ).fetchone()) == ("unknown-object", observed["generation"], 1)
                assert tuple(conn.execute(
                    f"SELECT {observation_columns} FROM observations WHERE source_id = ?", (source.id,),
                ).fetchone()) == tuple(observed)
        for _ in range(2):
            ticks(target)
            assert not calls
        selected = tmp_path / "missing.json" if condition == "missing" else official
        result = cli(target, "readers", "enable", "--settings", str(selected), "--operator", "operator", source.id)
        if condition != "match":
            assert result.returncode == 1 and source.id in result.stderr
            for _ in range(2):
                ticks(target)
                assert not calls, "An unreconciled restored binding dispatched a reader"
        else:
            assert result.returncode == 0 and source.id in result.stdout
            with closing(connect(target)) as conn:
                old = conn.execute(
                    "SELECT clock_high_water_at FROM observations WHERE source_id = ?", (source.id,),
                ).fetchone()[0]
            ticks(target)
            assert calls == [source.id, source.id]
            with closing(connect(target)) as conn:
                event = conn.execute("SELECT after_json FROM audit_events WHERE action = 'readers.enable'").fetchone()
                assert json.loads(event[0])["reenabled"] == [source.id]
                new = conn.execute(
                    "SELECT clock_high_water_at, sample_json, failure FROM observations WHERE source_id = ?",
                    (source.id,),
                ).fetchone()
                assert new["clock_high_water_at"] < old
                assert new["sample_json"] and new["failure"] is None


def test_nfs_publication_uses_verified_directory_handle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    destination = directory(tmp_path, "destination")
    detached = tmp_path / "detached"
    artifact = tmp_path / "fixture.db.age"
    artifact.write_bytes(b"encrypted fixture sentinel")

    def mount(fd: int) -> recovery.Mount:
        assert os.fstat(fd).st_ino == destination.stat().st_ino
        destination.rename(detached)
        destination.mkdir()
        return recovery.Mount(str(destination), "nfs4", "server:/export")

    monkeypatch.setattr(recovery, "directory_mount", mount)
    recovery.publish_nfs(artifact, destination, "server:/export")
    assert not list(destination.iterdir())
    assert [entry.name for entry in detached.iterdir()] == [artifact.name]
    assert (detached / artifact.name).read_bytes() == artifact.read_bytes()


@pytest.mark.parametrize("pause_at", ["after-decrypt", "before-publish"])
def test_interrupted_restore_leaves_volume_occupied(tmp_path: Path, staged_files: None, pause_at: str) -> None:
    database = seeded(directory(tmp_path, "source"))
    site_id = fixture_open(database, "dual").settings.site_id
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, site_id, PROFILE)
    target = directory(tmp_path, "target") / database.name

    def verify_startup_refuses() -> None:
        env = dict(os.environ, PORTSNPLUGS_DATABASE=str(target), PORTSNPLUGS_FIXTURE="dual",
                   PORTSNPLUGS_SETTINGS=str(FIXTURES / "settings" / "dual.json"),
                   PORTSNPLUGS_ORIGIN="http://portsnplugs.localhost:8080")
        env.pop("PORTSNPLUGS_DEMO", None)
        result = subprocess.run(
            [sys.executable, "-m", "uvicorn", "hub.app:create_app", "--factory", "--host", "127.0.0.1",
             "--port", "0", "--no-proxy-headers", "--workers", "1"],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode == 3 and "unable to open database file" in result.stderr
        assert not target.exists()

    child = subprocess.Popen(
        [sys.executable, "-c", """
import os
import shutil
import signal
import sys
from pathlib import Path

from hub import backup as recovery
from hub.models import utc_now

def pause():
    print('PAUSED', flush=True)
    signal.pause()

def decrypt(source, destination, *options):
    shutil.copyfile(source, destination)
    if sys.argv[4] == 'after-decrypt':
        pause()

def publish(source, destination):
    pause()

recovery.age = decrypt
recovery.directory_mount = lambda fd: recovery.Mount('/', 'local-test', 'test')
recovery.os.link = publish
recovery.restore(Path(sys.argv[1]), Path(sys.argv[2]), Path('identity'), sys.argv[3],
                 'demo:dual', 'operator', utc_now())
""", str(target), str(artifact), site_id, pause_at],
        stdout=subprocess.PIPE,
    )
    assert child.stdout is not None
    try:
        assert select.select([child.stdout], [], [], 30)[0], "Restore did not reach its staging barrier"
        assert child.stdout.readline() == b"PAUSED\n"
        verify_startup_refuses()
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)
        child.stdout.close()
    assert len(list(target.parent.glob(".restore-*"))) == 1
    with pytest.raises(ValueError, match="occupied"):
        recovery.restore(target, artifact, tmp_path / "identity", site_id, PROFILE, "operator", utc_now())
    verify_startup_refuses()


def test_restored_reader_sources_need_enable(tmp_path: Path, staged_files: None, nut_servers: Simulators) -> None:
    database, site = reader_site(directory(tmp_path, "source"))
    clock = TestClock()
    simulator = nut_servers()
    original = ReaderCase(database, site, clock, provision(database, "editor"), nut_servers)
    with original.app() as client:
        security = original.signed_in(client)
        source_id = create(client, security, simulator)["id"]
        enable(client, security, source_id, 1)

    async def ticks(case: ReaderCase, count: int) -> None:
        refresh = case.refresh()
        for _ in range(count):
            clock.advance(30)
            refresh.tick()
            await refresh.drain()

    asyncio.run(ticks(original, 1))
    assert simulator.peer_count() == 2
    profile = f"live:{SITE_ID}"
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, SITE_ID, profile)
    target = directory(tmp_path, "restored") / database.name
    recovery.restore(target, artifact, tmp_path / "synthetic-identity", SITE_ID, profile, "restore-operator", clock())
    restored = ReaderCase(target, site, clock, provision(target, "editor"), nut_servers)

    asyncio.run(ticks(restored, 3))
    assert simulator.peer_count() == 2, "a restored reader source read before an editor enabled it"
    assert restored.scheduled() == []
    assert restored.dispatch(source_id) is None
    with restored.app() as client:
        security = restored.signed_in(client)
        listed, = client.get("/api/v1/reader-sources").json()["sources"]
        assert (listed["enabled"], listed["restore_inhibited"]) == (False, True)
        enable(client, security, source_id, 1, identity=None)
    assert restored.scheduled() == [source_id]
    dispatch = restored.dispatch(source_id)
    assert dispatch is not None and dispatch.generation == 2
    asyncio.run(ticks(restored, 1))
    assert simulator.peer_count() == 4


def test_staged_backup_omits_outlet_id_containing_community(
    readers: ReaderCase, staged_files: None, snmp_server: Callable[..., Simulator], tmp_path: Path,
) -> None:
    sim = snmp_server(community_echo_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
    artifact = recovery.backup(
        readers.database, directory(tmp_path, "staging"), RECIPIENT, SITE_ID, f"live:{SITE_ID}",
    )
    rows = query(artifact, "SELECT device_key, label FROM components WHERE kind = 'outlet'")
    assert ("AA1", "AA1") in [tuple(row) for row in rows]
    assert COMMUNITY.encode("ascii") not in artifact.read_bytes(), "Staged backup contains the community"


def test_restore_requires_a_new_snmp_community(
    tmp_path: Path, staged_files: None, nut_servers: Simulators, snmp_server: Callable[..., Simulator],
) -> None:
    database, site = reader_site(directory(tmp_path, "source"))
    clock = TestClock()
    original = ReaderCase(database, site, clock, provision(database, "editor"), nut_servers)
    sim = snmp_server(load_walk(SNMP_FIXTURES / "sentry-both.walk"))
    with original.app() as client:
        security = original.signed_in(client)
        source = add_pdu(client, security, sim)
        enable(client, security, source["id"], 1, "SYNTH-DUAL-S4")
    poll(original)
    before = len(sim.requests)
    profile = f"live:{SITE_ID}"
    artifact = recovery.backup(database, directory(tmp_path, "staging"), RECIPIENT, SITE_ID, profile)
    target = directory(tmp_path, "restored") / database.name
    recovery.restore(target, artifact, tmp_path / "synthetic-identity", SITE_ID, profile, "restore-operator", clock())
    restored = ReaderCase(target, site, clock, provision(target, "editor"), nut_servers)
    assert_removed(artifact, (COMMUNITY,))
    assert_removed(target, (COMMUNITY,))
    poll(restored)
    assert len(sim.requests) == before
    assert restored.dispatch(source["id"]) is None
    with restored.app() as client:
        security = restored.signed_in(client)
        listed, = client.get("/api/v1/reader-sources").json()["sources"]
        assert (listed["restore_inhibited"], listed["credential_set"]) == (True, False)
        refused = enable(client, security, source["id"], 1, None, expected=409)
        assert refused == {"detail": "credential_missing"}
        assert len(sim.requests) == before
        change(client, security, source["id"], 1, credential={"community": COMMUNITY})
        enable(client, security, source["id"], 2, None)
    poll(restored)
    assert len(sim.requests) > before
    assert restored.scheduled() == [source["id"]]
