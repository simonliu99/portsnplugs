import fcntl
import json
import os
import re
import sqlite3
import stat
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from threading import Event
from time import monotonic

import pytest
from fastapi.testclient import TestClient

from hub import backup as recovery
from hub import cli as cli_module
from hub.auth import store
from hub.auth.http import SESSION_COOKIE
from hub.auth.store import reenable_login, review_recovery
from hub.db import (
    MIGRATIONS,
    SIDECARS,
    connect,
    data_volume_lock,
    migrate,
    migrate_site,
    open_directory,
    transaction,
)
from hub.demo import fixture_open
from hub.models import utc_now
from hub.tests.compat import materialize, provision_v2
from hub.tests.readers import SITE_ID, ReaderCase, enable, observation, query
from hub.tests.sentry import add_pdu, community_echo_walk, poll
from hub.tests.sim.snmp import COMMUNITY, Simulator
from hub.tests.support import (
    ORIGIN,
    Account,
    TestClock,
    cli,
    cli_argv,
    fixture_client,
    login,
    name_group,
    provision,
    seeded,
    shard_name,
)
from hub.tests.test_machine_access import PREFIX, bearer, client_for, run_credential

PROFILE = "demo:dual"
OPERATOR = "fixture-operator"


@pytest.fixture
def local_storage(monkeypatch: pytest.MonkeyPatch) -> None:
    # The operator commands run in Linux. The Compose case also checks real Linux mounts.
    if sys.platform != "linux":
        monkeypatch.setattr(recovery, "require_local_directory", lambda _descriptor: None)


pytestmark = pytest.mark.usefixtures("local_storage")


def directory(parent: Path, name: str) -> Path:
    child = parent / name
    child.mkdir(mode=0o700)
    return child


@pytest.fixture
def source(tmp_path: Path) -> tuple[Path, str, Path]:
    db = seeded(directory(tmp_path, "source"))
    return db, fixture_open(db, "dual").settings.site_id, directory(tmp_path, "backups")


def mark(database: Path, name: str) -> None:
    with closing(connect(database)) as conn:
        conn.execute("UPDATE site SET name = ?", (name,))


def rows(database: Path, query: str) -> list[tuple[object, ...]]:
    with closing(connect(database)) as conn:
        return [tuple(row) for row in conn.execute(query)]


def restore(db: Path, artifact: Path, site: str, *, replace: bool = False) -> None:
    recovery.restore(db, artifact, site, PROFILE, OPERATOR, utc_now(), replace=replace)


def snapshots(folder: Path) -> dict[str, bytes]:
    return {item.name: item.read_bytes() for item in folder.glob("portsnplugs-*.db")}


def test_plain_backup_copies_online(source: tuple[Path, str, Path]) -> None:
    db, site, folder = source
    editor = provision(db, "editor")
    provision(db)
    bindings = rows(db, "SELECT * FROM source_bindings ORDER BY id")
    assert bindings, "The source must include reader bindings"
    accounts = rows(db, "SELECT * FROM accounts ORDER BY id")
    assert len(accounts) == 2 and all(account[3] for account in accounts)
    with fixture_client(db) as client, closing(connect(db)) as conn:
        login(client, editor)
        sessions = rows(db, "SELECT * FROM sessions")
        assert len(sessions) == 1
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        marker = "Online SQLite marker"
        conn.execute("UPDATE site SET name = ?", (marker,))
        assert Path(f"{db}-wal").stat().st_size > 0 and marker.encode() not in db.read_bytes()
        published = recovery.backup(db, folder, site, PROFILE)
    assert stat.S_IMODE(published.stat().st_mode) == 0o600, "Backup file mode must be 0600"
    assert published.stat().st_uid == os.geteuid()
    recovery.verify_closed_database(published)
    assert list(folder.iterdir()) == [published]
    assert rows(published, "SELECT name FROM site") == [(marker,)], "Backup lost the committed WAL marker"
    assert rows(published, "SELECT * FROM accounts ORDER BY id") == accounts
    assert rows(published, "SELECT * FROM sessions") == sessions
    assert rows(published, "SELECT * FROM source_bindings ORDER BY id") == bindings


def test_plain_backup_allows_commit_during_copy(
    source: tuple[Path, str, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, site, folder = source
    with closing(connect(db)) as writer:
        assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        writer.execute("CREATE TABLE backup_padding (payload BLOB)")
        writer.execute("INSERT INTO backup_padding VALUES (zeroblob(1100000))")
        writer.execute("DROP TABLE backup_padding")
        assert writer.execute("PRAGMA page_count").fetchone()[0] > 128
        writer.execute("PRAGMA busy_timeout = 0")
        copying, release = Event(), Event()
        calls = 0

        def backup_clock() -> float:
            nonlocal calls
            calls += 1
            if calls == 2:  # The deadline read comes first, then SQLite's first progress callback.
                copying.set()
                assert release.wait(30), "The backup progress callback was never released"
            return monotonic()

        monkeypatch.setattr(recovery, "monotonic", backup_clock)
        marker = "Inventory committed during backup"
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(recovery.backup, db, folder, site, PROFILE)
            try:
                assert copying.wait(15), "SQLite did not reach the first backup progress callback"
                try:
                    writer.execute("UPDATE site SET name = ?", (marker,))
                except sqlite3.OperationalError as exc:
                    pytest.fail(f"Inventory write could not commit during the backup: {exc}")
                assert not writer.in_transaction and not pending.done()
            finally:
                release.set()
            published = pending.result(30)

    assert calls >= 3, "SQLite backup did not copy multiple batches"
    assert rows(published, "SELECT name FROM site") == [(marker,)], "Backup missed the during-copy commit"


def test_plain_backup_and_restore_preserve_reader_credential(
    readers: ReaderCase, snmp_server: Callable[..., Simulator], tmp_path: Path,
) -> None:
    simulator = snmp_server(community_echo_walk())
    with readers.app() as client:
        security = readers.signed_in(client)
        source = add_pdu(client, security, simulator)
        source_id: str = source["id"]
        enable(client, security, source_id, 1, "SYNTH-DUAL-S4")

    credential = """
        SELECT count(*) AS matching FROM reader_credentials
        WHERE source_id = ? AND json_extract(secret_json, '$.community') = ?
    """
    assert query(readers.database, credential, source_id, COMMUNITY)[0]["matching"] == 1, "Missing source credential"
    profile = f"live:{SITE_ID}"
    artifact = recovery.backup(readers.database, directory(tmp_path, "backups"), SITE_ID, profile)
    assert query(artifact, credential, source_id, COMMUNITY)[0]["matching"] == 1, "Backup lost the reader credential"
    outlets = rows(artifact, "SELECT device_key, label FROM components WHERE kind = 'outlet'")
    assert ("AA1", "AA1") in outlets
    assert not query(artifact, """
        SELECT 1 FROM components
        WHERE kind = 'outlet' AND (instr(device_key, ?) > 0 OR instr(label, ?) > 0)
    """, COMMUNITY, COMMUNITY), "The backup contains the reader credential in outlet identifiers"

    target = directory(tmp_path, "restored") / readers.database.name
    recovery.restore(target, artifact, SITE_ID, profile, OPERATOR, readers.clock())
    assert query(target, credential, source_id, COMMUNITY)[0]["matching"] == 1, "Restore lost the reader credential"
    restored = ReaderCase(target, readers.site, readers.clock, readers.editor, readers.nut)
    assert restored.scheduled() == [source_id]
    before = len(simulator.requests)
    poll(restored)
    assert len(simulator.requests) > before
    assert observation(target, source_id) is not None


def test_plain_backup_keeps_source_schema(source: tuple[Path, str, Path], tmp_path: Path) -> None:
    _, site, folder = source
    legacy = materialize("v4-observed", directory(tmp_path, "old"))
    query = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
    published = recovery.backup(legacy, folder, site, PROFILE)
    assert rows(published, "PRAGMA user_version") == [(4,)], "Backup changed the source schema version"
    with closing(sqlite3.connect(":memory:")) as shipped:
        migrate(shipped, 0, target=4)
        assert rows(published, query) == shipped.execute(query).fetchall() == rows(legacy, query)
    assert rows(published, "SELECT * FROM observations") == rows(legacy, "SELECT * FROM observations")


def test_backup_retains_last_n(source: tuple[Path, str, Path]) -> None:
    db, site, folder = source
    copies = [recovery.backup(db, folder, site, PROFILE) for _ in range(3)]
    oldest = copies[0]
    os.utime(oldest, ns=(1, 1))
    for copy in copies[1:]:
        os.utime(copy, ns=(2, 2))
    newest_by_name = max(copies[1:])
    unrelated = folder / "manual.db"
    unrelated.write_bytes(b"unrelated file")
    broad_mode = folder / ("portsnplugs-" + "a" * 32 + ".db")
    broad_mode.touch(mode=0o644)
    broad_mode.chmod(0o644)
    symlink = folder / ("portsnplugs-" + "b" * 32 + ".db")
    symlink.symlink_to(newest_by_name)
    subfolder = directory(folder, "portsnplugs-" + "c" * 32 + ".db")
    published = recovery.backup(db, folder, site, PROFILE, keep=2)
    assert set(folder.iterdir()) == {published, newest_by_name, unrelated, broad_mode, symlink, subfolder}, (
        "Rotation must keep the new file and the newest previous managed file"
    )
    assert unrelated.read_bytes() == b"unrelated file"
    for keep in (0, -1):
        with pytest.raises(ValueError, match="positive integer"):
            recovery.backup(db, folder, site, PROFILE, keep=keep)


@pytest.mark.parametrize("after_link", [False, True])
def test_backup_publication_failure_preserves_previous_copies(
    source: tuple[Path, str, Path], after_link: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    db, site, folder = source
    for _ in range(2):
        recovery.backup(db, folder, site, PROFILE)
    before = snapshots(folder)
    assert len(before) == 2

    def fail(_descriptor: int | Path) -> None:
        raise OSError("Injected sync failure")

    monkeypatch.setattr(recovery, "fsync_directory" if after_link else "fsync_file", fail)
    monkeypatch.setattr(sys, "argv", cli_argv(db, "backup", "--directory", str(folder), "--keep", "1")[2:])
    with pytest.raises(SystemExit) as refusal:
        cli_module.main()
    assert refusal.value.code == 1
    output = capsys.readouterr()
    assert output.out == ""
    diagnostic = "Backup was published but its durability is uncertain" if after_link else "Invalid input or unavailable volume"
    assert diagnostic in output.err
    after = snapshots(folder)
    assert before.items() <= after.items(), "A failed publication pruned a previous backup"
    assert len(after) == len(before) + int(after_link)
    assert {entry.name for entry in folder.iterdir()} == after.keys()


def test_backup_serializes_publish_and_prune(
    source: tuple[Path, str, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, site, folder = source
    original = recovery.backup(db, folder, site, PROFILE)
    sync = recovery.fsync_directory
    inspected: list[bool] = []

    with open_directory(folder) as observer:
        def check(descriptor: int) -> None:
            inspected.append(original.exists())
            with pytest.raises(BlockingIOError):
                fcntl.flock(observer, fcntl.LOCK_EX | fcntl.LOCK_NB)
            sync(descriptor)

        monkeypatch.setattr(recovery, "fsync_directory", check)
        result = recovery.backup(db, folder, site, PROFILE, keep=1)
        assert inspected == [True, False], "Both directory syncs must run, with pruning between them"
        assert list(folder.iterdir()) == [result]
        fcntl.flock(observer, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.usefixtures("full_password_cost")
def test_restore_plain_snapshot(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    db, site, folder = source
    legacy = materialize("v2-session", directory(tmp_path, "legacy"))
    username, password, _, _ = provision_v2(legacy, "v2-session")
    old = recovery.backup(legacy, folder, site, PROFILE)
    target = directory(tmp_path, "fresh") / db.name
    restore(target, old, site)
    assert rows(target, "PRAGMA user_version") == [(len(MIGRATIONS),)]
    assert rows(target, "SELECT * FROM observations") == rows(legacy, "SELECT * FROM observations")
    assert rows(target, "SELECT * FROM sessions") == []
    with fixture_client(target) as client:
        login(client, Account(username, password))

    editor = provision(db, "editor")
    disabled = provision(db)
    assert cli(db, "accounts", "disable", disabled.username, "--operator", OPERATOR).returncode == 0
    with fixture_client(db) as client:
        login(client, editor)
        cookie = client.cookies[SESSION_COOKIE]
        mark(db, "Restored SQLite marker")
        current = recovery.backup(db, folder, site, PROFILE)
    assert rows(current, "SELECT count(*) FROM sessions") == [(1,)]
    stopped = seeded(directory(tmp_path, "stopped"))
    mark(stopped, "Target marker before replacement")
    certificate = directory(stopped.parent, "tls") / "cert.pem"
    certificate.write_bytes(b"Target certificate")
    before = current.read_bytes()
    monkeypatch.setattr(sys, "argv", cli_argv(stopped, "restore", "--artifact", str(current),
                                            "--operator", OPERATOR, "--replace")[2:])
    cli_module.main()
    assert capsys.readouterr().err == ""
    assert current.read_bytes() == before and certificate.read_bytes() == b"Target certificate"
    assert rows(stopped, "SELECT name FROM site") == [("Restored SQLite marker",)]
    assert rows(stopped, "SELECT * FROM accounts ORDER BY id") == rows(current, "SELECT * FROM accounts ORDER BY id")
    assert rows(stopped, "SELECT * FROM source_bindings ORDER BY id") == rows(
        current, "SELECT * FROM source_bindings ORDER BY id",
    )
    assert rows(stopped, "SELECT count(*) FROM sessions") == [(0,)], "Restore must clear sessions"
    [(actor, payload)] = rows(stopped, "SELECT actor_label, after_json FROM audit_events WHERE action = 'restore'")
    assert actor == OPERATOR and sha256(before).hexdigest() in str(payload)
    with fixture_client(stopped) as client:
        assert client.get("/api/v1/nodes/compute", headers={"Cookie": f"{SESSION_COOKIE}={cookie}"}).status_code == 401
        login(client, editor)


@pytest.mark.parametrize("replace", [False, True])
def test_restore_revokes_machine_credentials(
    tmp_path: Path, replace: bool, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = seeded(directory(tmp_path, "original"))
    provision(original, "editor")
    backup_dir = directory(tmp_path, "backup")
    credential = run_credential(original, tmp_path, "issue", "client", "--operator", "operator")
    path = PREFIX + "/nodes"
    with client_for(original) as client:
        assert client.get(path, headers=bearer(credential)).status_code == 200
    artifact = recovery.backup(original, backup_dir, "demo-dual", "demo:dual")
    public_id = credential.partition(".")[0]
    result = cli(original, "machine-credentials", "revoke", public_id, "--operator", "operator")
    assert result.returncode == 0
    with client_for(original) as client:
        assert client.get(path, headers=bearer(credential)).status_code == 401
    target = original if replace else directory(tmp_path, "restored") / "inventory.db"
    if replace:
        assert recovery.restore_target(target, "demo-dual", "demo:dual", replace=True)
        listed = cli(target, "machine-credentials", "list")
        assert listed.returncode == 0
        assert [entry["id"] for entry in json.loads(listed.stdout)] == [public_id]
        assert not [suffix for suffix in SIDECARS if Path(f"{target}{suffix}").exists()], (
            "Offline machine credential list left SQLite sidecars"
        )
    monkeypatch.setattr(sys, "argv", cli_argv(
        target, "restore", "--artifact", str(artifact), "--operator", "operator",
        *(("--replace",) if replace else ()),
    )[2:])
    cli_module.main()
    with client_for(target) as client:
        assert client.get(path, headers=bearer(credential)).status_code == 401, "Restore revived the old token"
    reissued = run_credential(target, tmp_path, "issue", "client", "--operator", "operator")
    with client_for(target) as client:
        assert client.get(path, headers=bearer(reissued)).status_code == 200


def test_restore_requires_replace_for_existing_volume(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    db, site, folder = source
    artifact = recovery.backup(db, folder, site, PROFILE)
    target = seeded(directory(tmp_path, "target"))
    mark(target, "Target still in place")
    artifact_before, target_before = artifact.read_bytes(), target.read_bytes()
    assert artifact_before != target_before
    with pytest.raises(ValueError, match="--replace"):
        restore(target, artifact, site)
    monkeypatch.setattr(sys, "argv", cli_argv(target, "restore", "--artifact", str(artifact), "--operator", OPERATOR)[2:])
    with pytest.raises(SystemExit) as refusal:
        cli_module.main()
    assert refusal.value.code == 1 and "--replace" in capsys.readouterr().err
    assert target.read_bytes() == target_before and artifact.read_bytes() == artifact_before


@pytest.mark.parametrize("failure", ["corrupt", "artifact site", "profile", "target site", "schema", "version",
                                     "wal", "shm", "journal", "staging", "before publish"])
def test_restore_refuses_without_replacing(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    db, site, folder = source
    target = seeded(directory(tmp_path, "target"))
    mark(target, "Old target marker")
    artifact = recovery.backup(db, folder, site, PROFILE)
    context = closing(connect(target)) if failure in {"wal", "target site"} else closing(connect(artifact))
    with context as conn:
        if failure == "corrupt":
            artifact.write_bytes(b"invalid backup")
        elif failure == "artifact site":
            conn.execute("UPDATE site SET id = 'different'")
        elif failure == "profile":
            conn.execute("UPDATE site SET profile = 'demo:minimal'")
        elif failure == "target site":
            conn.execute("UPDATE site SET id = 'different'")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        elif failure == "schema":
            conn.execute("CREATE TABLE extra_object (x TEXT)")
        elif failure == "version":
            conn.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")
        elif failure == "wal":
            conn.execute("UPDATE site SET name = 'Committed WAL marker'")
            assert Path(f"{target}-wal").stat().st_size > 0
        elif failure in {"shm", "journal"}:
            Path(f"{target}-{failure}").write_bytes(b"protected sidecar")
        elif failure == "staging":
            (target.parent / ".restore-interrupted").mkdir()

        def fail(_staged: Path) -> None:
            raise OSError("Injected restore file sync failure")

        if failure == "before publish":
            monkeypatch.setattr(recovery, "fsync_file", fail)
        if failure == "target site":
            # Exercise the immutable site check with no sidecars present.
            conn.close()
        before = {p.name: p.read_bytes() if p.is_file() else None for p in target.parent.iterdir()}
        artifact_before = artifact.read_bytes()
        expected = {
            "corrupt": "DELETE-mode", "artifact site": "site or profile", "profile": "site or profile",
            "target site": "site or profile", "schema": "shipped migrations", "version": "Unsupported",
            "wal": "sidecars", "shm": "sidecars", "journal": "sidecars", "staging": "interrupted staging",
            "before publish": "Injected restore file sync failure",
        }
        with pytest.raises((ValueError, OSError), match=expected[failure]):
            restore(target, artifact, site, replace=True)
        assert before == {p.name: p.read_bytes() if p.is_file() else None for p in target.parent.iterdir()}
        assert artifact.read_bytes() == artifact_before


def test_restore_refuses_while_volume_in_use(source: tuple[Path, str, Path], tmp_path: Path) -> None:
    db, site, folder = source
    target = seeded(directory(tmp_path, "target"))
    mark(target, "Old target marker")
    artifact = recovery.backup(db, folder, site, PROFILE)
    before, listing = target.read_bytes(), set(target.parent.iterdir())
    assert not any(Path(f"{target}{suffix}").exists() for suffix in ("-wal", "-shm", "-journal"))
    with data_volume_lock(target.parent):
        with pytest.raises(ValueError, match="^Restore volume is in use$"):
            restore(target, artifact, site, replace=True)
        assert target.read_bytes() == before and set(target.parent.iterdir()) == listing
    restore(target, artifact, site, replace=True)


def test_restore_reports_sync_failure_after_replacement(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, site, folder = source
    target = seeded(directory(tmp_path, "target"))
    mark(db, "Selected backup marker")
    mark(target, "Earlier target marker")
    artifact = recovery.backup(db, folder, site, PROFILE)
    before = artifact.read_bytes()

    def fail(_descriptor: int) -> None:
        raise OSError("Injected directory sync failure")

    monkeypatch.setattr(recovery, "fsync_directory", fail)
    with pytest.raises(ValueError, match="Restore was published but its durability is uncertain"):
        restore(target, artifact, site, replace=True)
    assert rows(target, "SELECT name FROM site") == [("Selected backup marker",)]
    assert artifact.read_bytes() == before


def test_restore_refuses_during_backup(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, site, folder = source
    target = seeded(directory(tmp_path, "target"))
    mark(target, "Old target marker")
    artifact = recovery.backup(db, folder, site, PROFILE)
    before = target.read_bytes()
    reached, release = Event(), Event()

    def gated_connect(path: Path) -> sqlite3.Connection:
        if path == target:
            reached.set()
            assert release.wait(30), "Backup source connection was never released"
        return connect(path)

    monkeypatch.setattr(recovery, "connect", gated_connect)
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(recovery.backup, target, folder, site, PROFILE)
        try:
            assert reached.wait(15), "Backup did not acquire its source guard and reach the connection boundary"
            assert not any(Path(f"{target}{suffix}").exists() for suffix in ("-wal", "-shm", "-journal"))
            with pytest.raises(ValueError, match="^Restore volume is in use$"):
                restore(target, artifact, site, replace=True)
            assert target.read_bytes() == before
        finally:
            release.set()
        assert rows(pending.result(30), "SELECT name FROM site") == [("Old target marker",)]
    restore(target, artifact, site, replace=True)
    assert rows(target, "SELECT name FROM site") == rows(artifact, "SELECT name FROM site")


def test_restore_preserves_pending_recovery(source: tuple[Path, str, Path], tmp_path: Path) -> None:
    db, site, folder = source
    editor = provision(db, "editor")
    with closing(connect(db)) as conn:
        conn.execute(
            "UPDATE accounts SET enabled = 0, recovery_pending = 1, credential_hash = NULL WHERE username = ?",
            (editor.username,),
        )
    artifact = recovery.backup(db, folder, site, PROFILE)
    target = directory(tmp_path, "target") / db.name
    restore(target, artifact, site)
    for action in ("enable", "reset"):
        result = cli(target, "accounts", action, editor.username, "--operator", OPERATOR, password=editor.password)
        assert result.returncode == 1 and "login re-enable" in result.stderr
    assert rows(target, "SELECT enabled, recovery_pending, credential_hash FROM accounts") == [(0, 1, None)]
    verify = fixture_open(target, "dual").verify
    pending = review_recovery(target, editor.username, verify)
    assert pending.role == "editor"
    password = reenable_login(target, pending, OPERATOR, utc_now(), verify)
    with fixture_client(target) as client:
        login(client, Account(editor.username, password))
    assert rows(target, "SELECT action FROM audit_events WHERE action = 'login.reenable'") == [("login.reenable",)]


DEVICE = "__Host-pp-device"
HEX32 = re.compile(r"[0-9a-f]{32}")


def generation_of(database: Path) -> str | None:
    """Read the restore generation, recording None where the schema has no such table."""
    with closing(connect(database)) as conn:
        if conn.execute("SELECT 1 FROM sqlite_schema WHERE name = 'auth_restore_state'").fetchone() is None:
            return None
        row = conn.execute("SELECT generation FROM auth_restore_state").fetchone()
        return None if row is None else str(row[0])


def attempt_rows(database: Path) -> list[tuple[object, ...]]:
    return rows(database, "SELECT bucket, window_start, count FROM login_attempts ORDER BY bucket")


def v7_volume(tmp_path: Path) -> tuple[Path, Account]:
    """Back up a legacy volume migrated through schema 7 by the shipped migrations."""
    database = materialize("v2-session", directory(tmp_path, "v7"))
    username, password, _, _ = provision_v2(database, "v2-session")
    with closing(connect(database)) as conn, transaction(conn, write=True):
        migrate(conn, conn.execute("PRAGMA user_version").fetchone()[0], target=7)
    return database, Account(username, password)


def refusals(client: TestClient, database: Path, username: str) -> tuple[list[int], int]:
    statuses = []
    for _ in range(2):
        client.cookies.clear()
        csrf = client.get("/auth/bootstrap").json()["csrf_token"]
        statuses.append(client.post(
            "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
            json={"username": username, "password": "wrong-" + token_hex(8)},
        ).status_code)
    [(account_id,)] = rows(database, f"SELECT id FROM accounts WHERE username = '{username}'")
    throttled = rows(
        database,
        "SELECT count(*) FROM audit_events WHERE action = 'login.failed'"
        f" AND subject_id = '{account_id}' AND json_extract(after_json, '$.outcome') = 'throttled'",
    )
    return statuses, int(throttled[0][0])  # type: ignore[call-overload]


@pytest.mark.usefixtures("full_password_cost")
def test_v7_login_attempts_migrate_on_open_and_restore(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, site, folder = source
    clock = TestClock()
    legacy, account = v7_volume(tmp_path)
    second = int(clock().timestamp())
    [(account_id,)] = rows(legacy, f"SELECT id FROM accounts WHERE username = '{account.username}'")
    with closing(connect(legacy)) as conn:
        conn.execute("DELETE FROM login_attempts")
        conn.executemany(
            "INSERT INTO login_attempts VALUES (?, ?, ?)",
            [("global", second, 40), (account_id, second, 5), ("unknown", second, 2)],
        )
    artifact = recovery.backup(legacy, folder, site, PROFILE)
    original = artifact.read_bytes()
    surviving = sorted([(account_id, second, 5), ("unknown", second, 2)])
    marker = "5" * 32
    results: dict[str, dict[str, object]] = {}

    startup = directory(tmp_path, "startup") / "inventory.db"
    startup.write_bytes(original)
    with fixture_client(startup, clock=clock):
        pass
    first = generation_of(startup)
    observed: dict[str, object] = {
        "attempt_rows": attempt_rows(startup),
        "schema_version": rows(startup, "PRAGMA user_version")[0][0],
        "generation_is_hex32": first is not None and HEX32.fullmatch(first) is not None,
    }
    with fixture_client(startup, clock=clock) as client:
        observed["generation_kept_across_two_starts"] = first is not None and generation_of(startup) == first
        observed["legacy_spent_account_refusals"] = refusals(client, startup, account.username)
    results["startup"] = observed

    for mode in ("fresh", "replace"):
        staged: dict[str, str | None] = {}
        real = migrate_site

        def observe(conn: sqlite3.Connection, site_id: str, profile: str) -> None:
            real(conn, site_id, profile)
            present = conn.execute("SELECT 1 FROM sqlite_schema WHERE name = 'auth_restore_state'").fetchone()
            value = conn.execute("SELECT generation FROM auth_restore_state").fetchone() if present else None
            staged["generation"] = None if value is None else str(value[0])

        target = (
            directory(tmp_path, mode) / "inventory.db" if mode == "fresh" else seeded(directory(tmp_path, mode))
        )
        with monkeypatch.context() as patch:
            patch.setattr(recovery, "migrate_site", observe)
            patch.setattr(recovery, "token_hex", lambda _size: marker)
            restore(target, artifact, site, replace=mode == "replace")
        captured = staged.get("generation")
        print(mode, "staged", captured, "published", generation_of(target))
        observed = {
            "attempt_rows": attempt_rows(target),
            "schema_version": rows(target, "PRAGMA user_version")[0][0],
            "staged_generation_is_hex32": captured is not None and HEX32.fullmatch(captured) is not None,
            "published_generation_is_marker": generation_of(target) == marker,
            "marker_differs_from_staged": captured is not None and captured != marker,
            "artifact_bytes_unchanged": artifact.read_bytes() == original,
        }
        with fixture_client(target, clock=clock) as client:
            observed["legacy_spent_account_refusals"] = refusals(client, target, account.username)
        results[mode] = observed

    common = {"attempt_rows": surviving, "schema_version": 10, "legacy_spent_account_refusals": ([401, 401], 0)}
    restored = common | {
        "staged_generation_is_hex32": True, "published_generation_is_marker": True,
        "marker_differs_from_staged": True, "artifact_bytes_unchanged": True,
    }
    assert results == {
        "startup": common | {"generation_is_hex32": True, "generation_kept_across_two_starts": True},
        "fresh": restored,
        "replace": restored,
    }


@pytest.mark.parametrize("credential", ["same", "older"])
@pytest.mark.parametrize("mode", ["fresh", "replace"])
def test_restore_revokes_known_browser(
    source: tuple[Path, str, Path], tmp_path: Path, mode: str, credential: str,
) -> None:
    from hub.tests.test_auth import cookie_lane, sign_in

    db, site, folder = source
    clock = TestClock()
    editor = provision(db, "editor")
    observed: dict[str, object] = {}
    with fixture_client(db, clock=clock) as client:
        saved = sign_in(client, editor.username, editor.password).cookies.get(DEVICE)
        clock.advance(store.WINDOW_SECONDS)
        observed["source_cookie_lane"] = cookie_lane(client, db, clock(), editor, saved)
    [(account_id,)] = rows(db, f"SELECT id FROM accounts WHERE username = '{editor.username}'")
    second = int(clock().timestamp())
    buckets = sorted([(account_id, second, 2), (f"known:{account_id}", second, 6), ("unknown", second, 3)])
    with closing(connect(db)) as conn:
        conn.execute("DELETE FROM login_attempts")
        conn.executemany("INSERT INTO login_attempts VALUES (?, ?, ?)", buckets)
    artifact = recovery.backup(db, folder, site, PROFILE)
    archived = generation_of(artifact)
    accounts = rows(artifact, "SELECT * FROM accounts ORDER BY id")
    original = saved
    if credential == "older":
        # The saved cookie comes from a password set after the backup; the original cookie,
        # issued under the backed-up password, is kept to check after the reset and restores.
        newer = Account(editor.username, token_hex(24))
        store.change_account(db, editor.username, "reset", OPERATOR, clock(), password=newer.password)
        clock.advance(store.WINDOW_SECONDS)
        with fixture_client(db, clock=clock) as client:
            saved = sign_in(client, newer.username, newer.password).cookies.get(DEVICE)
            clock.advance(store.WINDOW_SECONDS)
            observed["original_cookie_after_reset_lane"] = cookie_lane(client, db, clock(), newer, original)

    if mode == "fresh":
        target, previous = directory(tmp_path, "target") / db.name, None
    else:
        target = seeded(directory(tmp_path, "target"))
        previous = generation_of(target)
    restore(target, artifact, site, replace=mode == "replace")
    first = generation_of(target)
    observed["restore1_differs_from_archive"] = first is not None and first != archived
    if mode == "replace":
        observed["restore1_differs_from_target"] = first is not None and first != previous
    observed["attempt_rows"] = attempt_rows(target)
    observed["accounts"] = rows(target, "SELECT * FROM accounts ORDER BY id")
    observed["sessions"] = rows(target, "SELECT * FROM sessions")
    clock.advance(store.WINDOW_SECONDS)
    with fixture_client(target, clock=clock) as client:
        observed["pre_restore_cookie_lane"] = cookie_lane(client, target, clock(), editor, saved)
        if credential == "older":
            clock.advance(store.WINDOW_SECONDS)
            observed["original_cookie_after_restore_lane"] = cookie_lane(client, target, clock(), editor, original)
        clock.advance(store.WINDOW_SECONDS)
        minted = sign_in(client, editor.username, editor.password).cookies.get(DEVICE)
    with fixture_client(target, clock=clock) as client:
        clock.advance(store.WINDOW_SECONDS)
        observed["post_restore_cookie_kept_after_reopen_lane"] = cookie_lane(client, target, clock(), editor, minted)

    before = generation_of(target)
    restore(target, artifact, site, replace=True)
    again = generation_of(target)
    print(mode, credential, "archived", archived, "previous", previous, "first", first, "second", again)
    observed["restore2_differs_from_archive"] = again is not None and again != archived
    observed["restore2_differs_from_previous_target"] = again is not None and again != before
    clock.advance(store.WINDOW_SECONDS)
    with fixture_client(target, clock=clock) as client:
        observed["pre_restore_cookie_lane_2"] = cookie_lane(client, target, clock(), editor, saved)
        if credential == "older":
            clock.advance(store.WINDOW_SECONDS)
            observed["original_cookie_after_restore_lane_2"] = cookie_lane(
                client, target, clock(), editor, original,
            )
        clock.advance(store.WINDOW_SECONDS)
        observed["post_restore_cookie_lane_2"] = cookie_lane(client, target, clock(), editor, minted)

    expected: dict[str, object] = {
        "source_cookie_lane": "known",
        "restore1_differs_from_archive": True,
        "attempt_rows": buckets,
        "accounts": accounts,
        "sessions": [],
        "pre_restore_cookie_lane": "ordinary",
        "post_restore_cookie_kept_after_reopen_lane": "known",
        "restore2_differs_from_archive": True,
        "restore2_differs_from_previous_target": True,
        "pre_restore_cookie_lane_2": "ordinary",
        "post_restore_cookie_lane_2": "ordinary",
    }
    if mode == "replace":
        expected["restore1_differs_from_target"] = True
    if credential == "older":
        expected["original_cookie_after_reset_lane"] = "ordinary"
        expected["original_cookie_after_restore_lane"] = "ordinary"
        expected["original_cookie_after_restore_lane_2"] = "ordinary"
    assert observed == expected


@pytest.mark.usefixtures("full_password_cost")
def test_known_browser_cookie_is_stale_after_reupgrade(
    source: tuple[Path, str, Path], tmp_path: Path,
) -> None:
    from hub.tests.test_auth import cookie_lane, sign_in

    _, site, folder = source
    clock = TestClock()
    legacy, account = v7_volume(tmp_path)
    snapshot = recovery.backup(legacy, folder, site, PROFILE).read_bytes()
    copies = []
    for name in ("upgrade", "reupgrade"):
        copy = directory(tmp_path, name) / "inventory.db"
        copy.write_bytes(snapshot)
        copies.append(copy)
    # A supported rollback restores the v7 backup, and the v7 restore clears sessions.
    for copy in copies:
        with closing(connect(copy)) as conn, transaction(conn, write=True):
            conn.execute("DELETE FROM sessions")
    assert [rows(copy, "SELECT * FROM sessions") for copy in copies] == [[], []]
    with fixture_client(copies[0], clock=clock) as client:
        saved = sign_in(client, account.username, account.password).cookies.get(DEVICE)
    with fixture_client(copies[0], clock=clock) as client:
        clock.advance(store.WINDOW_SECONDS)
        first_lane = cookie_lane(client, copies[0], clock(), account, saved)
    with fixture_client(copies[1], clock=clock) as client:
        clock.advance(store.WINDOW_SECONDS)
        second_lane = cookie_lane(client, copies[1], clock(), account, saved)
    generations = [generation_of(copy) for copy in copies]
    print("generations", generations)
    observed = {
        "initial_generations_differ": None not in generations and generations[0] != generations[1],
        "first_upgrade_cookie_lane": first_lane,
        "reupgrade_cookie_lane": second_lane,
        "account_kept": rows(copies[1], f"SELECT count(*) FROM accounts WHERE username = '{account.username}'"),
    }
    assert observed == {
        "initial_generations_differ": True,
        "first_upgrade_cookie_lane": "known",
        "reupgrade_cookie_lane": "ordinary",
        "account_kept": [(1,)],
    }


def password_check(client: TestClient, csrf: str, current: str) -> tuple[int, bytes]:
    response = client.post(
        "/api/v1/me/password", headers={"Origin": ORIGIN, "X-CSRF-Token": csrf},
        json={"current_password": current, "new_password": "next-" + token_hex(12)},
    )
    return response.status_code, response.content


def use_schema(database: Path, version: int) -> None:
    """Give an unused reader schema the shape an earlier release left."""
    if version < 10:
        credentials = MIGRATIONS[6].read_text().split(";")[0]
        with closing(connect(database)) as conn:
            conn.executescript(
                "DROP TABLE reader_credentials; DROP TABLE reader_sources;" + MIGRATIONS[4].read_text() + credentials
                + ";" + ("DROP TABLE machine_credentials;" if version < 9 else "") + f"PRAGMA user_version = {version};"
            )


SIGN_IN_REFUSED = (429, b'{"detail":"Sign-in temporarily unavailable"}')
CHECK_REFUSED = (429, b'{"detail":"Password check temporarily unavailable"}')


@pytest.mark.parametrize("schema_version", [8, 9, 10], ids=["schema-8", "schema-9", "schema-10"])
@pytest.mark.parametrize("mode", ["startup", "fresh", "replace"])
def test_pre_shard_limits_on_start_and_restore(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, schema_version: int,
) -> None:
    from hub.tests.test_auth import NativeChecks, sign_in

    db, site, folder = source
    clock = TestClock()
    account = provision(db, "editor")
    [(account_id,)] = rows(db, f"SELECT id FROM accounts WHERE username = '{account.username}'")
    second = int(clock().timestamp())
    saved = sorted([
        (account_id, second, store.ACCOUNT_LIMIT + 1), ("unknown", second, store.ACCOUNT_LIMIT + 1),
        (f"known:{account_id}", second, store.ACCOUNT_LIMIT + 1),
        (f"password-change:{account_id}", second, store.ACCOUNT_LIMIT + 1),
    ])
    assert rows(db, "PRAGMA user_version") == [(10,)]
    use_schema(db, schema_version)
    with closing(connect(db)) as conn, transaction(conn, write=True):
        conn.execute("DELETE FROM login_attempts")
        conn.executemany("INSERT INTO login_attempts VALUES (?, ?, ?)", saved)
    assert rows(db, "PRAGMA user_version") == [(schema_version,)]
    if mode == "startup":
        target = db
    else:
        artifact = recovery.backup(db, folder, site, PROFILE)
        target = directory(tmp_path, "target") / db.name if mode == "fresh" else seeded(directory(tmp_path, "target"))
        restore(target, artifact, site, replace=mode == "replace")
    checks = NativeChecks(monkeypatch)
    with fixture_client(target, clock=clock) as client:
        remembered = TestClient(client.app, base_url=ORIGIN)
        signed = sign_in(client, account.username, account.password)
        assert signed.status_code == 200, f"fresh sign-in received {signed.status_code}"
        assert len(checks.calls) == 1
        device = signed.cookies.get(DEVICE)
        assert device is not None
        response = sign_in(remembered, account.username, account.password, device)
        assert (response.status_code, response.content) == SIGN_IN_REFUSED
        assert password_check(client, signed.json()["csrf_token"], account.password) == CHECK_REFUSED
        assert len(checks.calls) == 1
    assert rows(target, "PRAGMA user_version") == [(10,)]
    assert [row for row in attempt_rows(target) if not str(row[0]).startswith("name:")] == saved


SOURCE_GENERATION = "1" * 32


@pytest.mark.parametrize("mode", ["fresh", "replace"])
def test_restored_shard_limits_apply_before_expiry(
    source: tuple[Path, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    from hub.tests.test_auth import NativeChecks, sign_in

    db, site, folder = source
    clock = TestClock()
    spent = provision(db, username=shard_name("restored-spent", 3))
    control = provision(db, username=shard_name("restored-control", 4))
    assert (name_group(spent.username), name_group(control.username)) == (3, 4)
    with closing(connect(db)) as conn:
        assert conn.execute("UPDATE auth_restore_state SET generation = ?", (SOURCE_GENERATION,)).rowcount == 1
    with fixture_client(db, clock=clock) as client:
        before = sign_in(client, control.username, control.password)
        assert before.status_code == 200
        stale_device, stale_session = before.cookies.get(DEVICE), client.cookies.get(SESSION_COOKIE)
    assert stale_device is not None and stale_session is not None
    [(control_id,)] = rows(db, f"SELECT id FROM accounts WHERE username = '{control.username}'")
    second = int(clock().timestamp())
    saved = sorted([
        ("name:3", second, store.ACCOUNT_LIMIT + 1), (f"known:{control_id}", second, store.ACCOUNT_LIMIT + 1),
        (f"password-change:{control_id}", second, store.ACCOUNT_LIMIT + 1),
    ])
    with closing(connect(db)) as conn:
        conn.execute("DELETE FROM login_attempts")
        conn.executemany("INSERT INTO login_attempts VALUES (?, ?, ?)", saved)
    artifact = recovery.backup(db, folder, site, PROFILE)
    target = directory(tmp_path, "target") / db.name if mode == "fresh" else seeded(directory(tmp_path, "target"))
    restore(target, artifact, site, replace=mode == "replace")
    assert generation_of(target) not in (None, SOURCE_GENERATION)

    checks = NativeChecks(monkeypatch)
    reserved: list[str] = []
    reserve = store.reserve_attempt

    def record(conn: sqlite3.Connection, bucket: str, now: datetime) -> str:
        reserved.append(bucket)
        return reserve(conn, bucket, now)

    monkeypatch.setattr(store, "reserve_attempt", record)
    with fixture_client(target, clock=clock) as fresh:
        remembered, stale = (TestClient(fresh.app, base_url=ORIGIN) for _ in range(2))
        response = sign_in(fresh, spent.username, spent.password)
        assert (response.status_code, response.content) == SIGN_IN_REFUSED
        assert checks.calls == []
        signed = sign_in(fresh, control.username, control.password)
        assert signed.status_code == 200
        device = signed.cookies.get(DEVICE)
        assert device is not None and len(checks.calls) == 1
        stale.cookies.set(SESSION_COOKIE, stale_session, domain=stale.base_url.host, path="/")
        assert stale.get("/auth/session").status_code == 401
        start = len(reserved)
        response = sign_in(stale, control.username, control.password, stale_device)
        assert reserved[start:] == [f"name:{name_group(control.username)}"], reserved[start:]
        assert response.status_code == 200
        assert len(checks.calls) == 2
        response = sign_in(remembered, control.username, control.password, device)
        assert (response.status_code, response.content) == SIGN_IN_REFUSED
        assert password_check(fresh, signed.json()["csrf_token"], control.password) == CHECK_REFUSED
        assert len(checks.calls) == 2
        assert [row for row in attempt_rows(target) if row[0] != "name:4"] == saved
        clock.advance(store.WINDOW_SECONDS)
        assert sign_in(fresh, spent.username, spent.password).status_code == 200
