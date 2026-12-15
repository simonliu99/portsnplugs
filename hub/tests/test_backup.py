import fcntl
import os
import sqlite3
import stat
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic

import pytest

from hub import backup as recovery
from hub import cli as cli_module
from hub.auth.http import SESSION_COOKIE
from hub.auth.store import reenable_login, review_recovery
from hub.db import MIGRATIONS, connect, data_volume_lock, migrate, open_directory
from hub.demo import fixture_open
from hub.models import utc_now
from hub.tests.compat import materialize, provision_v2
from hub.tests.readers import SITE_ID, ReaderCase, enable, observation, query
from hub.tests.sentry import add_pdu, community_echo_walk, poll
from hub.tests.sim.snmp import COMMUNITY, Simulator
from hub.tests.support import Account, cli, cli_argv, fixture_client, login, provision, seeded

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
