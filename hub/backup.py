import fcntl
import os
import re
import shutil
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from hashlib import file_digest
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO

from pydantic import TypeAdapter

from hub.audit import write as audit
from hub.db import (
    SIDECARS,
    VOLUME_LOCK,
    connect,
    data_volume_lock,
    migrate,
    migrate_site,
    open_directory,
    require_site,
    schema_version,
    transaction,
)
from hub.models import Label

_REMOTE_TYPES = {"nfs", "nfs4", "9p", "afs", "ceph", "cifs", "smb3", "fuse.sshfs", "fuse.rclone"}
_SNAPSHOT = re.compile(r"portsnplugs-[0-9a-f]{32}\.db")


def require_local_directory(descriptor: int) -> None:
    try:
        fdinfo = Path(f"/proc/self/fdinfo/{descriptor}").read_text().splitlines()
        mount_id = next(line.split()[1] for line in fdinfo if line.startswith("mnt_id:"))
        with Path("/proc/self/mountinfo").open(errors="surrogateescape") as table:
            for line in table:
                attributes, fields = line.strip().split(" - ", 1)
                if attributes.split()[0] == mount_id:
                    if fields.split()[0] in _REMOTE_TYPES:
                        raise ValueError("Backup and restore require a local filesystem")
                    return
    except (OSError, StopIteration, IndexError):
        pass
    raise ValueError("Could not verify the Linux mount for the open directory")


def fsync_file(path: Path) -> None:
    with path.open("rb") as file:
        os.fsync(file.fileno())


def fsync_directory(descriptor: int) -> None:
    os.fsync(descriptor)


def integrity(conn: sqlite3.Connection) -> None:
    if [row[0] for row in conn.execute("PRAGMA integrity_check")] != ["ok"]:
        raise ValueError("SQLite integrity check failed")
    if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("SQLite foreign key check failed")


def require_staged_schema(conn: sqlite3.Connection) -> None:
    # The artifact supplies data. The shipped migrations define executable schema.
    query = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
    version = schema_version(conn)
    with closing(sqlite3.connect(":memory:")) as expected:
        expected.execute("PRAGMA foreign_keys = ON")
        migrate(expected, 0, target=version)
        if [tuple(row) for row in conn.execute(query)] != expected.execute(query).fetchall():
            raise ValueError("Snapshot schema does not match the shipped migrations")


def prepare_staged(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA trusted_schema = OFF")
    if conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0] != "delete":
        raise ValueError("Staged database did not enter DELETE journal mode")


def verify_closed_database(database: Path) -> None:
    if any(os.path.lexists(f"{database}{suffix}") for suffix in SIDECARS):
        raise ValueError("Staged database has SQLite sidecars")
    with database.open("rb") as file:
        header = file.read(20)
    if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
        raise ValueError("Staged database is not a closed SQLite DELETE-mode file")


def copy_online(database: Path, target: sqlite3.Connection) -> None:
    deadline = monotonic() + 120

    def progress(_status: int, _remaining: int, _total: int) -> None:
        if monotonic() >= deadline:
            raise ValueError("SQLite online backup exceeded its time limit")

    with closing(connect(database)) as source:
        source.backup(target, pages=128, progress=progress)


@contextmanager
def private_file(path: Path) -> Iterator[BinaryIO]:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        os.fchmod(file.fileno(), 0o600)
        yield file


def prune(directory: int, published: str, keep: int) -> None:
    snapshots = []
    for name in os.listdir(directory):
        if name == published or _SNAPSHOT.fullmatch(name) is None:
            continue
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.geteuid():
            snapshots.append((info.st_mtime_ns, name))
    for _, name in sorted(snapshots, reverse=True)[keep - 1:]:
        os.unlink(name, dir_fd=directory)
    fsync_directory(directory)


def backup(database: Path, directory: Path, site_id: str, profile: str, *, keep: int | None = None) -> Path:
    if keep is not None and keep < 1:
        raise ValueError("Backup retention must be a positive integer")
    if directory.resolve().is_relative_to(database.parent.resolve()):
        raise ValueError("Backup directory must be outside the data volume")
    name = f"portsnplugs-{token_hex(16)}.db"
    with open_directory(directory) as fd:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Backup directory must be owned by the operator with mode 0700")
        require_local_directory(fd)
        with TemporaryDirectory(prefix=".backup-", dir=directory) as temporary:
            snapshot = Path(temporary) / "snapshot.db"
            with private_file(snapshot):
                pass
            with closing(connect(snapshot)) as conn:
                with data_volume_lock(database.parent):
                    copy_online(database, conn)
                prepare_staged(conn)
                require_staged_schema(conn)
                require_site(conn, site_id, profile)
                integrity(conn)
            verify_closed_database(snapshot)
            fsync_file(snapshot)
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.link(snapshot, name, dst_dir_fd=fd)
            try:
                fsync_directory(fd)
            except OSError as exc:
                raise ValueError("Backup was published but its durability is uncertain") from exc
            if keep is not None:
                prune(fd, name, keep)
    return directory / name


def restore_target(database: Path, site_id: str, profile: str, *, replace: bool) -> bool:
    exists = os.path.lexists(database)
    if exists and not replace:
        raise ValueError("Restore target already has a database; use a fresh volume or specify --replace")
    allowed = {VOLUME_LOCK}
    if exists:
        if not stat.S_ISREG(database.lstat().st_mode):
            raise ValueError("Restore target database must be a regular file")
        allowed.add(database.name)
        tls = database.parent / "tls"
        if tls.is_dir() and not tls.is_symlink():
            allowed.add(tls.name)
    if any(entry.name not in allowed for entry in database.parent.iterdir()):
        raise ValueError("Restore target contains unexpected files, SQLite sidecars, or interrupted staging")
    if exists:
        uri = database.resolve().as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema = OFF")
            require_site(conn, site_id, profile)
    return exists


def restore(
    database: Path, artifact: Path, site_id: str, profile: str, operator: str, now: datetime, *,
    replace: bool = False,
) -> None:
    with data_volume_lock(database.parent, restore=True) as fd:
        replacing = restore_target(database, site_id, profile, replace=replace)
        if replacing and artifact.samefile(database):
            raise ValueError("Restore artifact must be separate from the target database")
        operator = TypeAdapter(Label).validate_python(operator)
        require_local_directory(fd)
        with TemporaryDirectory(prefix=".restore-", dir=database.parent) as temporary:
            staged = Path(temporary) / "restored.db"
            with artifact.open("rb") as source, private_file(staged) as destination:
                shutil.copyfileobj(source, destination)
            verify_closed_database(staged)
            with staged.open("rb") as file:
                digest = file_digest(file, "sha256").hexdigest()
            with closing(connect(staged)) as conn:
                prepare_staged(conn)
                require_staged_schema(conn)
                integrity(conn)
                conn.execute("PRAGMA secure_delete = ON")
                with transaction(conn, write=True):
                    migrate_site(conn, site_id, profile)
                    # A fresh generation revokes every remembered browser, even when the
                    # restored credentials are the ones that browser last signed in with.
                    rotate = "UPDATE auth_restore_state SET generation = ? WHERE singleton = 1"
                    if conn.execute(rotate, (token_hex(16),)).rowcount != 1:
                        raise sqlite3.DatabaseError("Restore generation is missing")
                    conn.execute("DELETE FROM sessions")
                    conn.execute("DELETE FROM machine_credentials")
                    conn.execute(
                        """
                        UPDATE source_bindings SET restore_inhibited = 1
                        WHERE id IN (SELECT id FROM reader_sources WHERE adapter = 'snmp-switch-v3')
                        """
                    )
                    previous = conn.execute("SELECT max(id) FROM audit_events").fetchone()[0]
                    audit.append(conn, audit.host_actor(operator), now, audit.RestoreEvent(site_id, digest, previous))
                integrity(conn)
            verify_closed_database(staged)
            fsync_file(staged)
            if replacing:
                os.replace(staged, database)
            else:
                os.link(staged, database)
            try:
                fsync_directory(fd)
            except OSError as exc:
                raise ValueError("Restore was published but its durability is uncertain") from exc
