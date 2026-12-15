import os
import re
import shutil
import sqlite3
import stat
import subprocess
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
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
    VOLUME_LOCK,
    connect,
    migrate,
    migrate_site,
    schema_version,
    transaction,
    volume_lock,
)
from hub.models import Label

_NFS_TYPES = {"nfs", "nfs4"}
_REMOTE_TYPES = _NFS_TYPES | {"9p", "afs", "ceph", "cifs", "smb3", "fuse.sshfs", "fuse.rclone"}
_SIDECARS = ("-wal", "-shm", "-journal")
_RECIPIENT = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")


@dataclass(frozen=True)
class Mount:
    directory: str
    filesystem: str
    source: str


def mount_field(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)


def directory_mount(descriptor: int) -> Mount:
    try:
        fdinfo = Path(f"/proc/self/fdinfo/{descriptor}").read_text().splitlines()
        mount_id = next(line.split()[1] for line in fdinfo if line.startswith("mnt_id:"))
        with Path("/proc/self/mountinfo").open(errors="surrogateescape") as table:
            for line in table:
                attributes, fields = line.strip().split(" - ", 1)
                attribute = attributes.split()
                if attribute[0] == mount_id:
                    filesystem, source, _ = fields.split()
                    return Mount(mount_field(attribute[4]), filesystem, mount_field(source))
    except (OSError, StopIteration, ValueError, IndexError):
        pass
    raise ValueError("Could not verify the Linux mount for the open directory")


@contextmanager
def open_directory(directory: Path) -> Iterator[int]:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def require_local_staging(directory: Path) -> None:
    with open_directory(directory) as fd:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Backup staging directory must be owned by the operator with mode 0700")
        if directory_mount(fd).filesystem in _REMOTE_TYPES:
            raise ValueError("Backup staging must use a local filesystem")


def fsync_file(path: Path) -> None:
    with path.open("rb") as file:
        os.fsync(file.fileno())


def fsync_directory(path: Path) -> None:
    with open_directory(path) as descriptor:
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


def lockdown(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM reader_credentials")
    conn.execute("DELETE FROM sessions")
    conn.execute("DELETE FROM login_attempts")
    conn.execute(
        "UPDATE accounts SET credential_hash = NULL, enabled = 0, recovery_pending = 1, epoch = epoch + 1",
    )
    conn.execute("UPDATE source_bindings SET restore_inhibited = 1")


def prepare_staged(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA trusted_schema = OFF")
    if conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0] != "delete":
        raise ValueError("Staged database did not enter DELETE journal mode")
    if conn.execute("PRAGMA secure_delete = ON").fetchone()[0] != 1:
        raise ValueError("Could not enable secure deletion in staging")
    conn.execute("PRAGMA temp_store = MEMORY")


def finish_staged(conn: sqlite3.Connection) -> None:
    conn.execute("VACUUM")
    integrity(conn)


def verify_closed_database(database: Path) -> None:
    if any(os.path.lexists(f"{database}{suffix}") for suffix in _SIDECARS):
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


def age(input_file: Path, output_file: Path, *options: str) -> None:
    with _private_file(output_file) as output:
        try:
            subprocess.run(
                ["age", *options, str(input_file.absolute())], stdout=output,
                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180, check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("age could not process the backup artifact") from exc


def _private_file(path: Path) -> BinaryIO:
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")


def encrypt_snapshot(database: Path, output_file: Path, recipient: str) -> None:
    verify_closed_database(database)
    age(database, output_file, "--recipient", recipient)


def backup(database: Path, staging: Path, recipient: str, site_id: str, profile: str) -> Path:
    if _RECIPIENT.fullmatch(recipient) is None:
        raise ValueError("Provide an X25519 age public recipient")
    require_local_staging(staging)
    name = f"portsnplugs-{token_hex(16)}.db.age"
    with TemporaryDirectory(prefix=".backup-", dir=staging) as temporary:
        snapshot = Path(temporary) / "snapshot.db"
        snapshot.touch(mode=0o600, exist_ok=False)
        with closing(connect(snapshot)) as conn:
            copy_online(database, conn)
            prepare_staged(conn)
            with transaction(conn, write=True):
                require_staged_schema(conn)
                migrate_site(conn, site_id, profile)
                lockdown(conn)
            finish_staged(conn)
        encrypted = Path(temporary) / "encrypted.age"
        encrypt_snapshot(snapshot, encrypted, recipient)
        fsync_file(encrypted)
        published = staging / name
        os.link(encrypted, published)
        fsync_directory(staging)
    return published


def publish_nfs(artifact: Path, directory: Path, source: str) -> Path:
    with open_directory(directory) as fd:
        mount = directory_mount(fd)
        if (mount.filesystem not in _NFS_TYPES or mount.directory != os.path.abspath(directory)
                or mount.source != source):
            raise ValueError("Backup destination is not the expected NFS mount and export")
        pending = f".{artifact.name}.{token_hex(16)}.partial"
        output_fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(output_fd, "wb") as output, artifact.open("rb") as encrypted:
                shutil.copyfileobj(encrypted, output)
                output.flush()
                os.fsync(output.fileno())
            os.link(pending, artifact.name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(pending, dir_fd=fd)
        os.fsync(fd)
    return directory / artifact.name


def restore(
    database: Path, artifact: Path, identity: Path, site_id: str, profile: str, operator: str, now: datetime,
) -> None:
    with volume_lock(database.parent):
        if any(entry.name != VOLUME_LOCK for entry in database.parent.iterdir()):
            raise ValueError("Restore target is occupied; use a fresh isolated volume")
        operator = TypeAdapter(Label).validate_python(operator)
        with open_directory(database.parent) as fd:
            if directory_mount(fd).filesystem in _REMOTE_TYPES:
                raise ValueError("Restore target must use a local filesystem")
        with TemporaryDirectory(prefix=".restore-", dir=database.parent) as temporary:
            encrypted = Path(temporary) / "encrypted.age"
            with artifact.open("rb") as source, _private_file(encrypted) as destination:
                shutil.copyfileobj(source, destination)
            with encrypted.open("rb") as file:
                digest = file_digest(file, "sha256").hexdigest()
            staged = Path(temporary) / "restored.db"
            age(encrypted, staged, "--decrypt", "--identity", str(identity.absolute()))
            with closing(connect(staged)) as conn:
                prepare_staged(conn)
                with transaction(conn, write=True):
                    require_staged_schema(conn)
                    migrate_site(conn, site_id, profile)
                    integrity(conn)
                    lockdown(conn)
                    previous = conn.execute("SELECT max(id) FROM audit_events").fetchone()[0]
                    audit.append(conn, audit.host_actor(operator), now, audit.RestoreEvent(site_id, digest, previous))
                finish_staged(conn)
            verify_closed_database(staged)
            fsync_file(staged)
            os.link(staged, database)
            fsync_directory(database.parent)
