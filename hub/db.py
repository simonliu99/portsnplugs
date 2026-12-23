import errno
import fcntl
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from secrets import token_hex

MIGRATIONS = tuple(
    Path(__file__).with_name("migrations") / name
    for name in (
        "001.sql", "002.sql", "003.sql", "004.sql", "005.sql", "006.sql", "007.sql", "008.sql", "009.sql", "010.sql",
    )
)
VOLUME_LOCK = ".initialize.lock"
SIDECARS = ("-wal", "-shm", "-journal")


@contextmanager
def open_directory(directory: Path) -> Iterator[int]:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def data_volume_lock(directory: Path, *, restore: bool = False) -> Iterator[int]:
    with open_directory(directory) as descriptor:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB if restore else fcntl.LOCK_SH)
        except BlockingIOError as exc:
            raise ValueError("Restore volume is in use") from exc
        yield descriptor


def connect(
    database: Path, *, check_same_thread: bool = True, read_only: bool = False, timeout: float = 3,
) -> sqlite3.Connection:
    mode = "ro" if read_only else "rw"
    uri = database.resolve().as_uri() + f"?mode={mode}"
    conn = sqlite3.connect(
        uri, uri=True, isolation_level=None, timeout=timeout, check_same_thread=check_same_thread,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA recursive_triggers = ON")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection, *, write: bool = False) -> Iterator[None]:
    conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


@contextmanager
def volume_lock(directory: Path) -> Iterator[None]:
    descriptor = os.open(directory / VOLUME_LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Invalid volume lock file")
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def migrate(conn: sqlite3.Connection, version: int, *, target: int = len(MIGRATIONS)) -> None:
    for number, migration in enumerate(MIGRATIONS[version:target], start=version + 1):
        statement = ""
        for line in migration.read_text().splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                conn.execute(statement)
                statement = ""
        if statement.strip():
            raise ValueError(f"Incomplete migration {number}")
        conn.execute(f"PRAGMA user_version = {number}")


def initialize(database: Path, site_id: str, name: str, profile: str, *, if_missing: bool = False) -> bool:
    directory = database.parent
    directory.mkdir(parents=True, exist_ok=True)
    prefix = f".{database.name}.init-"
    with data_volume_lock(directory), volume_lock(directory):
        # Only this function creates these names, and the published name is never one of them.
        for entry in directory.iterdir():
            if entry.name.startswith(prefix):
                entry.unlink()
        if if_missing and os.path.lexists(database):
            return False
        if any(entry.name.startswith(".restore-") for entry in directory.iterdir()):
            raise ValueError("Volume contains an interrupted restore; use a fresh volume")
        if os.path.lexists(database):
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(database))
        temporary = directory / f"{prefix}{token_hex(8)}"
        os.close(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        try:
            with closing(connect(temporary)) as conn:
                conn.execute("PRAGMA journal_mode = WAL")
                with transaction(conn, write=True):
                    migrate(conn, 0)
                    conn.execute(
                        "INSERT INTO site (singleton, id, name, profile) VALUES (1, ?, ?, ?)",
                        (site_id, name, profile),
                    )
            if any(os.path.lexists(f"{temporary}{suffix}") for suffix in SIDECARS):
                raise ValueError("Initialization left a journal beside the new database")
            # A link never replaces an existing name, so a concurrent database is never overwritten.
            os.link(temporary, database)
        finally:
            for suffix in ("", *SIDECARS):
                Path(f"{temporary}{suffix}").unlink(missing_ok=True)
    return True


def require_site(conn: sqlite3.Connection, site_id: str, profile: str) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM site WHERE singleton = 1"
    ).fetchone()
    if row is None or row["id"] != site_id or row["profile"] != profile:
        raise ValueError("Database site or profile does not match settings")
    return row


def open_site(database: Path, site_id: str, profile: str) -> None:
    with closing(connect(database)) as conn:
        if conn.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            schema_version(conn)
            require_site(conn, site_id, profile)
            if conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise ValueError("Could not enable WAL mode for the site database")
        with transaction(conn, write=True):
            migrate_site(conn, site_id, profile)


def schema_version(conn: sqlite3.Connection) -> int:
    version: int = conn.execute("PRAGMA user_version").fetchone()[0]
    if not 1 <= version <= len(MIGRATIONS):
        raise ValueError("Unsupported or uninitialized schema")
    return version


def migrate_site(conn: sqlite3.Connection, site_id: str, profile: str) -> None:
    version = schema_version(conn)
    require_site(conn, site_id, profile)
    migrate(conn, version)
