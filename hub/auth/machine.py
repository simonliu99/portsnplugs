import re
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
from secrets import token_bytes, token_hex
from typing import TextIO

from pydantic import TypeAdapter

from hub.audit import write as audit
from hub.db import connect, data_volume_lock, transaction
from hub.models import Label, stamp

READ_SCOPE: audit.MachineScope = "inventory:read"
MAX_EXPIRY_DAYS = 30
MACHINE_PREFIX = "/api/machine/v1"
MACHINE_LOGGER = "hub.machine_access"
_BEARER = re.compile(r"(?i:Bearer) ([0-9a-f]{32})\.([0-9a-f]{64})")

VerifySite = Callable[[sqlite3.Connection], sqlite3.Row]


def machine_path(path: str) -> bool:
    return path == MACHINE_PREFIX or path.startswith(MACHINE_PREFIX + "/")


def authorize(
    conn: sqlite3.Connection, site: sqlite3.Row, header: str, now: datetime,
) -> tuple[str, str] | None:
    match = _BEARER.fullmatch(header) if len(header) == 104 else None
    if match is None:
        return None
    client_id, secret = match.groups()
    row = conn.execute(
        "SELECT verifier, scopes, issued_at, expires_at, revoked_at FROM machine_credentials "
        "WHERE id = ? AND site_id = ? AND profile = ?",
        (client_id, site["id"], site["profile"]),
    ).fetchone()
    if (
        row is None or not compare_digest(sha256(bytes.fromhex(secret)).digest(), row["verifier"])
        or row["revoked_at"] is not None
        or not datetime.fromisoformat(row["issued_at"]) <= now < datetime.fromisoformat(row["expires_at"])
    ):
        return None
    return client_id, row["scopes"]


@contextmanager
def credential_volume(
    database: Path, verify_site: VerifySite, *, write: bool = False,
) -> Iterator[tuple[sqlite3.Connection, sqlite3.Row]]:
    # A writer-capable close lets SQLite remove idle WAL sidecars after an offline list.
    with data_volume_lock(database.parent), closing(connect(database)) as conn:
        with transaction(conn, write=write):
            yield conn, verify_site(conn)


def list_credentials(database: Path, verify_site: VerifySite) -> list[sqlite3.Row]:
    with credential_volume(database, verify_site) as (conn, site):
        return conn.execute(
            "SELECT id, label, scopes, issued_at, expires_at, revoked_at "
            "FROM machine_credentials WHERE site_id = ? AND profile = ? ORDER BY label, id",
            (site["id"], site["profile"]),
        ).fetchall()


def issue_or_rotate(
    database: Path, verify_site: VerifySite, operator: str, now: datetime, days: int,
    terminal: TextIO, *, label: str | None = None, client_id: str | None = None,
) -> None:
    if not 1 <= days <= MAX_EXPIRY_DAYS:
        raise ValueError("Credential expiry must be between 1 and 30 days")
    operator = TypeAdapter(Label).validate_python(operator)
    expires = stamp(now + timedelta(days=days))
    secret = token_bytes(32)
    verifier = sha256(secret).digest()
    with credential_volume(database, verify_site, write=True) as (conn, site):
        if client_id is None:
            label = TypeAdapter(Label).validate_python(label)
            client_id = token_hex(16)
            conn.execute(
                "INSERT INTO machine_credentials (id, verifier, label, site_id, profile, scopes, "
                "issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (client_id, verifier, label, site["id"], site["profile"], READ_SCOPE, stamp(now), expires),
            )
            event = audit.MachineCredentialEvent("machine_credential.issue", client_id, (READ_SCOPE,))
        else:
            row = conn.execute(
                "UPDATE machine_credentials SET verifier = ?, issued_at = ?, expires_at = ?, revoked_at = NULL "
                "WHERE id = ? AND site_id = ? AND profile = ? RETURNING scopes",
                (verifier, stamp(now), expires, client_id, site["id"], site["profile"]),
            ).fetchone()
            if row is None:
                raise ValueError("Unknown machine credential")
            event = audit.MachineCredentialEvent(
                "machine_credential.rotate", client_id, (READ_SCOPE,) if row["scopes"] == READ_SCOPE else (),
            )
        audit.append(conn, audit.host_actor(operator), now, event)
    try:
        terminal.write(f"Machine credential: {client_id}.{secret.hex()}\n")
        terminal.flush()
    except (OSError, ValueError):
        raise ValueError("Credential committed but terminal delivery failed. Rotate it to try again.") from None


def revoke(
    database: Path, verify_site: VerifySite, client_id: str, operator: str, now: datetime,
) -> None:
    operator = TypeAdapter(Label).validate_python(operator)
    with credential_volume(database, verify_site, write=True) as (conn, site):
        row = conn.execute(
            "UPDATE machine_credentials SET revoked_at = ? WHERE id = ? AND site_id = ? AND profile = ? "
            "AND revoked_at IS NULL RETURNING scopes",
            (stamp(now), client_id, site["id"], site["profile"]),
        ).fetchone()
        if row is None:
            raise ValueError("Unknown or already revoked machine credential")
        scopes = (READ_SCOPE,) if row["scopes"] == READ_SCOPE else ()
        audit.append(
            conn, audit.host_actor(operator), now,
            audit.MachineCredentialEvent("machine_credential.revoke", client_id, scopes),
        )
