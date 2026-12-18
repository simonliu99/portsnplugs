import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from secrets import token_hex
from typing import Literal

from hub.audit.write import Actor
from hub.auth.store import restore_generation
from hub.backup import copy_online, integrity, prepare_staged, private_file
from hub.db import MIGRATIONS, connect, migrate, transaction
from hub.models import stamp
from hub.tests.operator_controls.peer import TARGETS, Direction, Scope, State

Event = Literal["grant", "revoke", "attempt", "verified", "no-send", "reconciled", "no-attempt", "recovery", "gap"]
Terminal = Literal["verified", "no-send", "reconciled"]

SCHEMA = """
CREATE TABLE test_control_context (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL CHECK (version = 1),
    candidate TEXT NOT NULL,
    site TEXT NOT NULL,
    stock_generation TEXT NOT NULL,
    recovery TEXT NOT NULL,
    reviewed_recovery TEXT
) STRICT;

CREATE TABLE test_control_grant (
    account TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id),
    epoch INTEGER NOT NULL,
    site TEXT NOT NULL,
    recovery TEXT NOT NULL,
    commissioning TEXT NOT NULL
) STRICT;

CREATE TABLE test_control_observation (
    scope TEXT PRIMARY KEY NOT NULL CHECK (scope IN ('port', 'outlet', 'neighbor-port', 'neighbor-outlet')),
    boundary INTEGER NOT NULL,
    blocked INTEGER NOT NULL CHECK (blocked IN (0, 1)),
    state TEXT CHECK (state IN ('enabled', 'disabled', 'on', 'off')),
    sample_at TEXT,
    sample_boundary INTEGER,
    sample_mapping TEXT
) STRICT;

CREATE TABLE test_control_attempt (
    operation TEXT PRIMARY KEY NOT NULL,
    arm TEXT NOT NULL,
    account TEXT NOT NULL REFERENCES accounts(id),
    owner TEXT NOT NULL,
    recovery TEXT NOT NULL,
    scope TEXT NOT NULL REFERENCES test_control_observation(scope),
    desired TEXT NOT NULL CHECK (desired IN ('enabled', 'disabled', 'on', 'off')),
    attempt_event INTEGER UNIQUE NOT NULL REFERENCES audit_events(id),
    reservation INTEGER NOT NULL,
    terminal TEXT CHECK (terminal IN ('verified', 'no-send', 'reconciled')),
    terminal_event INTEGER UNIQUE REFERENCES audit_events(id),
    boundary INTEGER,
    actual TEXT CHECK (actual IN ('enabled', 'disabled', 'on', 'off')),
    CHECK ((terminal IS NULL) = (terminal_event IS NULL) AND (terminal IS NULL) = (boundary IS NULL))
) STRICT;

CREATE UNIQUE INDEX test_control_only_hold ON test_control_attempt ((1)) WHERE terminal IS NULL;

CREATE TABLE test_control_no_attempt (
    operation TEXT PRIMARY KEY NOT NULL,
    account TEXT NOT NULL REFERENCES accounts(id),
    scope TEXT NOT NULL REFERENCES test_control_observation(scope),
    event INTEGER UNIQUE NOT NULL REFERENCES audit_events(id),
    boundary INTEGER NOT NULL
) STRICT;
"""

CATALOG = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
EVENTS = frozenset(("grant", "revoke", "attempt", "verified", "no-send", "reconciled", "no-attempt", "recovery", "gap"))


def install(database: Path) -> None:
    with closing(connect(database)) as conn:
        conn.executescript(SCHEMA)
        with transaction(conn, write=True):
            site = conn.execute("SELECT id FROM site WHERE singleton = 1").fetchone()[0]
            conn.execute(
                "INSERT INTO test_control_context VALUES (1, 1, ?, ?, ?, ?, NULL)",
                (token_hex(16), site, restore_generation(conn), token_hex(16)),
            )
            conn.executemany(
                "INSERT INTO test_control_observation (scope, boundary, blocked) VALUES (?, 0, 0)",
                ((scope,) for scope in ("port", "outlet", "neighbor-port", "neighbor-outlet")),
            )


def snapshot(database: Path, path: Path) -> None:
    with private_file(path), closing(connect(path)) as conn:
        copy_online(database, conn)
        prepare_staged(conn)


def check_schema(conn: sqlite3.Connection) -> None:
    with closing(sqlite3.connect(":memory:")) as expected:
        migrate(expected, 0)
        expected.executescript(SCHEMA)
        if (
            conn.execute("PRAGMA user_version").fetchone()[0] != len(MIGRATIONS)
            or [tuple(row) for row in conn.execute(CATALOG)] != expected.execute(CATALOG).fetchall()
        ):
            raise ValueError("Unexpected test snapshot schema")
    integrity(conn)


def context(conn: sqlite3.Connection, site: str) -> tuple[str, str]:
    row = conn.execute("SELECT * FROM test_control_context WHERE singleton = 1").fetchone()
    if row is None or row["site"] != site or row["stock_generation"] != restore_generation(conn):
        raise ValueError("Unexpected test snapshot identity")
    return str(row["candidate"]), str(row["recovery"])


def writer_settings(conn: sqlite3.Connection) -> None:
    if conn.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
        raise ValueError("Test reservation requires WAL")
    if conn.execute("PRAGMA synchronous").fetchone()[0] < 2:
        raise ValueError("Test reservation requires full synchronization")


def record(
    conn: sqlite3.Connection, actor: Actor, now: datetime, event: Event, *,
    site: str, subject: str, scope: Scope | None = None, state: State | None = None, boundary: int | None = None,
) -> int:
    if (
        not conn.in_transaction or event not in EVENTS or re.fullmatch(r"[0-9a-f]{32}", subject) is None
        or (scope is not None and scope not in TARGETS)
    ):
        raise ValueError("Invalid test event")
    if state is not None and state not in ("enabled", "disabled", "on", "off"):
        raise ValueError("Invalid test state")
    body = json.dumps({"site": site, "scope": scope, "state": state, "boundary": boundary}, sort_keys=True)
    event_id = conn.execute(
        """
        INSERT INTO audit_events (
            actor_kind, actor_id, actor_label, occurred_at, action, subject_kind, subject_id, after_json
        ) VALUES (?, ?, ?, ?, ?, 'test_control', ?, ?)
        """,
        (actor.kind, actor.id, actor.label, stamp(now), f"test_control.{event}", subject, body),
    ).lastrowid
    assert event_id is not None
    return event_id


def matches(
    conn: sqlite3.Connection, event_id: int, event: Event, *, site: str, subject: str, scope: Scope | None,
    state: Direction | None = None, boundary: int | None = None, account: str | None = None,
) -> bool:
    row = conn.execute("SELECT * FROM audit_events WHERE id = ?", (event_id,)).fetchone()
    return bool(
        row is not None and row["action"] == f"test_control.{event}" and row["subject_kind"] == "test_control"
        and row["subject_id"] == subject and (account is None or row["actor_id"] == account)
        and row["after_json"] == json.dumps(
            {"site": site, "scope": scope, "state": state, "boundary": boundary}, sort_keys=True,
        )
    )
