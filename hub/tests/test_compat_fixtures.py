import sqlite3
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from pathlib import Path

import pytest
from argon2 import extract_parameters

from hub.db import migrate
from hub.tests.compat import FIXTURES, materialize, provenance, provision_v2, scan_text, scan_values

FIXTURE_NAMES = ("v1-seeded", "v1-observed", "v2-account", "v2-session", "v3-observed", "v4-observed", "v6-reader")
SCHEMA = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
TABLES = "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name"
SEED = """
    SELECT id, actor_kind, actor_id, actor_label, occurred_at, action, revision, after_json
    FROM audit_events WHERE action = 'seed'
"""
OBSERVATIONS = "SELECT * FROM observations ORDER BY rowid"


def table_names(conn: sqlite3.Connection) -> list[str]:
    return [str(table) for (table,) in conn.execute(TABLES)]


def rows(conn: sqlite3.Connection, table: str) -> sqlite3.Cursor:
    identifier = table.replace('"', '""')
    return conn.execute(f'SELECT * FROM "{identifier}" ORDER BY rowid')


def preserved_rows(conn: sqlite3.Connection, varying: list[str]) -> dict[str, list[tuple[object, ...]]]:
    preserved = {}
    for table in table_names(conn):
        result = rows(conn, table)
        columns = [i for i, (column, *_) in enumerate(result.description) if f"{table}.{column}" not in varying]
        preserved[table] = [tuple(row[i] for i in columns) for row in result]
    return preserved


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_compat_fixture(name: str, tmp_path: Path) -> None:
    manifest = provenance()
    assert set(manifest) == set(FIXTURE_NAMES)
    entry = manifest[name]
    assert sha256((FIXTURES / f"{name}.sql").read_bytes()).hexdigest() == entry["sha256"]
    database = materialize(name, tmp_path)

    with closing(sqlite3.connect(database)) as conn, closing(sqlite3.connect(":memory:")) as reference:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == entry["journal_mode"]
        version, = conn.execute("PRAGMA user_version").fetchone()
        assert version == entry["schema_version"] == int(name[1])
        tables = table_names(conn)
        assert ("sqlite_sequence" in tables) == entry["sqlite_sequence"]
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        migrate(reference, 0, target=version)
        assert conn.execute(SCHEMA).fetchall() == reference.execute(SCHEMA).fetchall()
        assert scan_values(value for table in tables for row in rows(conn, table) for value in row) == []

        if name == "v1-seeded":
            assert conn.execute(OBSERVATIONS).fetchall() == []
            assert conn.execute("SELECT action, actor_id FROM audit_events").fetchall() == [("seed", None)]
            assert conn.execute("SELECT DISTINCT source_revision FROM links").fetchall() == [("dual-001",)]
        elif name == "v1-observed":
            assert conn.execute("SELECT count(*) FROM assets").fetchone()[0] == 6
            assert conn.execute("SELECT count(*) FROM links").fetchone()[0] == 3
            assert conn.execute("SELECT count(*) FROM observations").fetchone()[0] == 5
            assert conn.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 1
            assert "accounts" not in tables
        elif name == "v3-observed":
            bindings = conn.execute("SELECT count(*) FROM source_bindings").fetchone()[0]
            assert bindings > 0
            assert bindings == conn.execute("SELECT count(*) FROM observations").fetchone()[0]
            assert "manifest_digest" not in {row[1] for row in conn.execute("PRAGMA table_info(source_bindings)")}
        elif name == "v4-observed":
            bindings = conn.execute("SELECT count(*) FROM source_bindings").fetchone()[0]
            assert bindings > 0
            assert bindings == conn.execute("SELECT count(*) FROM observations").fetchone()[0]
            assert "manifest_digest" in {row[1] for row in conn.execute("PRAGMA table_info(source_bindings)")}
            assert "reader_sources" not in tables
        elif name == "v6-reader":
            assert conn.execute("SELECT adapter, host FROM reader_sources").fetchall() == [("nut", "192.0.2.6")]
            assert conn.execute("SELECT object_id FROM source_bindings").fetchall() == [("SYNTH-V6-UPS",)]
            assert "reader_credentials" not in tables
        else:
            check_v2(conn, name, tmp_path)


def check_v2(conn: sqlite3.Connection, name: str, tmp_path: Path) -> None:
    (account_id, enabled, role), = conn.execute("SELECT id, enabled, role FROM accounts").fetchall()
    assert (enabled, role) == (1, "editor")
    with closing(sqlite3.connect(materialize("v1-observed", tmp_path))) as v1:
        if name == "v2-account":
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            assert conn.execute(SEED).fetchall() == v1.execute(SEED).fetchall()
            (seed_id, actor_id, operator), = conn.execute(
                "SELECT id, actor_id, actor_label FROM audit_events WHERE action = 'seed'",
            ).fetchall()
            assert (actor_id, operator) == (None, "fixture-operator")
            (event_id, host_id, kind), = conn.execute(
                "SELECT id, actor_id, actor_kind FROM audit_events WHERE action = 'account.create'",
            ).fetchall()
            assert event_id > seed_id
            assert (host_id, kind) == (sha256(operator.encode()).hexdigest(), "host")
        else:
            (session_account, expires_at), = conn.execute("SELECT account_id, expires_at FROM sessions").fetchall()
            assert session_account == account_id
            assert datetime.fromisoformat(expires_at) > datetime.fromisoformat(provenance()[name]["clock"])
            assert conn.execute(OBSERVATIONS).fetchall() == v1.execute(OBSERVATIONS).fetchall()


@pytest.mark.parametrize("name", ("v2-account", "v2-session"))
def test_provision_v2_preserves_legacy_rows(name: str, tmp_path: Path) -> None:
    varying = ["accounts.password_hash"]
    if name == "v2-session":
        varying.extend(("sessions.token_hash", "sessions.csrf_token"))
    assert provenance()[name]["varying"] == varying
    database = materialize(name, tmp_path)
    with closing(sqlite3.connect(database)) as conn:
        original = preserved_rows(conn, varying)
        legacy_hash, = conn.execute("SELECT password_hash FROM accounts").fetchone()
        provision_v2(database, name)
        replacement, = conn.execute("SELECT password_hash FROM accounts").fetchone()
        if legacy_hash == replacement:
            pytest.fail("Provisioning did not replace the legacy hash")
        if extract_parameters(legacy_hash) != extract_parameters(replacement):
            pytest.fail("Replacement Argon2 parameters differ")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        if preserved_rows(conn, varying) != original:
            pytest.fail("Provisioning changed fields outside the credential columns")


def test_compat_files_exclude_private_values() -> None:
    files = sorted(path for path in FIXTURES.rglob("*") if path.is_file())
    assert len(files) >= 7
    for path in files:
        assert scan_text(path.read_text(encoding="utf-8")) == [], path.name


def test_compat_scanner_detects_private_values() -> None:
    rejected = ["10.20.30.40", "fd12::1", "switch01.lab.corp", "/Users/someone/x", "a" * 40]
    allowed = ["account.create", "hub.demo", "dual.json", "fixture-switch.test", "192.0.2.55", "a" * 64]
    expected = [
        "disallowed IPv4 address", "disallowed IPv6 address", "internal hostname", "local user path",
        "40-hex revision token",
    ]
    assert scan_values([*rejected, *allowed]) == expected
    assert scan_text("\n".join([*allowed, *rejected])) == expected
