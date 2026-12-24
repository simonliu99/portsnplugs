import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest

from hub.db import MIGRATIONS, connect, migrate, migrate_site, transaction
from hub.demo import fixture_open
from hub.tests.compat import materialize
from hub.tests.support import INVENTORY, cli, fixture_client, login, provision, write_headers


@pytest.fixture
def legacy_v1(tmp_path: Path) -> Path:
    return materialize("v1-observed", tmp_path)


def test_v1_database_upgrades_and_retains_history(legacy_v1: Path) -> None:
    database = legacy_v1
    tables = ("assets", "components", "links", "source_bindings", "observations", "audit_events", "audit_event_assets")
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        legacy = {table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")] for table in tables}
        assert len(legacy["assets"]) == 6 and len(legacy["links"]) == 3
        assert len(legacy["observations"]) == 5 and len(legacy["audit_events"]) == 1

    start = Barrier(2, timeout=20)

    def open_existing() -> str:
        start.wait()
        return fixture_open(database, "dual").profile

    with ThreadPoolExecutor() as pool:
        openings = [pool.submit(open_existing) for _ in range(2)]
        assert [opening.result(timeout=20) for opening in openings] == ["demo:dual", "demo:dual"]

    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
        for table, rows in legacy.items():
            current = [tuple(row)[:len(rows[0])] for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
            assert current == rows
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0

    account = provision(database, "editor")
    with fixture_client(database) as client:
        assert client.get("/api/v1/nodes").status_code == 401
        security = login(client, account)
        active = client.get("/api/v1/nodes/compute").json()["node"]
        link = active["switches"][0]["ports"][0]["link"]
        assert (link["verifier"], link["source_revision"], link["revision"]) == ("fixture-author", "dual-001", 1)
        result = client.post(
            INVENTORY + "/assets", headers=write_headers(client, security),
            json={"kind": "ups", "name": "Post-migration UPS"},
        )
        assert result.status_code == 201
    with closing(connect(database)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0] == 5
        assert [tuple(row) for row in conn.execute(
            "SELECT action, revision FROM audit_events WHERE revision IS NOT NULL ORDER BY id"
        )] == [("seed", 1), ("asset.create", 2)]
    assert cli(database, "seed", "--operator", "host-test").returncode == 1


def test_v3_database_upgrades_and_keeps_fixture_bindings(tmp_path: Path) -> None:
    database = materialize("v3-observed", tmp_path)
    bindings = "SELECT id, asset_id, object_id, generation, suspended, restore_inhibited FROM source_bindings ORDER BY id"
    observations = "SELECT * FROM observations ORDER BY source_id"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        prior_bindings = [tuple(row) for row in conn.execute(bindings)]
        prior_observations = [tuple(row) for row in conn.execute(observations)]
        assert prior_bindings and len(prior_bindings) == len(prior_observations)
    fixture_open(database, "dual")
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) == 10
        assert [tuple(row) for row in conn.execute(bindings)] == prior_bindings
        assert [tuple(row) for row in conn.execute(observations)] == prior_observations
        assert [row[0] for row in conn.execute("SELECT manifest_digest FROM source_bindings")] == [
            None for _ in prior_bindings
        ]
        assert conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'source_binding_association_fixed'"
        ).fetchone() is not None
    result = cli(
        database, "readers", "enable", "--operator", "op", "--settings", "fixtures/settings/dual.json",
        "source-switch",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "Enabled: source-switch"


def test_migration_fails_closed_and_rolls_back(legacy_v1: Path) -> None:
    database = legacy_v1
    with closing(connect(database)) as conn:
        with pytest.raises(ValueError, match="site or profile"):
            fixture_open(database, "minimal")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        conn.execute("ALTER TABLE audit_events ADD COLUMN before_json TEXT")
        with pytest.raises(sqlite3.OperationalError, match="duplicate column"):
            fixture_open(database, "dual")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = 'accounts'").fetchone()[0] == 0
        assert "retired_at" not in {row["name"] for row in conn.execute("PRAGMA table_info(components)")}
        conn.execute("PRAGMA user_version = 300")
        with pytest.raises(ValueError, match="Unsupported"):
            fixture_open(database, "dual")


def test_v4_database_upgrades_with_empty_reader_sources(tmp_path: Path) -> None:
    database = materialize("v4-observed", tmp_path)
    bindings = "SELECT * FROM source_bindings ORDER BY id"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        prior = [tuple(row) for row in conn.execute(bindings)]
        assert prior
    fixture_open(database, "dual")
    insert = """
        INSERT INTO reader_sources (
            id, asset_id, adapter, host, port, options_json, interval_seconds, timeout_seconds, freshness_seconds
        ) VALUES (?, ?, 'nut', '192.0.2.10', 3493, '{"ups_name":"ups"}', 60, 5, 300)
    """
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) == 10
        assert conn.execute("SELECT count(*) FROM reader_sources").fetchone()[0] == 0
        assert [tuple(row) for row in conn.execute(bindings)] == prior
        conn.execute(insert, ("rs-000000000001", "standby"))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(insert, ("rs-000000000002", "standby"))
        for column, value in (("asset_id", "compute"), ("adapter", "snmp-sentry"), ("id", "rs-000000000003")):
            with pytest.raises(sqlite3.IntegrityError, match="reader source association is immutable"):
                conn.execute(f"UPDATE reader_sources SET {column} = ? WHERE id = 'rs-000000000001'", (value,))
        conn.execute("UPDATE reader_sources SET host = '192.0.2.11' WHERE id = 'rs-000000000001'")
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(insert.replace("'nut'", "'switch-snapshot'"), ("rs-000000000004", "fabric"))
        # The schema reserves 'bmc' for the BMC reader, so that reader needs no table rebuild.
        conn.execute(insert.replace("'nut'", "'bmc'"), ("rs-000000000005", "fabric"))


def test_v6_database_preserves_reader_configuration(tmp_path: Path) -> None:
    database = materialize("v6-reader", tmp_path)
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
        before = tuple(conn.execute("SELECT * FROM reader_sources").fetchone())
        binding = tuple(conn.execute("SELECT * FROM source_bindings").fetchone())
        with transaction(conn, write=True):
            migrate_site(conn, "fixture-v6", "live:fixture-v6")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) == 10
        assert tuple(conn.execute("SELECT * FROM reader_sources").fetchone()) == before
        assert tuple(conn.execute("SELECT * FROM source_bindings").fetchone()) == binding
        assert conn.execute("SELECT count(*) FROM reader_credentials").fetchone()[0] == 0
        assert "device_key" in {row["name"] for row in conn.execute("PRAGMA table_info(components)")}
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_v9_database_keeps_every_reader_source(tmp_path: Path) -> None:
    database = tmp_path / "v9.db"
    database.touch(mode=0o600)
    adapters = (("nut", "ups"), ("snmp-sentry", "pdu"), ("snmp-switch", "switch"), ("bmc", "node"))
    tables = ("reader_sources", "reader_credentials", "source_bindings", "assets")
    insert = "INSERT INTO reader_sources VALUES (?, ?, ?, '192.0.2.1', 161, '{}', 60, 10, 300, ?)"

    def dump(conn: sqlite3.Connection) -> list[list[tuple[object, ...]]]:
        return [[tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY 1")] for table in tables]

    with closing(connect(database)) as conn:
        with transaction(conn, write=True):
            migrate(conn, 0, target=9)
            conn.execute("INSERT INTO site (singleton, id, name, profile) VALUES (1, 'v9', 'V9', 'live:v9')")
            for number, (adapter, kind) in enumerate(adapters):
                conn.execute("INSERT INTO assets (id, kind, name) VALUES (?, ?, ?)", (f"a{number}", kind, adapter))
                conn.execute(insert, (f"rs-{number}", f"a{number}", adapter, number + 3))
                conn.execute(
                    "INSERT INTO source_bindings (id, asset_id, object_id) VALUES (?, ?, ?)",
                    (f"rs-{number}", f"a{number}", f"identity-{number}"),
                )
                if adapter != "nut":
                    conn.execute(
                        "INSERT INTO reader_credentials VALUES (?, ?)",
                        (f"rs-{number}", f'{{"community":"SYNTH-V9-{adapter}"}}'),
                    )
            conn.execute("INSERT INTO assets (id, kind, name) VALUES ('a9', 'switch', 'v3')")
        schema = """
            SELECT name, replace(replace(sql, '"', ''), '    -- ''bmc'' is reserved for the BMC reader (#16); no code accepts it yet.' || char(10), '')
            FROM sqlite_schema WHERE tbl_name IN ('reader_sources', 'reader_credentials') AND sql IS NOT NULL
        """
        shipped = {name: sql for name, sql in conn.execute(schema)}
        before = dump(conn)
        assert [len(rows) for rows in before] == [4, 3, 4, 5]
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(insert, ("rs-9", "a9", "snmp-switch-v3", 1))
        with transaction(conn, write=True):
            migrate_site(conn, "v9", "live:v9")
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) == 10
        assert dump(conn) == before
        rebuilt = {name: sql for name, sql in conn.execute(schema)}
        assert rebuilt.pop("reader_sources").replace("'snmp-switch-v3', ", "") == shipped.pop("reader_sources")
        assert rebuilt == shipped
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        conn.execute(insert, ("rs-9", "a9", "snmp-switch-v3", 1))
        for statement, refusal in (
            ("INSERT INTO reader_credentials VALUES ('rs-absent', '{}')", "FOREIGN KEY"),
            ("UPDATE reader_sources SET adapter = 'nut' WHERE id = 'rs-9'", "association is immutable"),
            (insert.replace("?, ?, ?, '192", "'rs-8', 'a9', 'nut', '192").replace("300, ?", "300, 1"), "UNIQUE"),
        ):
            with pytest.raises(sqlite3.IntegrityError, match=refusal):
                conn.execute(statement)
    contents = database.read_bytes()
    assert [contents.count(f"SYNTH-V9-{adapter}".encode()) for adapter, _ in adapters[1:]] == [1, 1, 1]
