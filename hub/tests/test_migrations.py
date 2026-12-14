import sqlite3
import subprocess
import sys
import tarfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest

from hub.db import MIGRATIONS, connect
from hub.demo import fixture_open
from hub.tests.support import INVENTORY, cli, fixture_client, login, provision, write_headers

PR1 = "bcc4294e3c50cfea707b0b67b31acaf1e30f0611"
V3 = "30957f8a489396975c1e18756b286c5834e641a2"


def archive_hub(directory: Path, revision: str, label: str) -> Path:
    archive = directory / f"{label}.tar"
    with archive.open("wb") as file:
        subprocess.run(
            ["git", "archive", revision, "hub", "fixtures"],
            stdout=file, check=True, timeout=30,
        )
    source = directory / label
    source.mkdir()
    with tarfile.open(archive) as tree:
        tree.extractall(source, filter="data")
    return source


def build_pr1_database(directory: Path) -> Path:
    source = archive_hub(directory, PR1, "pr1")
    database = directory / "pr1.db"
    subprocess.run(
        [
            sys.executable, "-c",
            """
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

from hub.demo import demo_import, demo_initialize, demo_open
from hub.readers.refresh import Refresh

database = Path(sys.argv[1])
demo_initialize(database, "dual")
demo_import(database, "dual", "fixture-operator")
refresh = Refresh(database, demo_open(database, "dual"),
                  clock=lambda: datetime(2026, 12, 5, 12, 0, 1, tzinfo=UTC))

async def collect():
    refresh.tick()
    await refresh.drain()

asyncio.run(collect())
""",
            str(database),
        ],
        cwd=source, check=True, timeout=30,
    )
    return database


def test_pr1_database_upgrades_and_retains_history(tmp_path: Path) -> None:
    database = build_pr1_database(tmp_path)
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
    source = archive_hub(tmp_path, V3, "v3")
    database = tmp_path / "v3.db"
    subprocess.run(
        [
            sys.executable, "-c",
            """
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

from hub.demo import fixture_import, fixture_initialize, fixture_open
from hub.readers.refresh import Refresh

database = Path(sys.argv[1])
fixture_initialize(database, "dual")
fixture_import(database, "dual", "fixture-operator")
refresh = Refresh(database, fixture_open(database, "dual"),
                  clock=lambda: datetime(2026, 12, 5, 12, 0, 1, tzinfo=UTC))

async def collect():
    refresh.tick()
    await refresh.drain()

asyncio.run(collect())
""",
            str(database),
        ],
        cwd=source, check=True, timeout=30,
    )
    bindings = "SELECT id, asset_id, object_id, generation, suspended, restore_inhibited FROM source_bindings ORDER BY id"
    observations = "SELECT * FROM observations ORDER BY source_id"
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        prior_bindings = [tuple(row) for row in conn.execute(bindings)]
        prior_observations = [tuple(row) for row in conn.execute(observations)]
        assert prior_bindings and len(prior_bindings) == len(prior_observations)
    fixture_open(database, "dual")
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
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


def test_migration_fails_closed_and_rolls_back(tmp_path: Path) -> None:
    database = build_pr1_database(tmp_path)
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
