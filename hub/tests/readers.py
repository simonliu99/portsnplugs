"""Shared harness for reader source cases: an empty live site, an editor, simulators and the scheduler."""

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.db import connect, initialize, transaction
from hub.live import LiveVolume, load_site
from hub.readers import store
from hub.readers.claims import SourceClaims
from hub.readers.egress import Address
from hub.readers.refresh import Refresh, live_plan
from hub.readers.vault import Vault
from hub.tests.sim.nut import DEFAULT_SERIAL, NutSimulator
from hub.tests.support import ORIGIN, Account, TestClock, login, provision

READERS = "/api/v1/reader-sources"
SITE_ID = "example-readers"
TABLES = (
    "site", "assets", "components", "lag_members", "links", "audit_events", "audit_event_assets",
    "source_bindings", "observations", "reader_sources",
)


def allow_any(_address: Address) -> bool:
    return True


def reader_site(directory: Path, sources: list[dict[str, Any]] | None = None) -> tuple[Path, Path]:
    """An initialized live volume with an empty inventory and a site file with the given sources."""
    directory.mkdir(parents=True, exist_ok=True)
    database, site = directory / "inventory.db", directory / "site.json"
    site.write_text(json.dumps({
        "format": "portsnplugs.live-site/1", "site_id": SITE_ID, "name": "Example Reader Site",
        "sources": sources or [],
    }))
    site.chmod(0o644)
    initialize(database, SITE_ID, "Example Reader Site", f"live:{SITE_ID}")
    return database, site


def dump(database: Path) -> dict[str, list[tuple[object, ...]]]:
    with closing(connect(database)) as conn:
        return {table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")] for table in TABLES}


def query(database: Path, sql: str, *parameters: object) -> list[sqlite3.Row]:
    with closing(connect(database)) as conn:
        return conn.execute(sql, parameters).fetchall()


@dataclass
class Simulators:
    """Starts simulators for one case and records every one a module started."""

    log: list[NutSimulator]
    started: list[NutSimulator] = field(default_factory=list)

    def __call__(self, *, port: int = 0, **options: Any) -> NutSimulator:
        simulator = NutSimulator(**options).start(port=port)
        self.started.append(simulator)
        self.log.append(simulator)
        return simulator


@pytest.fixture(scope="module")
def simulator_log() -> list[NutSimulator]:
    return []


@pytest.fixture
def nut_servers(simulator_log: list[NutSimulator]) -> Iterator[Simulators]:
    simulators = Simulators(simulator_log)
    yield simulators
    for simulator in simulators.started:
        simulator.close()
    assert not any(simulator.serving for simulator in simulators.started), "A NUT simulator is still serving"


@dataclass
class ReaderCase:
    database: Path
    site: Path
    clock: TestClock
    editor: Account
    nut: Simulators

    @property
    def key_file(self) -> Path:
        return self.database.parent.parent / "snmpv3" / "key"

    def keys(self) -> Vault:
        keys = Vault(self.key_file)
        keys.load(SITE_ID)
        return keys

    def app(self, *, egress: Callable[[Address], bool] = allow_any, schedule: bool = False) -> TestClient:
        return TestClient(
            create_app(
                database=self.database, site=self.site, origin=ORIGIN, clock=self.clock, schedule=schedule,
                egress=egress, snmpv3_key=self.key_file,
            ),
            base_url=ORIGIN,
        )

    def nut_at(self, port: int) -> NutSimulator:
        return self.nut(port=port)

    def signed_in(self, client: TestClient, account: Account | None = None) -> dict[str, str]:
        return login(client, account or self.editor)

    def refresh(self) -> Refresh:
        volume = LiveVolume(load_site(self.site))
        return Refresh(
            self.database, volume, claims=SourceClaims(), clock=self.clock,
            plan=live_plan(self.database, volume, store.READERS, self.keys()),
        )

    def scheduled(self) -> list[str]:
        with closing(connect(self.database)) as conn, transaction(conn):
            return [source_id for source_id, _, _ in store.scheduled(conn)]

    def dispatch(self, source_id: str) -> store.Dispatch | None:
        with closing(connect(self.database)) as conn, transaction(conn):
            return store.load_dispatch(conn, source_id, self.keys())


def body(simulator: NutSimulator, **changes: Any) -> dict[str, Any]:
    return {
        "adapter": "nut", "name": "Synthetic UPS", "host": "127.0.0.1", "port": simulator.port,
        "options": {"ups_name": simulator.ups}, "interval_seconds": 30, "timeout_seconds": 5,
        "freshness_seconds": 120, **changes,
    }


def create(client: TestClient, security: dict[str, str], simulator: NutSimulator, **changes: Any) -> dict[str, Any]:
    response = client.post(READERS, headers=security, json=body(simulator, **changes))
    assert response.status_code == 201, response.text
    result: dict[str, Any] = response.json()
    return result


def enable(
    client: TestClient, security: dict[str, str], source_id: str, revision: int,
    identity: str | None = DEFAULT_SERIAL, expected: int = 200,
) -> dict[str, Any]:
    response = client.post(
        f"{READERS}/{source_id}/enable", headers={**security, "If-Match": f'"reader-{revision}"'},
        json={"identity": identity} if identity is not None else None,
    )
    assert response.status_code == expected, response.text
    result: dict[str, Any] = response.json()
    return result


def change(
    client: TestClient, security: dict[str, str], source_id: str, revision: int, **settings: Any,
) -> dict[str, Any]:
    response = client.patch(
        f"{READERS}/{source_id}", headers={**security, "If-Match": f'"reader-{revision}"'}, json=settings,
    )
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


@pytest.fixture
def readers(tmp_path: Path, nut_servers: Simulators) -> ReaderCase:
    database, site = reader_site(tmp_path / "site")
    return ReaderCase(database, site, TestClock(), provision(database, "editor"), nut_servers)


def observation(database: Path, source_id: str) -> sqlite3.Row | None:
    rows = query(
        database,
        """
        SELECT o.* FROM observations o JOIN source_bindings b ON b.id = o.source_id AND b.generation = o.generation
        WHERE o.source_id = ?
        """,
        source_id,
    )
    return rows[0] if rows else None


def write(database: Path, sql: str, *parameters: object) -> None:
    with closing(connect(database)) as conn, transaction(conn, write=True):
        conn.execute(sql, parameters)
