import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from threading import Barrier

import pytest

from hub.audit import write as audit
from hub.db import connect
from hub.demo import fixture_initialize
from hub.tests.support import (
    INVENTORY,
    cli,
    fixture_client,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_inventory_http import endpoint, feed


def write_state(conn: sqlite3.Connection) -> tuple[list[tuple[object, ...]], ...]:
    return tuple(
        [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
        for table in (
            "site", "assets", "components", "links", "source_bindings", "audit_events", "audit_event_assets",
        )
    )


def test_competing_revisions_and_retry(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    barrier = Barrier(2, timeout=20)
    with fixture_client(database) as client, ThreadPoolExecutor() as pool:
        old = write_headers(client, login(client, account))

        def attempt(name: str) -> int:
            barrier.wait()
            response = client.post(INVENTORY + "/assets", headers=old, json={"kind": "ups", "name": name})
            return int(response.status_code)

        assert sorted(pool.map(attempt, ("First UPS", "Second UPS"), timeout=25)) == [201, 412]
        duplicate = client.post(INVENTORY + "/assets", headers=old, json={"kind": "ups", "name": "Retry"})
        assert duplicate.status_code == 412
    with closing(connect(database)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 1
        assert conn.execute("SELECT revision FROM site").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE revision = 1").fetchone()[0] == 1


def test_invalid_changes_and_failed_audit_roll_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    with fixture_client(database) as client, closing(connect(database)) as conn:
        headers = write_headers(client, login(client, account))
        initial = write_state(conn)
        attempts = [
            ("POST", "/assets", {"kind": "ups", "name": True}, 422),
            ("POST", "/assets", {"kind": "ups", "name": "UPS", "secret": token_hex(24)}, 422),
            ("PATCH", "/assets/compute", {"name": None}, 422),
            ("PATCH", "/assets/compute", {"retire": 1}, 422),
            ("POST", "/assets/fabric/components", {"kind": "psu", "label": "Wrong parent"}, 422),
            ("POST", "/assets/strip-a/components", {"kind": "outlet", "label": "Dangling", "bank_id": "missing"}, 404),
            ("POST", "/assets/strip-a/components", {"kind": "outlet", "label": "Bad bank", "bank_id": "o1"}, 422),
            ("POST", "/links", feed(endpoint("strip-a", "o2"), endpoint("compute", "missing")), 404),
            ("POST", "/links", feed(endpoint("strip-a", "o2"), endpoint("compute", "eth0")), 422),
            ("POST", "/links", {**feed(endpoint("strip-a", "o2"), endpoint("compute", "ps1")), "confirmed": 1}, 422),
            ("PATCH", "/links/power-compute-b", {"end": 1}, 422),
            ("POST", "/links", feed(endpoint("strip-a", "o2"), endpoint("compute", "ps1")), 409),
            ("PATCH", "/links/power-compute-b", feed(endpoint("strip-b", "o2"), endpoint("compute", "ps1")), 409),
        ]
        for method, suffix, payload, expected in attempts:
            result = client.request(method, INVENTORY + suffix, headers=headers, json=payload)
            assert result.status_code == expected, (suffix, result.text)
            assert write_state(conn) == initial

        def fail(*args: object, **kwargs: object) -> None:
            raise sqlite3.OperationalError("Synthetic audit write failure")

        with monkeypatch.context() as patch:
            patch.setattr(audit, "append", fail)
            body = feed(endpoint("strip-b", "o2"), endpoint("compute", "ps2"))
            refused = client.patch(INVENTORY + "/links/power-compute-b", headers=headers, json=body)
            assert refused.status_code == 503
        assert write_state(conn) == initial
        succeeds = client.patch(INVENTORY + "/links/power-compute-b", headers=headers, json=body)
        assert succeeds.status_code == 200
        replacement = succeeds.json()["id"]
        assert list(conn.execute("SELECT id FROM links WHERE id = 'power-compute-b' AND ended_at IS NOT NULL"))
        assert list(conn.execute("SELECT id FROM links WHERE id = ? AND ended_at IS NULL", (replacement,)))
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE revision = 2").fetchone()[0] == 1


def test_component_retirement_preserves_history(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    with fixture_client(database) as client, closing(connect(database)) as conn:
        security = login(client, account)
        retired = client.patch(
            INVENTORY + "/assets/strip-a/components/b1", headers=write_headers(client, security),
            json={"retire": True},
        )
        assert retired.status_code == 200
        assert conn.execute("SELECT COUNT(*) FROM components WHERE asset_id = 'strip-a' AND retired_at IS NOT NULL").fetchone()[0] == 3
        inventory = client.get(INVENTORY).json()
        ended = next(link for link in inventory["links"] if link["id"] == "power-compute-a")
        assert ended["ended_at"] is not None
        assert ended["source_revision"] == "dual-001"
        pdus = client.get("/api/v1/power").json()["pdus"]
        assert next(pdu for pdu in pdus if pdu["asset"]["id"] == "strip-a")["banks"] == []
        associations = {
            row[0] for row in conn.execute(
                "SELECT asset_id FROM audit_event_assets JOIN audit_events ON id = event_id WHERE revision = 2",
            )
        }
        assert associations == {"compute", "strip-a"}
        for statement in (
            "UPDATE audit_events SET action = 'changed' WHERE revision = 2",
            "DELETE FROM audit_events WHERE revision = 2",
            "DELETE FROM audit_event_assets WHERE asset_id = 'strip-a'",
            "UPDATE audit_event_assets SET asset_id = 'strip-b' WHERE asset_id = 'strip-a'",
        ):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(statement)


def test_seed_refused_after_only_asset_retired_and_restarted(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "minimal")
    account = provision(database, "editor")
    with fixture_client(database, "minimal") as client:
        security = login(client, account)
        made = client.post(
            INVENTORY + "/assets", headers=write_headers(client, security),
            json={"kind": "node", "name": "Only node"},
        )
        assert made.status_code == 201
        identity = made.json()["id"]
        retired = client.patch(
            INVENTORY + "/assets/" + identity, headers=write_headers(client, security), json={"retire": True},
        )
        assert retired.status_code == 200
        token = client.cookies.get("__Host-pp-session")
    with fixture_client(database, "minimal") as restarted, closing(connect(database)) as conn:
        assert restarted.get("/api/v1/nodes", headers={"Cookie": f"__Host-pp-session={token}"}).json()["nodes"] == []
        before = write_state(conn)
        result = cli(database, "seed", "--operator", "host-test", fixture="minimal")
        assert result.returncode == 1 and "already populated" in result.stderr
        assert write_state(conn) == before
        assert tuple(conn.execute("SELECT revision, inventory_populated, seed_sha256 FROM site").fetchone()) == (2, 1, None)
        assert conn.execute("SELECT retired_at FROM assets WHERE id = ?", (identity,)).fetchone()[0]
