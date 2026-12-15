import json
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.db import MIGRATIONS, connect, migrate, transaction
from hub.demo import fixture_initialize
from hub.tests.compat import materialize
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    TestClock,
    fixture_client,
    live_cli_argv,
    live_client,
    login,
    provision,
    write_headers,
)
from hub.tests.test_generic_site import site_copy

SITE = "/api/v1/site"
AUDIT = "/api/v1/audit"
IMPORT = INVENTORY + "/import"
DRAFT = {"name": "Synthetic lab", "description": "Network and power inventory"}


def snapshot(database: Path, *tables: str) -> dict[str, list[tuple[object, ...]]]:
    with closing(connect(database)) as conn:
        return {table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                for table in tables}


def test_site_settings_persist_and_audit(tmp_path: Path) -> None:
    config = site_copy(tmp_path)
    database = tmp_path / "inventory.db"
    result = subprocess.run(live_cli_argv(database, config, "init"), capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    editor = provision(database, "editor")
    tables = ("assets", "components", "lag_members", "links", "source_bindings", "observations")
    before = snapshot(database, *tables)
    original = {"name": "Site", "description": ""}
    with live_client(database, TestClock(), site=config) as client:
        auth = login(client, editor)
        assert client.get(SITE).json() == {"id": "site", **original, "revision": 0, "import_available": True}
        for revision, draft in enumerate((DRAFT, {**DRAFT, "description": ""}), start=1):
            result = client.patch(SITE, headers=write_headers(client, auth), json={
                "name": f" {draft['name']} ", "description": f" {draft['description']} ",
            })
            assert result.status_code == 200, result.text
            response = client.get(SITE)
            assert result.headers["etag"] == response.headers["etag"] == f'"inventory-{revision}"'
            assert response.json() == {"id": "site", **draft, "revision": revision, "import_available": True}
            events = [event for event in client.get(AUDIT).json()["events"] if event["action"] == "site.update"]
            assert len(events) == revision
            event = events[0]
            assert event["revision"] == revision
            assert event["subject"] == {"kind": "site", "id": "site"}
            assert event["actor"]["kind"] == "account" and event["actor"]["label"] == editor.username
            with closing(connect(database)) as conn:
                assert event["actor"]["id"] == conn.execute("SELECT id FROM accounts").fetchone()[0]
            assert event["before"] == original and event["after"] == draft
            original = draft
        # Persist a nonempty description across the restart as well as exercising the clear above.
        assert client.patch(SITE, headers=write_headers(client, auth), json=DRAFT).status_code == 200
    with live_client(database, TestClock(), site=config) as client:
        login(client, editor)
        assert client.get(SITE).json() == {"id": "site", **DRAFT, "revision": 3, "import_available": True}
        assert client.get("/api/v1/sources").json()["site"] == {"id": "site", **DRAFT, "revision": 3}
    assert snapshot(database, *tables) == before
    with closing(connect(database)) as conn:
        assert tuple(conn.execute("SELECT id, profile, inventory_populated, seed_sha256 FROM site").fetchone()) == (
            "site", "live:site", 0, None,
        )


def test_site_description_upgrades_existing_volume(tmp_path: Path) -> None:
    database = materialize("v3-observed", tmp_path)
    tables = ("assets", "components", "lag_members", "links", "source_bindings", "observations")
    with closing(connect(database)) as conn, transaction(conn, write=True):
        migrate(conn, 3, target=5)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
        assert "description" not in {row["name"] for row in conn.execute("PRAGMA table_info(site)")}
        original = tuple(conn.execute("SELECT * FROM site").fetchone())
        assert original[-1] is not None
    before = snapshot(database, *tables)
    app = create_app(database=database, fixture="dual", origin=ORIGIN, schedule=False, announce=lambda _line: None)
    with TestClient(app, base_url=ORIGIN) as client:
        editor = provision(database, "editor")
        auth = login(client, editor)
        assert client.get(SITE).json() == {
            "id": "demo-dual", "name": "Dual Feed Demo", "description": "", "revision": 1, "import_available": False,
        }
        assert client.patch(SITE, headers=write_headers(client, auth), json=DRAFT).status_code == 200
        with closing(connect(database)) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
            assert tuple(conn.execute("SELECT id, profile, inventory_populated, seed_sha256 FROM site").fetchone()) == (
                original[1], original[3], original[5], original[6],
            )
            assert conn.execute("SELECT count(*) FROM components WHERE device_key IS NOT NULL").fetchone()[0] == 0
            components = [tuple(row) for row in conn.execute(
                "SELECT asset_id, id, kind, label, bank_id, retired_at FROM components ORDER BY rowid"
            )]
        after = snapshot(database, *tables)
        assert {**after, "components": components} == before


def import_fixture() -> bytes:
    return json.dumps({
        "schema_version": 2, "site_id": "demo-dual", "profile": "demo:dual", "site_name": "Export source",
        "inventory_revision": "export-4", "assets": [{"id": "ups-1", "kind": "ups", "name": "Fixture UPS"}],
        "links": [],
    }).encode()


@pytest.mark.parametrize("method", ["PATCH", "POST"])
def test_new_mutation_guards(tmp_path: Path, method: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor, viewer = provision(database, "editor"), provision(database)
    path, raw, media = (SITE, json.dumps(DRAFT).encode(), "application/json") if method == "PATCH" else (
        IMPORT, import_fixture(), "application/octet-stream",
    )

    def send(client: TestClient, headers: dict[str, str], status: int) -> None:
        response = client.request(method, path, headers={**headers, "Content-Type": media}, content=raw)
        assert response.status_code == status, response.text

    with fixture_client(database) as admin, fixture_client(database) as reader, fixture_client(database) as anon:
        write = login(admin, editor)
        read = login(reader, viewer)
        headers = write_headers(admin, write)
        assert anon.get(SITE).status_code == 401
        assert reader.get(SITE).status_code == 200
        send(anon, headers, 401)
        send(reader, {**read, "If-Match": headers["If-Match"]}, 403)
        send(admin, {**headers, "Origin": "https://other.example.test"}, 403)
        send(admin, {**headers, "X-CSRF-Token": "wrong"}, 403)
        send(admin, write, 428)
        assert admin.get(SITE).json()["revision"] == 0
        updated = admin.patch(SITE, headers=headers, json=DRAFT)
        assert updated.status_code == 200, updated.text
        send(admin, headers, 412)
        assert admin.get(SITE).json()["import_available"] is True
        headers = write_headers(admin, write)
        send(admin, headers, 200 if method == "PATCH" else 201)
        assert admin.get(SITE).json()["revision"] == 2
        created = admin.post(INVENTORY + "/assets", headers=write_headers(admin, write), json={
            "kind": "ups", "name": "Another UPS",
        })
        assert created.status_code == 201, created.text
        send(admin, {**headers, "If-Match": '"inventory-2"'}, 412)
        assert admin.get(SITE).json()["revision"] == 3


@pytest.mark.parametrize("fields", [
    {"name": " "}, {"name": "rejected-marker" * 20}, {"description": "rejected-marker" * 40},
    {"name": ["rejected-marker"]}, {"description": {"rejected-marker": 1}}, {"id": "rejected-marker"},
])
def test_site_draft_validation(tmp_path: Path, fields: dict[str, object]) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client:
        headers = write_headers(client, login(client, editor))
        before = snapshot(database, "site", "audit_events")
        response = client.patch(SITE, headers=headers, json={**DRAFT, **fields})
        assert response.status_code == 422
        assert response.json() == {"detail": [{"type": "invalid_request", "loc": ["body"], "msg": "Invalid request"}]}
        assert snapshot(database, "site", "audit_events") == before


def test_site_audit_failure_rolls_back(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client, closing(connect(database)) as conn:
        headers = write_headers(client, login(client, editor))
        before = snapshot(database, "site", "audit_events", "audit_event_assets")
        conn.execute("""
            CREATE TRIGGER refuse_site_update BEFORE INSERT ON audit_events WHEN NEW.action = 'site.update'
            BEGIN SELECT RAISE(ABORT, 'Synthetic audit fault'); END
        """)
        response = client.patch(SITE, headers=headers, json=DRAFT)
        assert response.status_code == 503
        assert response.json() == {"detail": "Inventory change could not be committed"}
        assert snapshot(database, "site", "audit_events", "audit_event_assets") == before
        conn.execute("DROP TRIGGER refuse_site_update")
        assert client.patch(SITE, headers=headers, json=DRAFT).status_code == 200


def test_legacy_seed_uses_file_site_name_after_web_rename(tmp_path: Path) -> None:
    config = site_copy(tmp_path)
    database = tmp_path / "inventory.db"
    result = subprocess.run(live_cli_argv(database, config, "init"), capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    editor = provision(database, "editor")
    with live_client(database, TestClock(), site=config) as client:
        headers = write_headers(client, login(client, editor))
        assert client.patch(SITE, headers=headers, json=DRAFT).status_code == 200
        seed = tmp_path / "legacy.yaml"
        seed.write_text("""
schema_version: 1
site_id: site
site_name: Legacy file name
inventory_revision: legacy-test
assets: [{id: ups-1, name: Legacy UPS, kind: ups}]
links: []
""")
        result = subprocess.run(
            live_cli_argv(database, config, "seed", "--file", str(seed), "--operator", "fixture-operator"),
            capture_output=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert client.get(SITE).json() == {
            "id": "site", "name": "Legacy file name", "description": DRAFT["description"], "revision": 2,
            "import_available": False,
        }
        event = client.get(AUDIT).json()["events"][0]
        assert event["action"] == "seed" and event["before"] is None and event["revision"] == 2
        assert set(event["after"]) == {"seed_sha256", "inventory_revision"}
