import json
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.db import connect, initialize
from hub.demo import fixture_import, fixture_initialize
from hub.inventory.seed import import_seed
from hub.readers.fixture import demo_seed, packaged_settings
from hub.tests.support import CAPTURED, ORIGIN, cli, fixture_client, login, provision, seeded


def test_seed_validation_and_atomic_import(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "minimal")
    seed = demo_seed("minimal")
    invalid = [
        (seed.replace(b"site_id: demo", b"site_id: another"), "Seed site"),
        (seed.replace(b"sources: []", b"sources: [{target: demo.test}]"), "sources"),
        (seed.replace(b"sw-1/p3", b"sw-1/missing"), "Incompatible or absent endpoints"),
        (seed.replace(b"id: p4", b"id: p3"), "Duplicate component"),
        (seed.replace(b"sources: []", b"sources: []\nsources: []"), "unique strings"),
    ]
    with closing(connect(database)) as observer:
        for raw, expected in invalid:
            with pytest.raises(ValueError, match=expected):
                import_seed(database, raw, "fixture-operator", CAPTURED)
            assert observer.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0
            assert observer.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0
            assert tuple(observer.execute(
                "SELECT revision, inventory_populated, seed_sha256 FROM site"
            ).fetchone()) == (0, 0, None)

        fixture_import(database, "minimal", "fixture-operator")
        assert observer.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 3
        assert observer.execute("SELECT COUNT(*) FROM links").fetchone()[0] == 2
        assert tuple(observer.execute(
            "SELECT revision, inventory_populated, seed_sha256 FROM site"
        ).fetchone()) == (1, 1, sha256(seed).hexdigest())
        assert tuple(observer.execute(
            "SELECT actor_kind, actor_label, action, revision FROM audit_events"
        ).fetchone()) == ("host", "fixture-operator", "seed", 1)
        assert json.loads(observer.execute("SELECT after_json FROM audit_events").fetchone()[0]) == {
            "seed_sha256": sha256(seed).hexdigest(),
            "inventory_revision": "demo-001",
        }
        assert {row[0] for row in observer.execute("SELECT asset_id FROM audit_event_assets")} == {
            "host-1", "strip-1", "sw-1",
        }

    account = provision(database)
    with fixture_client(database, "minimal") as client:
        login(client, account)
        assert client.get("/api/v1/nodes").json()["nodes"][0]["id"] == "host-1"
    with pytest.raises(ValueError, match="already populated"):
        fixture_import(database, "minimal", "fixture-operator")


def test_empty_reads(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database)
    with fixture_client(database) as client:
        login(client, account)
        for route, key in (
            ("networking", "switches"), ("power", "pdus"), ("nodes", "nodes"), ("sources", "sources"),
        ):
            assert client.get("/api/v1/" + route).json()[key] == []


def test_runtime_refuses_nonpackaged_volume(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    initialize(database, "demo", "Another site", "other")
    with pytest.raises(ValueError, match="site or profile"):
        with fixture_client(database, "minimal"):
            pytest.fail("A mismatched volume reached the fixture app")


def test_runtime_accepts_an_explicit_same_site_seed(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "minimal")
    other_seed = demo_seed("minimal").replace(b"Bench workstation", b"Other workstation")
    seed_file = tmp_path / "inventory.yml"
    seed_file.write_bytes(other_seed)
    fixture_import(database, "minimal", "fixture-operator", seed_file)
    account = provision(database)
    with fixture_client(database, "minimal") as client:
        assert client.get("/api/v1/nodes").status_code == 401
        login(client, account)
        response = client.get("/api/v1/nodes")
        assert response.status_code == 200
        assert response.json()["nodes"][0]["name"] == "Other workstation"
        assert client.get("/api/v1/sources").json()["sources"] == []


def test_runtime_requires_exact_packaged_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = seeded(tmp_path)
    settings = tmp_path / "settings.json"
    monkeypatch.setenv("PORTSNPLUGS_FIXTURE", "dual")
    monkeypatch.setenv("PORTSNPLUGS_ORIGIN", ORIGIN)
    monkeypatch.delenv("PORTSNPLUGS_DEMO", raising=False)
    monkeypatch.setenv("PORTSNPLUGS_SETTINGS", str(settings))
    settings.write_bytes(packaged_settings("dual"))
    account = provision(database)
    with TestClient(create_app(database=database, schedule=False), base_url=ORIGIN) as client:
        login(client, account)
        response = client.get("/api/v1/nodes")
        assert response.status_code == 200
        assert {node["id"] for node in response.json()["nodes"]} == {"compute", "inventory-only"}
    # Without PORTSNPLUGS_SETTINGS the fixture runtime uses its packaged settings.
    monkeypatch.delenv("PORTSNPLUGS_SETTINGS")
    with TestClient(create_app(database=database, schedule=False), base_url=ORIGIN) as client:
        login(client, account)
        response = client.get("/api/v1/nodes")
        assert response.status_code == 200
        assert {node["id"] for node in response.json()["nodes"]} == {"compute", "inventory-only"}
        assert len(client.get("/api/v1/sources").json()["sources"]) == 5
    monkeypatch.setenv("PORTSNPLUGS_SETTINGS", str(settings))
    for altered in (packaged_settings("dual") + b"\n", packaged_settings("minimal")):
        settings.write_bytes(altered)
        with pytest.raises(ValueError, match="exact packaged synthetic settings"):
            with TestClient(create_app(database=database, schedule=False), base_url=ORIGIN):
                pytest.fail("Non-packaged settings reached the fixture app")


def test_cli_reports_file_refusals(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    repeated = cli(database, "init")
    assert repeated.returncode == 1
    assert repeated.stderr == f"Command refused: [Errno 17] File exists: '{database}'\n"
    missing = tmp_path / "missing.yaml"
    absent = cli(database, "seed", "--operator", "host-test", "--file", str(missing))
    assert absent.returncode == 1
    assert absent.stderr == f"Command refused: [Errno 2] No such file or directory: '{missing}'\n"
