import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
import yaml

from hub import serve
from hub.live import LiveVolume, load_site
from hub.tests.support import (
    INVENTORY,
    TestClock,
    cli,
    live_cli_argv,
    live_client,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_export import portable_rows

REPOSITORY = Path(__file__).resolve().parents[2]
PACKAGED = REPOSITORY / "fixtures" / "generic" / "site.json"
IMAGE_PATH = "/app/fixtures/generic/site.json"
MISMATCH = "Command refused: Seed site does not match the database\n"


def site_copy(directory: Path) -> Path:
    copy = directory / "site.json"
    copy.write_bytes(PACKAGED.read_bytes())
    copy.chmod(0o644)
    return copy


def run(*argv: str, status: int = 0) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, cwd=REPOSITORY, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == status, result.stderr
    return result


def rows(database: Path) -> dict[str, list[tuple[object, ...]]]:
    with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as conn:
        return portable_rows(conn)


def test_packaged_generic_site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    copy = site_copy(tmp_path)
    live = LiveVolume(load_site(copy))
    assert (live.site.site_id, live.site.name, live.site.sources, live.profile) == ("site", "Site", {}, "live:site")

    # Existing generic volumes are stamped with this site ID, profile and in-image path.
    compose = yaml.safe_load((REPOSITORY / "deploy" / "compose.yaml").read_text())
    assert compose["services"]["hub"]["environment"] == {"PORTSNPLUGS_SITE": IMAGE_PATH}
    dockerfile = (REPOSITORY / "deploy" / "Dockerfile").read_text().splitlines()
    assert "COPY fixtures /app/fixtures" in dockerfile
    assert f"RUN chmod 0644 {IMAGE_PATH}" in dockerfile

    database = tmp_path / "data" / "inventory.db"
    monkeypatch.setenv("PORTSNPLUGS_SITE", str(copy))
    monkeypatch.setenv("PORTSNPLUGS_FIXTURE", "")
    serve.ensure_volume(database)
    with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as conn:
        assert tuple(conn.execute("SELECT id, name, profile, revision FROM site").fetchone()) == (
            "site", "Site", "live:site", 0,
        )
        assert conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0


def test_generic_imports_by_site_id(tmp_path: Path) -> None:
    copy = site_copy(tmp_path)
    source = tmp_path / "source" / "inventory.db"
    run(*live_cli_argv(source, copy, "init"))
    account = provision(source, "editor")
    with live_client(source, TestClock(), site=copy) as client:
        headers = write_headers(client, login(client, account))
        created = client.post(INVENTORY + "/assets", headers=headers, json={"kind": "ups", "name": "Rack UPS"})
        assert created.status_code == 201, created.text
    exported = tmp_path / "generic.yaml"
    run(*live_cli_argv(source, copy, "export", "--operator", "fixture-operator", "--file", str(exported)))
    assert yaml.safe_load(exported.read_text())["site_id"] == "site"

    destination = tmp_path / "destination" / "inventory.db"
    run(*live_cli_argv(destination, copy, "init"))
    run(*live_cli_argv(destination, copy, "seed", "--operator", "fixture-operator", "--file", str(exported)))
    source_rows, destination_rows = rows(source), rows(destination)
    assert source_rows["assets"] and source_rows == destination_rows
    assert destination_rows["site"] == [("site", "Site")]

    demo = seeded(tmp_path / "demo")
    demo_export = tmp_path / "demo-dual.yaml"
    exported_demo = cli(demo, "export", "--operator", "fixture-operator", "--file", str(demo_export))
    assert exported_demo.returncode == 0, exported_demo.stderr
    for number, seed in enumerate((REPOSITORY / "fixtures" / "seeds" / "dual.yaml", demo_export)):
        fresh = tmp_path / f"refused-{number}" / "inventory.db"
        run(*live_cli_argv(fresh, copy, "init"))
        refused = run(
            *live_cli_argv(fresh, copy, "seed", "--operator", "fixture-operator", "--file", str(seed)), status=1,
        )
        assert refused.stderr == MISMATCH
        assert rows(fresh)["assets"] == []
