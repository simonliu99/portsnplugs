from contextlib import closing
from importlib.util import find_spec
from pathlib import Path

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts

from hub.app import create_app
from hub.backup import require_staged_schema
from hub.db import MIGRATIONS, connect

PREFIX = "/api/v1/test-operator-controls"
MARKERS = (PREFIX.encode(), b"e2e/operator-controls")


def verify_catalog(database: Path) -> None:
    with closing(connect(database, read_only=True)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS), "Database is not at the shipped schema"
        try:
            require_staged_schema(conn)
        except ValueError as error:
            raise AssertionError("Database catalog differs from the shipped schema") from error
        names = [row[0] for row in conn.execute("SELECT name FROM sqlite_schema")]
        assert not any("test_control" in name for name in names), "Synthetic table in the shipped schema"


def verify_isolation(app: FastAPI, root: Path, database: Path) -> None:
    routes = {route.path for route in iter_route_contexts(app.routes) if route.path}
    assert {"/readyz", "/api/v1/power", "/api/machine/v1/sources", "/power"} <= routes
    assert not any(path == PREFIX or path.startswith(PREFIX + "/") for path in routes), "Synthetic route in stock application"
    assert not (root / "hub/tests").exists(), "Test modules in stock filesystem"
    verify_catalog(database)
    static = root / "web/dist"
    assert (static / "index.html").is_file()
    assets = list((static / "assets").glob("*.js"))
    assert assets and all(asset.is_file() for asset in assets)
    for artifact in static.rglob("*"):
        if artifact.is_dir():
            continue
        content = artifact.read_bytes()
        assert (
            "operator-controls" not in str(artifact.relative_to(static)) and not any(marker in content for marker in MARKERS)
        ), "Synthetic browser entry in stock filesystem"


if __name__ == "__main__":
    root = Path("/app")
    assert find_spec("hub.tests") is None
    assert Path("/run/operator-controls.json").is_file()
    app = create_app(
        fixture="dual", origin="https://isolation.test", machine_enabled=True, static=root / "web/dist",
    )
    verify_isolation(app, root, Path("/data/inventory.db"))
    print("Packaged routes, database catalog and served files checked")
