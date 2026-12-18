from importlib.util import find_spec
from pathlib import Path

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts

from hub.app import create_app

PREFIX = "/api/v1/test-operator-controls"


def verify_isolation(app: FastAPI, root: Path) -> None:
    routes = {route.path for route in iter_route_contexts(app.routes) if route.path}
    assert {"/readyz", "/api/v1/power", "/api/machine/v1/sources", "/power"} <= routes
    assert not any(path == PREFIX or path.startswith(PREFIX + "/") for path in routes), "Synthetic route in stock application"
    assert not (root / "hub/tests").exists(), "Test modules in stock filesystem"
    static = root / "web/dist"
    assert (static / "index.html").is_file()
    assets = list((static / "assets").glob("*.js"))
    assert assets and all(asset.is_file() for asset in assets)
    for artifact in (static / "index.html", *assets):
        assert (
            "operator-controls" not in artifact.name and PREFIX.encode() not in artifact.read_bytes()
        ), "Synthetic browser entry in stock filesystem"


if __name__ == "__main__":
    root = Path("/app")
    assert find_spec("hub.tests") is None
    assert Path("/run/operator-controls.json").is_file()
    app = create_app(
        fixture="dual", origin="https://isolation.test", machine_enabled=True, static=root / "web/dist",
    )
    verify_isolation(app, root)
