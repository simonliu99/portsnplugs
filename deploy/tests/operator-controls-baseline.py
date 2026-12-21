import json
import os
import shutil
import subprocess
import sys
from hashlib import file_digest
import tarfile
from pathlib import Path

BASE = "55867725f088c759eb9390338e7f21f5a9372b42"
PROJECTION = """
import json
import sys
from pathlib import Path

from fastapi.routing import iter_route_contexts
from hub.app import create_app
from hub.db import MIGRATIONS

routes = []
for origin, machine in [('', False), ('https://stock.example.test', False), ('https://stock.example.test', True)]:
    app = create_app(fixture='dual', origin=origin, machine_enabled=machine, static=Path(sys.argv[1]))
    routes.append({
        'routes': sorted((r.path, sorted(r.methods or [])) for r in iter_route_contexts(app.routes) if r.path),
        'openapi': app.openapi(),
    })
print(json.dumps({'configurations': routes, 'migrations': [p.read_text() for p in MIGRATIONS]}, sort_keys=True))
"""


def output(command: list[str], root: Path, *, timeout: int = 30, **env: str) -> bytes:
    return subprocess.run(
        command, cwd=root, env=dict(os.environ, **env), stdout=subprocess.PIPE, timeout=timeout, check=True,
    ).stdout


def main(run: Path, static: Path) -> None:
    root = Path.cwd()
    base = run / "base"
    base.mkdir()
    archive = run / "base.tar"
    with archive.open("wb") as file:
        subprocess.run(
            ["git", "archive", BASE, "hub", "web", "deploy/Dockerfile", "fixtures"],
            stdout=file, timeout=20, check=True,
        )
    with tarfile.open(archive) as tree:
        tree.extractall(base, filter="data")
    expected = output([sys.executable, "-c", PROJECTION, str(static)], base, PYTHONPATH=str(base))
    current = output([sys.executable, "-c", PROJECTION, str(static)], root, PYTHONPATH=str(root))
    assert expected == current, "Stock route, OpenAPI or shipped migration drift"
    projection = json.loads(current)
    routes = projection["configurations"]
    assert len(routes) == 3 and all(len(app["routes"]) > 30 for app in routes)
    assert any(path.startswith("/api/machine/v1/") for path, _ in routes[-1]["routes"])
    assert not any(path.startswith("/api/machine/v1/") for path, _ in routes[0]["routes"])
    assert (base / "web/src/api.generated.ts").read_bytes() == (root / "web/src/api.generated.ts").read_bytes()
    assert (base / "deploy/Dockerfile").read_bytes() == (root / "deploy/Dockerfile").read_bytes()
    web = run / "base-web"
    (base / "web").rename(web)
    shutil.rmtree(web / "e2e")
    (web / "node_modules").symlink_to(root / "web/node_modules", target_is_directory=True)
    revision = output(["git", "rev-parse", "HEAD"], root).decode().strip()
    build = output(
        ["npm", "run", "build"], web, timeout=120,
        PORTSNPLUGS_PACKAGED="1", VCS_REF=revision, APP_VERSION="", SOURCE_URL="",
    )
    (run / "base-web.log").write_bytes(build)
    baseline_manifest = web / "dist/.vite/manifest.json"
    current_manifest = static / ".vite/manifest.json"

    def graph(path: Path) -> tuple[dict[str, object], dict[str, str]]:
        manifest = json.loads(path.read_bytes())
        assert manifest["index.html"]["isEntry"]
        digests = {}
        for entry in manifest.values():
            for name in (entry["file"], *entry.get("css", []), *entry.get("assets", [])):
                asset = path.parent.parent / name
                with asset.open("rb") as file:
                    digests[name] = file_digest(file, "sha256").hexdigest()
        assert digests
        return manifest, digests

    assert graph(baseline_manifest) == graph(current_manifest), "Stock compiled Vite graph or asset drift"
    for suffix in (".js", ".css"):
        assets = list((static / "assets").glob("*" + suffix))
        assert assets
        for asset in assets:
            assert b"test-operator-controls" not in asset.read_bytes()
    print(f"4 baseline controls passed at {BASE}: stock routes and OpenAPI, migrations, generated types, Vite graph")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
