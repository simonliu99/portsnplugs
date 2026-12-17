import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from secrets import token_hex

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.auth.store import create_account
from hub.db import initialize
from hub.demo import fixture_import, fixture_initialize
from hub.inventory.seed import import_seed
from hub.models import Role, utc_now
from hub.readers.refresh import Clock

CAPTURED = datetime(2026, 12, 5, 12, tzinfo=UTC)
ORIGIN = "https://portsnplugs.test"
INVENTORY = "/api/v1/inventory"
LIVE_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "live"


class TestClock:
    __test__ = False

    def __init__(self) -> None:
        self.now = CAPTURED + timedelta(seconds=1)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


@dataclass(frozen=True)
class Account:
    username: str
    password: str


NAME_GROUPS = 32


def name_group(username: str) -> int:
    """Test reference for a username's sign-in group, independent of the hub's own selector."""
    return int.from_bytes(sha256(username.encode("utf-8")).digest(), "big") % NAME_GROUPS


def name_bucket(username: str) -> str:
    return f"name:{name_group(username)}"


def shard_name(prefix: str, index: int) -> str:
    """Return the first name `<prefix>-<n>` whose sign-in group is `index`."""
    assert 0 <= index < NAME_GROUPS
    suffix = 0
    while name_group(f"{prefix}-{suffix}") != index:
        suffix += 1
    return f"{prefix}-{suffix}"


def provision(database: Path, role: Role = "viewer", *, username: str | None = None) -> Account:
    account = Account(username if username is not None else "test-" + token_hex(8), token_hex(24))
    create_account(database, account.username, role, account.password, "fixture-operator", utc_now())
    return account


def login(client: TestClient, account: Account) -> dict[str, str]:
    origin = str(client.base_url).rstrip("/")
    bootstrap = client.get("/auth/bootstrap")
    assert bootstrap.status_code == 200
    response = client.post(
        "/auth/login", headers={"Origin": origin, "X-CSRF-Token": bootstrap.json()["csrf_token"]},
        json={"username": account.username, "password": account.password},
    )
    assert response.status_code == 200, response.text
    return {"Origin": origin, "X-CSRF-Token": response.json()["csrf_token"]}


def write_headers(client: TestClient, security: dict[str, str]) -> dict[str, str]:
    response = client.get(INVENTORY)
    assert response.status_code == 200, response.text
    assert response.headers["etag"] == f'"inventory-{response.json()["revision"]}"'
    return {**security, "If-Match": response.headers["etag"]}


def fixture_client(database: Path, fixture: str = "dual", *, clock: Clock = utc_now) -> TestClient:
    return TestClient(
        create_app(database=database, fixture=fixture, origin=ORIGIN, clock=clock, schedule=False),
        base_url=ORIGIN,
    )


def mounted_api(app: FastAPI, methods: set[str]) -> set[tuple[str, str]]:
    return {
        (method, route.path) for route in iter_route_contexts(app.routes)
        if route.path and route.path.startswith("/api/v1/")
        for method in (route.methods or set()) & methods
    }


def seeded(directory: Path, demo: str = "dual") -> Path:
    database = directory / "inventory.db"
    fixture_initialize(database, demo)
    fixture_import(database, demo, "fixture-operator")
    return database


def live_seeded(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    database, site = directory / "inventory.db", directory / "site.json"
    raw = (LIVE_FIXTURES / "site.json").read_bytes()
    site.write_bytes(raw)
    site.chmod(0o644)
    settings = json.loads(raw)
    profile = f"live:{settings['site_id']}"
    initialize(database, settings["site_id"], settings["name"], profile)
    import_seed(
        database, (LIVE_FIXTURES / "seed.yaml").read_bytes(), "fixture-operator", CAPTURED,
        expected_profile=profile,
    )
    return database, site


def live_client(database: Path, clock: Clock, *, site: Path) -> TestClient:
    return TestClient(
        create_app(database=database, site=site, origin=ORIGIN, clock=clock, schedule=False),
        base_url=ORIGIN,
    )


def cli_argv(database: Path, *arguments: str, fixture: str = "dual") -> list[str]:
    return [sys.executable, "-m", "hub.cli", "--database", str(database), "--fixture", fixture, *arguments]


def live_cli_argv(database: Path, site: Path, *arguments: str) -> list[str]:
    return [sys.executable, "-m", "hub.cli", "--database", str(database), "--site", str(site), *arguments]


def cli(
    database: Path, *arguments: str, fixture: str = "dual", password: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cli_argv(database, *arguments, fixture=fixture),
        input=password + "\n" if password is not None else "",
        capture_output=True, text=True, timeout=30, check=False,
    )
