import errno
import hashlib
import importlib
import os
import stat
import subprocess
import sys
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.testclient import TestClient

from hub import db
from hub.app import create_app
from hub.auth.http import Origin, canonical_origin
from hub.db import connect, initialize, open_site
from hub.demo import fixture_initialize
from hub.live import LiveVolume, load_site
from hub.tests.compat import FIXTURES as COMPAT
from hub.tests.compat import load
from hub.tests.support import ORIGIN, provision

REPOSITORY = Path(__file__).resolve().parents[2]
GENERIC_SITE = REPOSITORY / "fixtures" / "generic" / "site.json"
RESTORE_MESSAGE = "Volume contains an interrupted restore; use a fresh volume"


def launcher() -> ModuleType:
    # Imported per test so the initializer tests also run against a revision without the launcher.
    return importlib.import_module("hub.serve")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def header_version(path: Path) -> int:
    # Read user_version from the file header so the check opens no SQLite connection.
    with path.open("rb") as file:
        file.seek(60)
        return int.from_bytes(file.read(4), "big")


def site_row(database: Path) -> tuple[object, ...]:
    # A read-only connection would leave WAL sidecars behind for the directory checks.
    with closing(connect(database)) as conn:
        return tuple(conn.execute("SELECT id, name, profile, revision FROM site").fetchone())


def generic_copy(directory: Path) -> Path:
    copy = directory / "site.json"
    copy.write_bytes(GENERIC_SITE.read_bytes())
    copy.chmod(0o644)
    return copy


def leftovers(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir() if entry.name.startswith(".inventory.db.init-"))


def clean_environment(monkeypatch: pytest.MonkeyPatch, database: Path) -> None:
    for name in (
        "PORTSNPLUGS_ORIGIN", "PORTSNPLUGS_SITE", "PORTSNPLUGS_SETTINGS", "PORTSNPLUGS_DEMO",
        "PORTSNPLUGS_ADDRESS_LIMIT", "PORTSNPLUGS_TRUSTED_PROXY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PORTSNPLUGS_DATABASE", str(database))
    monkeypatch.setenv("PORTSNPLUGS_FIXTURE", "dual")


class Spies:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        serve = launcher()
        self.volume: list[Path] = []
        self.certificate: list[tuple[Path, Origin | None]] = []
        self.run: list[tuple[Path, Path]] = []
        monkeypatch.setattr(serve, "ensure_certificate", self.ensure_certificate)
        monkeypatch.setattr(serve, "run", self.record_run)

    def ensure_certificate(self, directory: Path, origin: Origin | None) -> tuple[Path, Path]:
        self.certificate.append((directory, origin))
        return directory / "tls" / "cert.pem", directory / "tls" / "key.pem"

    def record_run(self, cert: Path, key: Path) -> None:
        self.run.append((cert, key))


def test_certificate_pair_rules(tmp_path: Path) -> None:
    serve = launcher()
    def fake_generator(calls: list[str]) -> Callable[[Path, str], None]:
        def generate(directory: Path, san: str) -> None:
            calls.append(san)
            (directory / "cert.pem").write_bytes(b"generated cert " + san.encode())
            (directory / "key.pem").write_bytes(b"generated key")
        return generate

    for number, (origin, san) in enumerate((
        ("https://portsnplugs.test", "DNS:portsnplugs.test"),
        ("https://192.0.2.7:8443", "IP:192.0.2.7"),
        ("https://[::1]:8443", "IP:::1"),
        (None, "DNS:localhost"),
    )):
        data = tmp_path / f"fresh-{number}"
        data.mkdir()
        (data / ".tls-interrupted").mkdir()
        (data / ".tls-interrupted" / "key.pem").write_bytes(b"partial")
        calls: list[str] = []
        cert, key = serve.ensure_certificate(
            data, canonical_origin(origin) if origin else None, generate=fake_generator(calls),
        )
        assert calls == [san]
        assert (cert, key) == (data / "tls" / "cert.pem", data / "tls" / "key.pem")
        assert stat.S_IMODE((data / "tls").stat().st_mode) == 0o700
        assert sorted(entry.name for entry in (data / "tls").iterdir()) == ["cert.pem", "key.pem"]
        assert cert.read_bytes() == b"generated cert " + san.encode()
        assert sorted(entry.name for entry in data.iterdir()) == ["tls"]

    data = tmp_path / "owner"
    (data / "tls").mkdir(parents=True)
    (data / "tls" / "cert.pem").write_bytes(b"owner cert")
    (data / "tls" / "key.pem").write_bytes(b"owner key")
    loaded: list[tuple[Path, Path]] = []
    calls = []
    assert serve.ensure_certificate(
        data, None, generate=fake_generator(calls), load=lambda cert, key: loaded.append((cert, key)),
    ) == (data / "tls" / "cert.pem", data / "tls" / "key.pem")
    assert calls == [] and loaded == [(data / "tls" / "cert.pem", data / "tls" / "key.pem")]
    assert (data / "tls" / "cert.pem").read_bytes() == b"owner cert"
    assert (data / "tls" / "key.pem").read_bytes() == b"owner key"

    for present in ("key.pem", "cert.pem"):
        data = tmp_path / f"only-{present}"
        (data / "tls").mkdir(parents=True)
        (data / "tls" / present).write_bytes(b"owner " + present.encode())
        before = digest(data / "tls" / present)
        calls = []
        refusal: SystemExit | None = None
        try:
            serve.ensure_certificate(data, None, generate=fake_generator(calls))
        except SystemExit as exc:
            refusal = exc
        finally:
            assert calls == []
        assert refusal is not None and refusal.code == (
            f"TLS needs both {data}/tls/cert.pem and {data}/tls/key.pem; "
            f"supply both or remove {data}/tls to generate a new pair"
        )
        assert digest(data / "tls" / present) == before
        assert sorted(entry.name for entry in (data / "tls").iterdir()) == [present]
        assert sorted(entry.name for entry in data.iterdir()) == ["tls"]

    data = tmp_path / "garbage"
    (data / "tls").mkdir(parents=True)
    (data / "tls" / "cert.pem").write_bytes(b"not a certificate")
    (data / "tls" / "key.pem").write_bytes(b"not a key")
    calls = []
    with pytest.raises(SystemExit) as refused:
        serve.ensure_certificate(data, None, generate=fake_generator(calls))
    assert refused.value.code == f"TLS certificate and key in {data}/tls do not load as a pair"
    assert calls == []
    assert (data / "tls" / "cert.pem").read_bytes() == b"not a certificate"
    assert (data / "tls" / "key.pem").read_bytes() == b"not a key"


def test_serve_refuses_http_origin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    serve = launcher()
    database = tmp_path / "data" / "inventory.db"
    clean_environment(monkeypatch, database)
    spies = Spies(monkeypatch)
    volumes: list[Path] = []
    monkeypatch.setattr(serve, "ensure_volume", volumes.append)
    monkeypatch.setenv("PORTSNPLUGS_ORIGIN", "http://portsnplugs.localhost:8443")
    with pytest.raises(SystemExit) as refused:
        serve.main([])
    assert refused.value.code == "PORTSNPLUGS_ORIGIN must be an https origin"
    assert (volumes, spies.certificate, spies.run) == ([], [], [])

    environment = dict(os.environ)
    process = subprocess.run(
        [sys.executable, "-m", "hub.serve"], env=environment, cwd=REPOSITORY,
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert (process.returncode, process.stderr) == (1, "PORTSNPLUGS_ORIGIN must be an https origin\n")
    assert not database.parent.exists()

    for origin in ("https://portsnplugs.localhost:8443", None):
        if origin is None:
            monkeypatch.delenv("PORTSNPLUGS_ORIGIN")
        else:
            monkeypatch.setenv("PORTSNPLUGS_ORIGIN", origin)
        volumes.clear()
        serve.main([])
        assert volumes == [database]
        assert spies.certificate[-1] == (database.parent, canonical_origin(origin) if origin else None)
    assert len(spies.run) == 2


def test_machine_api_enablement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = tmp_path / "inventory.db"
    clean_environment(monkeypatch, database)
    fixture_initialize(database, "dual")
    provision(database)
    for value in (None, "0", "true", "01", "1 "):
        if value is None:
            monkeypatch.delenv("PORTSNPLUGS_MACHINE_API", raising=False)
        else:
            monkeypatch.setenv("PORTSNPLUGS_MACHINE_API", value)
        app = create_app(database=database, fixture="dual", origin=ORIGIN, schedule=False)
        with TestClient(app, base_url=ORIGIN) as client:
            assert client.get("/api/machine/v1/nodes").status_code == 404, (
                "Machine routes are present without exact opt-in"
            )
            assert client.get("/auth/bootstrap").status_code == 200
    monkeypatch.setenv("PORTSNPLUGS_MACHINE_API", "1")
    with pytest.raises(ValueError, match="exact HTTPS origin"):
        create_app(database=database, fixture="dual")
    with pytest.raises(SystemExit, match="exact HTTPS origin"):
        launcher().serve()
    monkeypatch.setenv("PORTSNPLUGS_ORIGIN", ORIGIN)
    with pytest.raises(ValueError, match="exact HTTPS origin"):
        create_app(database=database, fixture="dual", origin="http://localhost")
    monkeypatch.delenv("PORTSNPLUGS_ORIGIN")
    app = create_app(database=database, fixture="dual", origin=ORIGIN, schedule=False)
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/api/machine/v1/nodes").status_code == 401
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get(ORIGIN.replace("https:", "http:") + "/api/machine/v1/nodes").status_code == 400, (
            "Machine boundary accepted an HTTP request"
        )


def test_hub_runs_in_one_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch, tmp_path / "inventory.db")
    started: list[dict[str, object]] = []
    monkeypatch.setattr("uvicorn.run", lambda *_arguments, **options: started.append(options))
    launcher().run(tmp_path / "cert.pem", tmp_path / "key.pem")
    options, = started
    assert options["workers"] == 1 and not options.get("reload")


def initialize_case(case: str, database: Path, site: Path) -> bool:
    if case == "fixture":
        return fixture_initialize(database, "dual", if_missing=True)
    live = LiveVolume(load_site(site))
    return initialize(database, live.site.site_id, live.site.name, live.profile, if_missing=True)


@pytest.mark.parametrize("case", ["fixture", "live"])
def test_fresh_volume_initializes_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    site = generic_copy(tmp_path)
    expected = ("demo-dual", "Dual Feed Demo", "demo:dual", 0) if case == "fixture" else ("site", "Site", "live:site", 0)
    database = tmp_path / "data" / "inventory.db"
    assert initialize_case(case, database, site) is True
    assert site_row(database) == expected
    before = digest(database)
    assert initialize_case(case, database, site) is False
    assert digest(database) == before
    assert sorted(entry.name for entry in database.parent.iterdir()) == [".initialize.lock", "inventory.db"]

    marked = tmp_path / "marked" / "inventory.db"
    marked.parent.mkdir()
    (marked.parent / ".restore-x").write_bytes(b"restore in progress")
    with pytest.raises(ValueError, match="^Volume contains an interrupted restore; use a fresh volume$"):
        initialize_case(case, marked, site)
    assert not os.path.lexists(marked) and leftovers(marked.parent) == []

    failing = tmp_path / "link-failure" / "inventory.db"

    def refuse_link(source: object, destination: object) -> None:
        raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))

    monkeypatch.setattr(os, "link", refuse_link)
    with pytest.raises(OSError):
        initialize_case(case, failing, site)
    assert not os.path.lexists(failing) and leftovers(failing.parent) == []


@pytest.mark.parametrize("case", ["fixture", "live"])
def test_cli_init_restore_marker_precedence(tmp_path: Path, case: str) -> None:
    site = generic_copy(tmp_path)
    database = tmp_path / "data" / "inventory.db"
    assert initialize_case(case, database, site) is True
    marker = database.parent / ".restore-x"
    marker.write_bytes(b"restore in progress")
    before = digest(database)
    selector = ["--fixture", "dual"] if case == "fixture" else ["--site", str(site)]
    process = subprocess.run(
        [sys.executable, "-m", "hub.cli", "--database", str(database), *selector, "init"],
        cwd=REPOSITORY, capture_output=True, text=True, timeout=30, check=False,
    )
    assert (process.returncode, process.stderr) == (1, f"Command refused: {RESTORE_MESSAGE}\n")
    assert digest(database) == before
    assert marker.read_bytes() == b"restore in progress"


INTERRUPT = """
import os
import sys
from pathlib import Path

import hub.db

case, database = sys.argv[1], Path(sys.argv[2])
if case == "before-link":
    real_migrate = hub.db.migrate

    def migrate(conn, version, **options):
        real_migrate(conn, version, target=1)
        os._exit(9)

    hub.db.migrate = migrate
else:
    real_link = os.link

    def link(source, destination, **options):
        real_link(source, destination, **options)
        os._exit(9)

    os.link = link
hub.db.initialize(database, "demo-dual", "Dual Feed Demo", "demo:dual")
"""


@pytest.mark.parametrize("case", ["before-link", "after-link"])
def test_interrupted_initialization(tmp_path: Path, case: str) -> None:
    database = tmp_path / "data" / "inventory.db"
    database.parent.mkdir()
    child = subprocess.run(
        [sys.executable, "-c", INTERRUPT, case, str(database)],
        cwd=REPOSITORY, capture_output=True, text=True, timeout=30, check=False,
    )
    if child.returncode != 9:
        pytest.fail(f"child did not reach the interrupt: {child.returncode} {child.stderr}")
    if case == "before-link":
        assert not database.exists()
        assert any(name.endswith("-wal") for name in leftovers(database.parent))
        assert fixture_initialize(database, "dual", if_missing=True) is True
        assert leftovers(database.parent) == []
        open_site(database, "demo-dual", "demo:dual")
        return
    assert database.stat().st_nlink == 2
    before = digest(database)
    assert fixture_initialize(database, "dual", if_missing=True) is False
    assert sorted(entry.name for entry in database.parent.iterdir()) == [".initialize.lock", "inventory.db"]
    assert database.stat().st_nlink == 1
    assert digest(database) == before
    open_site(database, "demo-dual", "demo:dual")


@pytest.mark.parametrize("case", ["current", "v3", "marker-with-db"])
def test_launcher_passes_existing_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    serve = launcher()
    database = tmp_path / "data" / "inventory.db"
    database.parent.mkdir()
    if case == "v3":
        load(COMPAT / "v3-observed.sql", database)
    else:
        fixture_initialize(database, "dual")
    marker = database.parent / ".restore-x"
    if case == "marker-with-db":
        marker.write_bytes(b"restore in progress")
    version = 3 if case == "v3" else len(db.MIGRATIONS)
    assert header_version(database) == version
    before = digest(database)
    clean_environment(monkeypatch, database)
    spies = Spies(monkeypatch)
    observed: list[tuple[int, str, list[str]]] = []

    def observe_run(cert: Path, key: Path) -> None:
        names = sorted(
            entry.name for entry in database.parent.iterdir()
            if entry.name.endswith(("-wal", "-shm", "-journal")) or entry.name.startswith(".inventory.db.init-")
        )
        observed.append((header_version(database), digest(database), names))

    monkeypatch.setattr(serve, "run", observe_run)
    serve.main([])
    assert observed == [(version, before, [])]
    assert spies.certificate == [(database.parent, None)]
    if case == "marker-with-db":
        assert marker.read_bytes() == b"restore in progress"
    if case == "v3":
        app = create_app(
            database=database, fixture="dual", origin=ORIGIN, schedule=False,
            announce=lambda _line: None,
        )
        with TestClient(app, base_url=ORIGIN) as client:
            assert client.get("/readyz").status_code == 200
        with closing(connect(database)) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) == 10


def test_launcher_refuses_marker_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    serve = launcher()
    database = tmp_path / "data" / "inventory.db"
    database.parent.mkdir()
    (database.parent / ".restore-x").write_bytes(b"restore in progress")
    clean_environment(monkeypatch, database)
    spies = Spies(monkeypatch)
    with pytest.raises(SystemExit) as refused:
        serve.main([])
    assert refused.value.code == RESTORE_MESSAGE
    assert (spies.certificate, spies.run) == ([], [])
    assert not os.path.lexists(database) and leftovers(database.parent) == []
    assert not os.path.lexists(database.parent / "tls")
