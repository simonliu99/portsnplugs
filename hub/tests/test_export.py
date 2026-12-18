import asyncio
import json
import os
import sqlite3
import stat
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from hub.audit.write import host_actor
from hub.auth.store import create_account
from hub.db import connect
from hub.demo import FixtureVolume, fixture_initialize
from hub.inventory import seed
from hub.live import LiveVolume, load_site
from hub.readers.fixture import demo_seed, packaged_settings, settings_for
from hub.tests.readers import READERS, ReaderCase
from hub.tests.support import (
    CAPTURED,
    INVENTORY,
    Account,
    cli,
    fixture_client,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_inventory_http import endpoint
from hub.tests.test_refresh import Driver

EVIDENCE = b"manual-note-canary"
OPERATOR = "export-operator"


def edit(
    client: TestClient,
    actor: dict[str, str],
    method: str,
    suffix: str,
    body: dict[str, object],
) -> str:
    response = client.request(method, INVENTORY + suffix, headers=write_headers(client, actor), json=body)
    assert response.status_code == (201 if method == "POST" else 200), response.text
    return str(response.json()["id"])


def portable_rows(conn: sqlite3.Connection) -> dict[str, list[tuple[object, ...]]]:
    queries = {
        "site": "SELECT id, name FROM site",
        "assets": "SELECT id, kind, name, management_address FROM assets WHERE retired_at IS NULL ORDER BY id",
        "components": """
            SELECT c.asset_id, c.id, c.kind, c.label, c.bank_id
            FROM assets a JOIN components c ON c.asset_id = a.id
            WHERE a.retired_at IS NULL AND c.retired_at IS NULL ORDER BY c.asset_id, c.id
        """,
        "members": """
            SELECT member.asset_id, member.lag_id, member.port_id
            FROM lag_members member
            WHERE EXISTS (
                SELECT 1 FROM assets a WHERE a.id = member.asset_id AND a.retired_at IS NULL
            ) AND 2 = (
                SELECT count(*) FROM components c WHERE c.asset_id = member.asset_id
                AND c.id IN (member.lag_id, member.port_id) AND c.retired_at IS NULL
            )
            ORDER BY 1, 2, 3
        """,
        "links": """
            SELECT id, kind, a_asset, a_component, b_asset, b_component,
                   verification_source, verifier_label, verified_at, coalesce(source_revision, cast(revision AS TEXT))
            FROM links WHERE ended_at IS NULL ORDER BY id
        """,
    }
    return {relation: [tuple(row) for row in conn.execute(query)] for relation, query in queries.items()}


def site_markers(conn: sqlite3.Connection) -> tuple[object, ...]:
    return tuple(conn.execute("SELECT revision, inventory_populated, seed_sha256 FROM site").fetchone())



from contextlib import contextmanager
from time import monotonic_ns
import sys
import os as _os

def _event(**values):
    with (Path.cwd().parent / "metrics.jsonl").open("a") as output:
        print(json.dumps(dict(node=_os.environ["PYTEST_CURRENT_TEST"].removesuffix(" (call)"), **values)),file=output)

@contextmanager
def _measure(kind):
    start=monotonic_ns()
    yield
    elapsed=monotonic_ns()-start
    _event(kind=kind,ns=elapsed)

_launches=[]
def init_target(database: Path, fixture: str) -> None:
    result = cli(database, "init", fixture=fixture)
    assert result.args[1:] == ["-m","hub.cli","--database",str(database),"--fixture",fixture,"init"]
    _launches.append(fixture)
    assert result.returncode == 0, result.stderr


def import_file(database: Path, path: Path, fixture: str) -> None:
    result = cli(database, "seed", "--file", str(path), "--operator", OPERATOR, fixture=fixture)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("fixture", ["minimal", "dual"])
def test_cli_export_round_trip(tmp_path: Path, fixture: str) -> None:
    source = seeded(tmp_path / "source", fixture)
    target = tmp_path / "target" / "inventory.db"
    output = tmp_path / "site.yaml"
    if fixture == "dual":
        asyncio.run(Driver(source).tick())

    verifier = Account("verifier-canary", "pw-canary-verifier")
    idle = Account("idle-canary", "pw-canary-idle")
    for account in (verifier, idle):
        create_account(source, account.username, "editor", account.password, OPERATOR, CAPTURED)

    dual = fixture == "dual"
    switch, label_port, link_port = ("fabric", "p3", "p1") if dual else ("sw-1", "p3", "p4")
    ended = "power-compute-a" if dual else "cable-power-1"
    retired_component = "strip-b" if dual else "strip-1"
    address = "switch.example.test"
    label = "Edited uplink label"
    with fixture_client(source, fixture) as client, closing(connect(source)) as conn:
        login(client, idle)
        actor = login(client, verifier)
        edit(client, actor, "PATCH", f"/assets/{switch}", {"management_address": address})
        edit(client, actor, "PATCH", f"/assets/{switch}/components/{label_port}", {"label": label})
        new_asset = edit(client, actor, "POST", "/assets", {"kind": "node", "name": "Created node"})
        new_port = edit(
            client, actor, "POST", f"/assets/{new_asset}/components", {"kind": "interface", "label": "Created port"},
        )
        manual = edit(client, actor, "POST", "/links", {
            "kind": "ethernet", "a": endpoint(switch, link_port), "b": endpoint(new_asset, new_port),
            "confirmed": True, "evidence_note": EVIDENCE.decode(),
        })
        edit(client, actor, "PATCH", f"/links/{ended}", {"end": True})
        edit(client, actor, "PATCH", f"/assets/{retired_component}/components/o2", {"retire": True})
        retired_asset = "inventory-only"
        if dual:
            bank = edit(client, actor, "POST", "/assets/strip-a/components", {"kind": "bank", "label": "b2"})
            edit(client, actor, "PATCH", "/assets/strip-a/components/o2", {"bank_id": bank})
        else:
            retired_asset = edit(client, actor, "POST", "/assets", {"kind": "node", "name": "Retired node"})
            edit(client, actor, "POST", f"/assets/{retired_asset}/components", {"kind": "psu", "label": "Retired PSU"})
        edit(client, actor, "PATCH", f"/assets/{retired_asset}", {"retire": True})

        expected = portable_rows(conn)
        before = site_markers(conn)
        source_only: tuple[str, ...] = ("accounts", "sessions", "audit_events")
        if dual:
            source_only += ("source_bindings", "observations")
        for table in source_only:
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] > 0, table
        canaries = [EVIDENCE, b"idle-canary", b"pw-canary"]
        canaries.extend(row[0].encode() for row in conn.execute("SELECT credential_hash FROM accounts"))
        canaries.extend(row[0].encode() for row in conn.execute("SELECT csrf_token FROM sessions"))
        assert conn.execute("SELECT evidence_note FROM links WHERE id = ?", (manual,)).fetchone()[0] == EVIDENCE.decode()
        assert conn.execute("SELECT ended_at FROM links WHERE id = ?", (ended,)).fetchone()[0]
        assert conn.execute(
            "SELECT 1 FROM components WHERE asset_id = ? AND retired_at IS NULL", (retired_asset,),
        ).fetchone()
        assert bool(expected["members"]) is dual
        assert any(link[6] == "synthetic-demo" for link in expected["links"])

        result = cli(source, "export", "--file", str(output), "--operator", f" {OPERATOR} ", fixture=fixture)
        assert result.returncode == 0, result.stderr
        assert stat.S_IMODE(output.stat().st_mode) == 0o600
        raw = output.read_bytes()
        document = yaml.safe_load(raw)
        assert document["schema_version"] == 1
        for canary in canaries:
            assert canary not in raw, "Source-only data appeared in the exported bytes"
        assert raw.count(verifier.username.encode()) == 1
        parsed = seed.parse_seed(raw)
        assert parsed.sources == () and document["sources"] == []
        assert next(link.verification.verifier for link in parsed.links if link.id == manual) == verifier.username
        assert retired_asset not in {asset.id for asset in parsed.assets}
        assert ended not in {link.id for link in parsed.links}
        assert portable_rows(conn) == expected
        assert site_markers(conn) == before

        events = conn.execute(
            """SELECT actor_kind, actor_id, actor_label, subject_kind, subject_id, revision, before_json, after_json
               FROM audit_events WHERE action = 'export'""",
        ).fetchall()
        assert len(events) == 1
        details = {"seed_sha256": sha256(raw).hexdigest(), "inventory_revision": f"export-{before[0]}"}
        actor_id = host_actor(OPERATOR).id
        site_id = parsed.site_id
        assert tuple(events[0])[:-1] == ("host", actor_id, OPERATOR, "site", site_id, None, None)
        assert json.loads(events[0]["after_json"]) == details
        audit = client.get("/api/v1/audit", params={"actor_kind": "host", "actor_id": actor_id})
        assert audit.status_code == 200, audit.text
        event = audit.json()["events"][0]
        assert event["action"] == "export" and event["after"] == details
        assert event["actor"] == {"kind": "host", "id": actor_id, "label": OPERATOR}
        assert event["subject"] == {"kind": "site", "id": site_id}

    assert not target.exists()
    with _measure("init"):
        init_target(target, fixture)
    assert target.is_file()
    _event(kind="fresh",target=str(target))
    while _launches:
        _event(kind="launch",fixture=_launches.pop())
    import_file(target, output, fixture)
    with closing(connect(target)) as conn:
        assert conn.execute("SELECT management_address FROM assets WHERE id = ?", (switch,)).fetchone()[0] == address
        assert conn.execute(
            "SELECT label FROM components WHERE asset_id = ? AND id = ?", (switch, label_port),
        ).fetchone()[0] == label
        assert portable_rows(conn) == expected
        assert conn.execute("SELECT 1 FROM components WHERE asset_id = ?", (retired_asset,)).fetchone() is None
        assert conn.execute(
            "SELECT 1 FROM components WHERE asset_id = ? AND id = 'o2'", (retired_component,),
        ).fetchone() is None
        if dual:
            assert conn.execute(
                "SELECT bank_id FROM components WHERE asset_id = 'strip-a' AND id = 'o2'",
            ).fetchone()[0] == bank
        assert {tuple(row) for row in conn.execute(
            "SELECT DISTINCT revision, verifier_kind, verifier_id, evidence_note FROM links",
        )} == {(1, "fixture", None, None)}
        assert site_markers(conn) == (1, 1, details["seed_sha256"])
        assert [tuple(row) for row in conn.execute("SELECT action, revision FROM audit_events")] == [("seed", 1)]
        for table in ("accounts", "sessions", "login_attempts", "source_bindings", "observations"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0, table

    if dual:
        settings = tmp_path / "settings.json"
        settings.write_bytes(packaged_settings("dual"))
        ids = sorted(item.id for item in settings_for("dual").sources)
        assert len(ids) == 5
        refused = cli(target, "readers", "enable", "--operator", OPERATOR, "--settings", str(settings), *ids)
        assert refused.returncode == 1 and refused.stderr == "Refused: " + ", ".join(ids) + "\n"
    target_user = provision(target)
    with fixture_client(target, fixture) as client:
        login(client, target_user)
        assert client.get("/api/v1/sources").json()["sources"] == []


def test_export_preserves_empty_active_lag(tmp_path: Path) -> None:
    source = seeded(tmp_path / "source")
    account = provision(source, "editor")
    with fixture_client(source) as client:
        actor = login(client, account)
        for port in ("p1", "p2"):
            edit(client, actor, "PATCH", f"/assets/fabric/components/{port}", {"retire": True})
        lags = client.get("/api/v1/networking").json()["switches"][0]["lags"]
        assert lags == [{"id": "lag1", "label": "lag1", "member_ids": []}]

    output = tmp_path / "site.yaml"
    result = cli(source, "export", "--file", str(output), "--operator", OPERATOR)
    assert result.returncode == 0, result.stderr
    target = tmp_path / "target" / "inventory.db"
    assert not target.exists()
    with _measure("init"):
        assert fixture_initialize(target, "dual")
    assert target.is_file()
    _event(kind="fresh",target=str(target))
    while _launches:
        _event(kind="launch",fixture=_launches.pop())
    import_file(target, output, "dual")
    with closing(connect(target)) as conn:
        assert [tuple(row) for row in conn.execute(
            "SELECT id, label FROM components WHERE asset_id = 'fabric' AND kind = 'lag'",
        )] == [("lag1", "lag1")], "The active LAG must survive export even with no active member ports"
        assert conn.execute("SELECT count(*) FROM lag_members").fetchone()[0] == 0


def test_seed_accepts_empty_lag_members(tmp_path: Path) -> None:
    target = tmp_path / "target" / "inventory.db"
    output = tmp_path / "seed.yml"
    assert not target.exists()
    with _measure("init"):
        assert fixture_initialize(target, "dual")
    assert target.is_file()
    _event(kind="fresh",target=str(target))
    while _launches:
        _event(kind="launch",fixture=_launches.pop())
    document = yaml.safe_load(demo_seed("dual"))
    switch = next(asset for asset in document["assets"] if asset["id"] == "fabric")
    for invalid in (["missing-port"], ["lag1"]):
        switch["lags"][0]["members"] = invalid
        output.write_text(yaml.safe_dump(document))
        result = cli(target, "seed", "--file", str(output), "--operator", OPERATOR)
        assert result.returncode == 1 and "Invalid LAG member" in result.stderr
        with closing(connect(target)) as conn:
            assert site_markers(conn) == (0, 0, None)
            assert conn.execute("SELECT count(*) FROM assets").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
    switch["lags"][0]["members"] = []
    output.write_text(yaml.safe_dump(document))
    result = cli(target, "seed", "--file", str(output), "--operator", OPERATOR)
    assert result.returncode == 0, result.stderr
    with closing(connect(target)) as conn:
        assert conn.execute("SELECT count(*) FROM lag_members").fetchone()[0] == 0
        assert conn.execute("SELECT id FROM components WHERE kind = 'lag'").fetchone()[0] == "lag1"


def test_export_requires_audit(tmp_path: Path) -> None:
    database = seeded(tmp_path / "source")
    output = tmp_path / "site.yaml"
    with closing(connect(database)) as conn:
        conn.execute("""
            CREATE TRIGGER reject_export BEFORE INSERT ON audit_events WHEN NEW.action = 'export'
            BEGIN SELECT RAISE(ABORT, 'injected export audit failure'); END
        """)
        result = cli(database, "export", "--file", str(output), "--operator", OPERATOR)
        assert not output.exists(), "Export must not publish when its audit insert fails"
        assert result.returncode == 1 and "Command refused" in result.stderr
        assert conn.execute("SELECT count(*) FROM audit_events WHERE action = 'export'").fetchone()[0] == 0
        assert not list(tmp_path.glob(".inventory-export-*"))


def test_cli_export_refuses_occupied_path_and_wrong_volume(tmp_path: Path) -> None:
    database = seeded(tmp_path / "source")
    output = tmp_path / "site.yaml"
    occupied = tmp_path / "occupied"
    occupied.write_bytes(b"existing file")
    dangling = tmp_path / "dangling"
    dangling.symlink_to(output)
    for path in (occupied, dangling):
        result = cli(database, "export", "--file", str(path), "--operator", OPERATOR)
        assert result.returncode == 1 and "File exists" in result.stderr
    assert occupied.read_bytes() == b"existing file"
    assert dangling.is_symlink() and dangling.readlink() == output

    wrong = cli(database, "export", "--file", str(output), "--operator", OPERATOR, fixture="minimal")
    assert wrong.returncode == 1 and wrong.stderr == "Command refused: Invalid input or unavailable volume\n"
    invalid = cli(database, "export", "--file", str(output), "--operator", " ")
    assert invalid.returncode == 1 and "Command refused" in invalid.stderr
    assert not output.exists() and not list(tmp_path.glob(".inventory-export-*"))
    with closing(connect(database)) as conn:
        assert conn.execute("SELECT count(*) FROM audit_events WHERE action = 'export'").fetchone()[0] == 0


def test_export_refuses_late_collision(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path / "source")
    output = tmp_path / "site.yaml"
    volume = FixtureVolume(settings_for("dual"), "demo:dual")
    link = os.link
    prepared: list[str] = []

    def collide(staged: str, destination: Path) -> None:
        prepared.append(sha256(Path(staged).read_bytes()).hexdigest())
        with closing(connect(database)) as conn:
            after = conn.execute("SELECT after_json FROM audit_events WHERE action = 'export'").fetchone()
            assert json.loads(after[0])["seed_sha256"] == prepared[0], "Audit must commit before publication"
        destination.write_bytes(b"intervening file")
        link(staged, destination)

    monkeypatch.setattr(os, "link", collide)
    failure = None
    try:
        seed.export_seed(database, output, OPERATOR, CAPTURED, volume.verify)
    except FileExistsError as exc:
        failure = exc
    assert output.read_bytes() == b"intervening file", "Export must preserve the file created during publication"
    assert failure is not None and prepared
    assert not list(tmp_path.glob(".inventory-export-*"))


def test_export_omits_reader_sources(readers: ReaderCase) -> None:
    with readers.app() as client:
        security = readers.signed_in(client)
        created = client.post(READERS, headers=security, json={
            "adapter": "nut", "name": "Exported UPS", "host": "192.0.2.77", "port": 3493,
            "options": {"ups_name": "synthetic-ups"},
        })
        assert created.status_code == 201, created.text
    output = readers.site.with_name("exported.yaml")
    seed.export_seed(readers.database, output, OPERATOR, CAPTURED, LiveVolume(load_site(readers.site)).verify)
    exported = output.read_text()
    assert "Exported UPS" in exported
    for private in ("192.0.2.77", "3493", "synthetic-ups", created.json()["id"]):
        assert private not in exported, private


def test_web_export_is_audited_and_portable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path / "source")
    asyncio.run(Driver(database).tick())
    account = Account("only-source-canary", "synthetic-source-password")
    create_account(database, account.username, "editor", account.password, OPERATOR, CAPTURED)
    output = tmp_path / "inventory.json"
    with fixture_client(database) as client, closing(connect(database)) as conn:
        actor = login(client, account)
        retired = edit(client, actor, "POST", "/assets", {"kind": "ups", "name": "Retired canary"})
        edit(client, actor, "PATCH", "/assets/" + retired, {"retire": True})
        edit(client, actor, "PATCH", "/links/power-compute-b", {"end": True})
        edit(client, actor, "PATCH", "/assets/strip-b/components/o2", {"retire": True})
        canaries = [account.username, account.password, retired, "power-compute-b"]
        for table, column in (("accounts", "credential_hash"), ("sessions", "csrf_token"),
                              ("source_bindings", "object_id"), ("observations", "sample_json")):
            values = [row[0] for row in conn.execute(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL")]
            assert values
            canaries.extend(values)
        expected = portable_rows(conn)
        volume = FixtureVolume(settings_for("dual"), "demo:dual")
        publish = os.link
        published_digests: list[str] = []

        def check_publication(staged: str, destination: Path) -> None:
            assert destination == output and not output.exists()
            digest = sha256(Path(staged).read_bytes()).hexdigest()
            events = conn.execute("SELECT after_json FROM audit_events WHERE action = 'export'").fetchall()
            assert len(events) == 1 and json.loads(events[0]["after_json"])["seed_sha256"] == digest
            published_digests.append(digest)
            publish(staged, destination)

        monkeypatch.setattr(os, "link", check_publication)
        seed.export_seed(database, output, OPERATOR, CAPTURED, volume.verify, for_web=True)
        assert stat.S_IMODE(output.stat().st_mode) == 0o600
        raw = output.read_bytes()
        assert published_digests == [sha256(raw).hexdigest()]
        data = json.loads(raw)
        assert set(data) == {"schema_version", "site_id", "site_name", "profile", "inventory_revision", "assets", "links"}
        assert data["schema_version"] == 2 and data["profile"] == "demo:dual"
        assert {asset["id"] for asset in data["assets"]} == {asset[0] for asset in expected["assets"]}
        assert {link["id"] for link in data["links"]} == {link[0] for link in expected["links"]}
        assert {outlet["id"] for asset in data["assets"] if asset["id"] == "strip-b" for outlet in asset["outlets"]} == {"o1"}
        for marker in canaries:
            assert marker.encode() not in raw


@pytest.mark.parametrize("case", ["addresses", "password", "bytes", "rows", "empty"])
def test_web_export_respects_limits(tmp_path: Path, case: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    output = tmp_path / "inventory.json"
    addresses = ["pdu-1.example.test:8443", "https://pdu-1.example.test/ui", "BMC 192.0.2.5"]
    rows: list[tuple[str, str, str | None]]
    with closing(connect(database)) as conn:
        if case == "addresses":
            rows = [(f"pdu-{index}", "Synthetic PDU", address) for index, address in enumerate(addresses)]
        elif case == "password":
            rows = [("refused-pdu", "Synthetic PDU", "https://name:synthetic-password-marker@pdu-1.example.test")]
        elif case == "bytes":
            rows = [(f"pdu-{index}", "x" * 120, "y" * 120) for index in range(4000)]
        elif case == "rows":
            rows = [(f"pdu-{index}", "PDU", None) for index in range(10_001)]
        else:
            rows = []
        conn.executemany("INSERT INTO assets (id, kind, name, management_address) VALUES (?, 'pdu', ?, ?)", rows)
        result = cli(database, "export", "--for-web", "--file", str(output), "--operator", OPERATOR)
        events = conn.execute("SELECT after_json FROM audit_events WHERE action = 'export'").fetchall()
        if case == "addresses":
            assert result.returncode == 0, result.stderr
            data = json.loads(output.read_bytes())
            assert [asset["management_address"] for asset in data["assets"]] == addresses
            assert len(events) == 1
            target = tmp_path / "target.db"
            fixture_initialize(target, "dual")
            editor = provision(target, "editor")
            with fixture_client(target) as client:
                headers = write_headers(client, login(client, editor))
                response = client.post(INVENTORY + "/import", content=output.read_bytes(), headers={
                    **headers, "Content-Type": "application/octet-stream",
                })
                assert response.status_code == 201, response.text
                assert sorted(asset["management_address"] for asset in client.get(INVENTORY).json()["assets"]) == sorted(addresses)
        else:
            assert result.returncode == 1 and not output.exists() and not events
            assert not list(tmp_path.glob(".inventory-export-*"))
            if case == "password":
                assert "Asset refused-pdu has an embedded password" in result.stderr
                assert "synthetic-password-marker" not in result.stderr
            else:
                expected = {"bytes": "1 MiB", "rows": "10,000 inventory rows", "empty": "at least one asset"}
                assert expected[case] in result.stderr
