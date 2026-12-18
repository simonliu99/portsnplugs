import logging
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hub import backup
from hub.app import create_app
from hub.db import connect
from hub.tests.operator_controls import journal
from hub.tests.operator_controls.harness import PREFIX
from hub.tests.operator_controls.peer import OUTLET
from hub.tests.readers import query
from hub.tests.support import ORIGIN, TestClock, cli, login, provision, seeded
from hub.tests.test_audit import insert_audit_row
from hub.tests.test_backup import local_storage
from hub.tests.test_operator_controls import Case, arm, confirm, controls, preview, status

__all__ = ["controls", "local_storage"]


@pytest.mark.usefixtures("local_storage")
def test_operator_snapshot_is_outside_stock_restore(tmp_path: Path) -> None:
    source = seeded(tmp_path / "stock")
    clock = TestClock()
    editor = provision(source, "editor")
    backups = tmp_path / "backups"
    backups.mkdir(mode=0o700)
    plain = backup.backup(source, backups, "demo-dual", "demo:dual")
    target = tmp_path / "target" / "inventory.db"
    target.parent.mkdir()
    backup.restore(target, plain, "demo-dual", "demo:dual", "synthetic restore", clock())
    backup.restore(target, plain, "demo-dual", "demo:dual", "synthetic replace", clock(), replace=True)
    before = target.read_bytes()
    journal.install(source)
    extended = tmp_path / "extended.db"
    journal.snapshot(source, extended)
    with pytest.raises(ValueError, match="schema does not match the shipped migrations"):
        backup.restore(target, extended, "demo-dual", "demo:dual", "synthetic refusal", clock(), replace=True)
    assert target.read_bytes() == before
    app = create_app(database=target, fixture="dual", origin=ORIGIN, clock=clock, schedule=False)
    with TestClient(app, base_url=ORIGIN) as client:
        login(client, editor)
        assert client.get("/api/v1/power").status_code == 200
        assert client.get(PREFIX + "/view/outlet").status_code == 404
    with closing(connect(extended)) as conn:
        journal.check_schema(conn)
        conn.execute("CREATE TABLE another_test_extension (value TEXT) STRICT")
        with pytest.raises(ValueError, match="Unexpected test snapshot schema"):
            journal.check_schema(conn)
    with closing(connect(plain)) as conn:
        with pytest.raises(ValueError, match="Unexpected test snapshot schema"):
            journal.check_schema(conn)


@pytest.mark.parametrize("stray", (False, True))
def test_operator_stock_unknown_action_and_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stray: bool,
) -> None:
    database = seeded(tmp_path / "demo")
    editor, clock = provision(database, "editor"), TestClock()
    with closing(connect(database)) as conn:
        event = insert_audit_row(
            conn, action="test_control.synthetic_unknown", asset="fabric",
            after='{"canary":"synthetic-private-unknown-event"}',
        )
    if stray:
        stray_file = tmp_path / "stray-controls.json"
        stray_file.write_text('{"test":"Synthetic operator controls"}')
        monkeypatch.setenv("PORTSNPLUGS_TEST_OPERATOR_CONTROLS", str(stray_file))
    app = create_app(database=database, fixture="dual", origin=ORIGIN, schedule=False, clock=clock)
    with TestClient(app, base_url=ORIGIN) as client:
        security = login(client, editor)
        audit = client.get("/api/v1/audit")
        assert audit.status_code == 200
        data = audit.json()["events"]
        assert {"id": event, "action": "unavailable"} in data
        assert any(row["action"] == "login.success" for row in data)
        assert any(row["action"] == "seed" for row in data)
        assert "synthetic-private-unknown-event" not in audit.text
        assert client.get("/api/v1/power").status_code == 200
        for path in ("/view/outlet", "/status/" + "0" * 32):
            assert client.get(PREFIX + path).status_code == 404
        for path in ("/preview", "/confirm", "/reconcile"):
            assert client.post(PREFIX + path, headers=security).status_code == 404


def test_operator_proof_and_credentials_stay_out_of_metadata(
    controls: Case, tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "verified"}
        result = status(client, proof)
        assert result.status_code == 200
        csrf = security["X-CSRF-Token"]
        assert query(controls.database, "SELECT 1 FROM sessions WHERE csrf_token = ?", csrf)
        assert query(controls.database, "SELECT 1 FROM audit_events WHERE action = 'test_control.verified'")
        copy = tmp_path / "test-snapshot.db"
        journal.snapshot(controls.database, copy)
        durable = copy.read_bytes()
        session = client.cookies.get("__Host-pp-session")
        assert session is not None
        secrets = (controls.editor.password, proof["token"], session, csrf)
        for secret in secrets:
            assert secret not in caplog.text and secret not in result.text
        for secret in secrets[:-1]:
            assert secret.encode() not in durable
        hidden = query(
            controls.database,
            "SELECT after_json FROM audit_events WHERE action LIKE 'test_control.%'",
        )
        assert len(hidden) >= 3 and all(secret not in str([tuple(row) for row in hidden]) for secret in secrets)
        export_path = tmp_path / "export.json"
        produced = cli(controls.database, "export", "--for-web", "--operator", "synthetic", "--file", str(export_path))
        assert produced.returncode == 0, produced.stderr
        exported = export_path.read_text()
        assert "Demo PDU A" in exported
        for secret in secrets:
            assert secret not in exported


def test_operator_ongoing_isolation_allows_stock_route_growth(tmp_path: Path) -> None:
    from deploy.tests.operator_controls_isolation import verify_isolation

    static = tmp_path / "web" / "dist"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<title>Synthetic stock artifact fixture</title>")
    entry = static / "assets" / "index-12345678.js"
    entry.write_text("export const stock = 1")
    app = create_app(fixture="dual", origin=ORIGIN, machine_enabled=True, static=static)

    @app.get("/api/v1/another-stock-view")
    def stock_read() -> dict[str, str]:
        return {"label": "synthetic new stock view"}

    verify_isolation(app, tmp_path)
    entry.write_text(f"export const forbidden = {PREFIX!r}")
    with pytest.raises(AssertionError, match="Synthetic browser entry"):
        verify_isolation(app, tmp_path)
    entry.write_text("export const stock = 1")
    app.add_api_route(PREFIX + "/synthetic-case", stock_read, methods=["GET"])
    with pytest.raises(AssertionError, match="Synthetic route in stock application"):
        verify_isolation(app, tmp_path)
