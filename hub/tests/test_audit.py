import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.api import audit
from hub.api.audit import AuditDetail, AuditEntry, AuditPage
from hub.auth.http import SESSION_COOKIE
from hub.db import MIGRATIONS, connect
from hub.demo import fixture_initialize
from hub.readers.fixture import FIXTURES
from hub.tests.compat import materialize, provision_v2
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    Account,
    TestClock,
    cli,
    fixture_client,
    login,
    provision,
    seeded,
    write_headers,
)
from hub.tests.test_inventory_http import endpoint, feed

AUDIT = "/api/v1/audit"
AUDIT_STAMP = "2026-01-01T00:00:00Z"


def insert_audit_row(
    conn: sqlite3.Connection, *, action: str, asset: str, actor_id: str | None = None,
    actor_kind: str = "host", actor_label: str = "Synthetic operator", subject_id: str | None = None,
    occurred_at: str = AUDIT_STAMP, before: str | None = None, after: str | None = None,
) -> int:
    # Bypass the writer to exercise the read boundary with independently stored values.
    event_id = conn.execute(
        """INSERT INTO audit_events (
            actor_kind, actor_id, actor_label, occurred_at, action, subject_kind, subject_id, before_json, after_json
        ) VALUES (?, ?, ?, ?, ?, 'asset', ?, ?, ?)""",
        (actor_kind, actor_id, actor_label, occurred_at, action, subject_id or asset, before, after),
    ).lastrowid
    assert event_id is not None
    conn.execute("INSERT INTO audit_event_assets VALUES (?, ?)", (event_id, asset))
    return event_id


def read_audit(client: TestClient, **params: str | int) -> AuditPage:
    response = client.get(AUDIT, params=params)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return AuditPage.model_validate(response.json())


def detail(value: AuditDetail | None) -> dict[str, Any] | None:
    return value.model_dump(exclude_unset=True) if value is not None else None


def denied_login(client: TestClient, username: str, password: str) -> None:
    bootstrap = client.get("/auth/bootstrap")
    assert bootstrap.status_code == 200
    response = client.post(
        "/auth/login", json={"username": username, "password": password},
        headers={"Origin": ORIGIN, "X-CSRF-Token": bootstrap.json()["csrf_token"]},
    )
    assert response.status_code == 401


def test_audit_requires_current_editor(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    viewer, editor = provision(database), provision(database, "editor")
    provision(database, "editor")
    with closing(connect(database)) as conn:
        bad = insert_audit_row(conn, action="synthetic-incompatible-event", asset="fabric")
    with fixture_client(database) as client:
        denied = client.get(AUDIT)
        assert denied.status_code == 401
        assert denied.json() == {"detail": "Sign in required"}
        assert denied.headers["cache-control"] == "no-store"
        login(client, viewer)
        assert client.get("/api/v1/nodes").status_code == 200
        denied = client.get(AUDIT)
        assert denied.status_code == 403
        assert denied.json() == {"detail": "Editor access required"}
        assert denied.headers["cache-control"] == "no-store"
        assert client.get(AUDIT, params={"limit": 0}).status_code == 403
        login(client, editor)
        assert any(event.action == "seed" for event in read_audit(client).events)
        visible = client.get(AUDIT, params={"asset_id": "fabric", "limit": 1})
        assert visible.status_code == 200, visible.text
        assert visible.headers["cache-control"] == "no-store"
        assert visible.json()["events"] == [{"id": bad, "action": "unavailable"}]
        changed = cli(
            database, "accounts", "role", editor.username, "--role", "viewer", "--operator", "host-test",
        )
        assert changed.returncode == 0, changed.stderr
        denied = client.get(AUDIT, params={"asset_id": "fabric"})
        assert denied.status_code == 401
        assert denied.json() == {"detail": "Sign in required"}
        login(client, editor)
        denied = client.get(AUDIT, params={"asset_id": "fabric"})
        assert denied.status_code == 403
        assert denied.json() == {"detail": "Editor access required"}


@pytest.mark.usefixtures("full_password_cost")
def test_security_producers_keep_actor_separate_from_subject(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    subject = Account("audit-target-" + token_hex(6), token_hex(24))
    updated_password = token_hex(24)
    invalid_username = "unknown-" + token_hex(6)
    invalid_password = token_hex(24)
    operator = "audit-account-operator"
    editor = provision(database, "editor")
    clock = TestClock()

    def accounts(*args: str, password: str | None = None) -> None:
        result = cli(database, "accounts", *args, "--operator", operator, password=password)
        assert result.returncode == 0, result.stderr

    accounts("create", subject.username, "--role", "viewer", password=subject.password)
    accounts("role", subject.username, "--role", "editor")
    accounts("reset", subject.username, password=updated_password)
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        row = conn.execute("SELECT id, credential_hash FROM accounts WHERE username = ?", (subject.username,)).fetchone()
        subject_id, credential_hash = row
        denied_login(client, subject.username, invalid_password)
        denied_login(client, invalid_username, invalid_password)
        security = login(client, Account(subject.username, updated_password))
        cookie = client.cookies.get(SESSION_COOKIE)
        assert cookie is not None
        assert client.post("/auth/logout", headers=security).status_code == 204
        accounts("disable", subject.username)
        accounts("enable", subject.username)
        login(client, editor)

        entire = read_audit(client)
        assert entire.next_cursor is None
        assert [event.id for event in entire.events] == sorted({event.id for event in entire.events}, reverse=True)
        host_id = hashlib.sha256(operator.encode()).hexdigest()
        host = read_audit(client, actor_kind="host", actor_id=host_id).events
        assert [event.action for event in reversed(host)] == [
            "account.create", "account.role", "account.reset", "account.disable", "account.enable",
        ]
        viewer = {"role": "viewer", "enabled": True}
        enabled = {"role": "editor", "enabled": True}
        disabled = {"role": "editor", "enabled": False}
        states = [(None, viewer), (viewer, enabled), (enabled, enabled), (enabled, disabled), (disabled, enabled)]
        for event, (before, after) in zip(reversed(host), states, strict=True):
            assert isinstance(event, AuditEntry)
            assert event.actor.model_dump() == {"kind": "host", "id": host_id, "label": operator}
            assert event.subject.model_dump() == {"kind": "account", "id": subject_id}
            assert event.occurred_at.utcoffset() == UTC.utcoffset(None)
            assert event.revision is None
            assert detail(event.before) == before
            assert detail(event.after) == after

        successful = read_audit(client, actor_kind="account", actor_id=subject_id).events
        assert [event.action for event in successful] == ["logout", "login.success"]
        for event in successful:
            assert isinstance(event, AuditEntry)
            assert event.actor.model_dump() == {"kind": "account", "id": subject_id, "label": subject.username}
            assert event.subject.id == subject_id
            assert event.occurred_at == clock.now
            assert event.before is None
            assert detail(event.after) == (None if event.action == "logout" else {"outcome": "success"})

        failed = read_audit(client, actor_kind="unauthenticated").events
        failed_subjects = []
        for event in failed:
            assert isinstance(event, AuditEntry)
            failed_subjects.append(event.subject.id)
            assert event.action == "login.failed"
            assert event.actor.model_dump() == {"kind": "unauthenticated", "id": None, "label": "Unauthenticated"}
            assert event.subject.kind == "account"
            assert event.occurred_at == clock.now
            assert event.before is None
            assert detail(event.after) == {"outcome": "rejected"}
        assert failed_subjects == ["unknown", subject_id]
        assert read_audit(client, actor_kind="account", actor_id=subject_id, asset_id="fabric").events == []
        assert client.get(AUDIT, params={"actor_id": subject_id}).status_code == 422
        assert client.get(AUDIT, params={"limit": 101}).status_code == 422
        assert client.get(AUDIT, params={"cursor": 2**63}).status_code == 422
        stored = json.dumps([tuple(row) for row in conn.execute("SELECT * FROM audit_events")])
        raw = client.get(AUDIT)
        assert raw.status_code == 200
        for canary in (subject.password, updated_password, invalid_username, invalid_password,
                       credential_hash, cookie, security["X-CSRF-Token"]):
            assert isinstance(canary, str) and canary
            assert canary not in stored
            assert canary not in raw.text

        ids: list[int] = []
        page = read_audit(client, limit=2)
        while page.next_cursor is not None:
            assert len(page.events) == 2 and page.next_cursor == page.events[-1].id
            ids.extend(event.id for event in page.events)
            assert len(ids) < len(entire.events)
            page = read_audit(client, limit=2, cursor=page.next_cursor)
        assert ids + [event.id for event in page.events] == [event.id for event in entire.events]


def test_link_associations_cover_previous_and_current_endpoints(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    seed = cli(database, "seed", "--operator", "audit-seed-operator")
    assert seed.returncode == 0, seed.stderr
    account = provision(database, "editor")
    clock = TestClock()
    evidence = "synthetic-private-evidence"
    address = "synthetic-private-address.invalid"
    old_id = "power-compute-a"
    with fixture_client(database, clock=clock) as client, closing(connect(database)) as conn:
        security = login(client, account)
        actor_id = conn.execute("SELECT id FROM accounts WHERE username = ?", (account.username,)).fetchone()[0]

        def edit(method: str, path: str, payload: dict[str, Any], status: int = 200) -> str:
            response = client.request(
                method, INVENTORY + path, headers=write_headers(client, security), json=payload,
            )
            assert response.status_code == status, response.text
            return str(response.json()["id"])

        def inventory() -> dict[str, Any]:
            response = client.get(INVENTORY)
            assert response.status_code == 200
            return dict(response.json())

        def link(identity: str) -> dict[str, Any]:
            return dict(next(item for item in inventory()["links"] if item["id"] == identity))

        old = link(old_id)
        replacement = edit(
            "PATCH", "/links/" + old_id,
            {**feed(endpoint("strip-b", "o2"), endpoint("compute", "ps1")), "evidence_note": evidence},
        )
        new = link(replacement)
        assert new["id"] != old["id"] and old["ended_at"] is None
        assets = {item[side]["asset_id"] for item in (old, new) for side in ("a", "b")}
        assert len(assets) == 3
        actor_filter = {"actor_kind": "account", "actor_id": actor_id}
        changes = read_audit(client, **actor_filter).events
        replaced = next(event for event in changes if event.action == "link.replace")
        assert replaced.subject.model_dump() == {"kind": "link", "id": old_id}
        assert replaced.revision == new["revision"]
        assert replaced.actor.label == account.username and replaced.occurred_at == clock.now
        assert detail(replaced.before) == {
            "kind": old["kind"], "a_asset": old["a"]["asset_id"], "a_component": old["a"]["component_id"],
            "b_asset": old["b"]["asset_id"], "b_component": old["b"]["component_id"], "ended": False,
        }
        assert detail(replaced.after) == {
            "kind": new["kind"], "a_asset": new["a"]["asset_id"], "a_component": new["a"]["component_id"],
            "b_asset": new["b"]["asset_id"], "b_component": new["b"]["component_id"], "ended": False,
            "ended_links": [old_id], "replacement_id": replacement,
        }
        for asset_id in sorted(assets):
            matching = read_audit(client, asset_id=asset_id, **actor_filter).events
            assert replaced.id in {event.id for event in matching}, asset_id
        assert read_audit(client, asset_id="standby", **actor_filter).events == []
        assert read_audit(
            client, asset_id=old["a"]["asset_id"], actor_kind="account", actor_id="0" * 32,
        ).events == []

        # Read the active links independently before retiring their endpoints.
        active = [item for item in inventory()["links"] if item["ended_at"] is None]
        retired_asset = "compute"
        incident = [item for item in active if retired_asset in {item[side]["asset_id"] for side in ("a", "b")}]
        assert len(incident) == 3
        affected = {item[side]["asset_id"] for item in incident for side in ("a", "b")}
        edit("PATCH", "/assets/compute", {"retire": True})
        retired = next(event for event in read_audit(client, **actor_filter).events if event.action == "asset.retire")
        assert detail(retired.before) == {
            "kind": "node", "name": "Dual-fed node", "has_management_address": False, "retired": False,
        }
        assert detail(retired.after) == {
            "kind": "node", "name": "Dual-fed node", "has_management_address": False, "retired": True,
            "ended_links": sorted(item["id"] for item in incident),
        }
        for asset_id in affected:
            assert retired.id in {event.id for event in read_audit(client, asset_id=asset_id, **actor_filter).events}
        assert replaced in read_audit(client, asset_id=old["a"]["asset_id"], **actor_filter).events

        edit("PATCH", "/assets/fabric", {"management_address": address})
        enabled = cli(
            database, "readers", "enable", "--operator", "audit-reader-operator",
            "--settings", str(FIXTURES / "settings" / "dual.json"), "source-switch",
        )
        assert enabled.returncode == 0, enabled.stderr
        asset_events = read_audit(client, asset_id="fabric").events
        assert [event.action for event in reversed(asset_events)] == [
            "seed", "asset.retire", "asset.update", "readers.enable",
        ]
        readers, updated, _, seeded_event = asset_events
        assert isinstance(readers, AuditEntry)
        assert isinstance(updated, AuditEntry)
        assert isinstance(seeded_event, AuditEntry)
        assert readers.subject.model_dump() == {"kind": "readers", "id": None}
        assert readers.actor.label == "audit-reader-operator"
        assert readers.before is None and detail(readers.after) == {"reenabled": ["source-switch"], "refused": []}
        assert detail(updated.before) == {
            "kind": "switch", "name": "Demo switch", "has_management_address": False, "retired": False,
        }
        assert detail(updated.after) == {
            "kind": "switch", "name": "Demo switch", "has_management_address": True, "retired": False,
            "management_address_changed": True,
        }
        assert seeded_event.actor.label == "audit-seed-operator"
        assert seeded_event.subject.model_dump() == {"kind": "site", "id": "demo-dual"}
        revisions = []
        for event in reversed(read_audit(client).events):
            assert isinstance(event, AuditEntry)
            if event.revision is not None:
                revisions.append(event.revision)
        assert revisions == list(range(1, inventory()["revision"] + 1))
        assert len(revisions) == 4
        stored = json.dumps([tuple(row) for row in conn.execute("SELECT * FROM audit_events")])
        response = client.get(AUDIT)
        assert response.status_code == 200
        for canary in (evidence, address):
            assert canary not in stored
            assert canary not in response.text
        for statement in (
            "UPDATE audit_events SET actor_label = 'changed' WHERE id = ?",
            "DELETE FROM audit_events WHERE id = ?",
            "UPDATE audit_event_assets SET asset_id = 'standby' WHERE event_id = ?",
            "DELETE FROM audit_event_assets WHERE event_id = ?",
        ):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(statement, (replaced.id,))


def test_projection_ignores_fields_outside_the_action_schema(tmp_path: Path) -> None:
    database = seeded(tmp_path)
    account = provision(database, "editor")
    safe = {"kind": "switch", "name": "Projected fixture", "has_management_address": True, "retired": False}
    canary = "synthetic-nonproducer-secret"
    with fixture_client(database) as client, closing(connect(database)) as conn:
        login(client, account)
        # Inject a row that bypasses the writer to exercise the read projection independently.
        identity = conn.execute(
            """
            INSERT INTO audit_events (
                actor_kind, actor_label, occurred_at, action, subject_kind, subject_id, before_json, after_json
            ) VALUES ('unauthenticated', 'Synthetic projection fixture', ?, 'asset.create', 'asset', 'fabric', ?, ?)
            """,
            (
                datetime.now(UTC).isoformat(), json.dumps({"password": canary}),
                json.dumps({**safe, "unknown": {"session_token": canary}, "ended_links": ["power-compute-a"]}),
            ),
        ).lastrowid
        response = client.get(AUDIT)
        assert response.status_code == 200
        event = next(entry for entry in response.json()["events"] if entry["id"] == identity)
        assert event["before"] is None and event["after"] == safe
        assert canary not in response.text


@pytest.mark.parametrize("failure", ["unknown-action", "invalid-json", "wrong-type", "invalid-time"])
def test_audit_keeps_unprojectable_rows_in_order(tmp_path: Path, failure: str) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    actor_id = "a" * 64
    before = {"kind": "switch", "name": "Former fixture name", "has_management_address": False, "retired": False}
    after = {**before, "name": "Current fixture name", "has_management_address": True,
             "management_address_changed": True}
    before_canary, after_canary = "synthetic-before-canary", "synthetic-after-canary"
    neighbor_canary = "synthetic-neighbor-canary"
    actor_canary, subject_canary = "synthetic-actor-canary", "synthetic-subject-canary"
    action = "synthetic-action-canary" if failure == "unknown-action" else "asset.update"
    broken_after = json.dumps({**after, "outside_schema": after_canary})
    if failure == "invalid-json":
        broken_after = "{" + after_canary
    if failure == "wrong-type":
        broken_after = json.dumps({**after, "name": [after_canary]})
    saved_time = "synthetic-invalid-time" if failure == "invalid-time" else AUDIT_STAMP
    with closing(connect(database)) as conn:
        older = insert_audit_row(conn, action="asset.create", asset="fabric", actor_id=actor_id,
                                 after=json.dumps({**before, "outside_schema": neighbor_canary}))
        broken = insert_audit_row(
            conn, action=action, asset="fabric", actor_id=actor_id, actor_label=actor_canary,
            subject_id=subject_canary, occurred_at=saved_time,
            before=json.dumps({**before, "outside_schema": before_canary}), after=broken_after,
        )
        newer = insert_audit_row(
            conn, action="asset.update", asset="fabric", actor_id=actor_id,
            before=json.dumps({**before, "outside_schema": neighbor_canary}), after=json.dumps(after),
        )
        other_asset = insert_audit_row(conn, action="logout", asset="standby", actor_id=actor_id)
        other_kind = insert_audit_row(conn, action="logout", asset="fabric", actor_kind="account", actor_id=actor_id)
        other_actor = insert_audit_row(conn, action="logout", asset="fabric", actor_id="b" * 64)
        saved = conn.execute("SELECT * FROM audit_events WHERE id = ?", (broken,)).fetchone()
        assert older < broken < newer < other_asset < other_kind < other_actor
        assert (saved["action"], saved["actor_label"], saved["subject_id"], saved["occurred_at"]) == (
            action, actor_canary, subject_canary, saved_time,
        )
        assert before_canary in saved["before_json"] and after_canary in saved["after_json"]
        assert neighbor_canary in conn.execute(
            "SELECT before_json FROM audit_events WHERE id = ?", (newer,),
        ).fetchone()[0]

    filters = {"asset_id": "fabric", "actor_kind": "host", "actor_id": actor_id}
    marker = {"id": broken, "action": "unavailable"}
    with fixture_client(database) as client:
        login(client, editor)
        first = read_audit(client, **filters, limit=1)
        assert [event.id for event in first.events] == [newer] and first.next_cursor == newer
        mixed = client.get(AUDIT, params={**filters, "limit": 2})
        assert mixed.status_code == 200, mixed.text
        payload = mixed.json()
        assert [event["id"] for event in payload["events"]] == [newer, broken]
        assert payload["next_cursor"] == broken
        updated, unavailable = payload["events"]
        assert unavailable == marker
        assert updated["action"] == "asset.update" and updated["before"] == before and updated["after"] == after
        for canary in (before_canary, after_canary, neighbor_canary, actor_canary, subject_canary,
                       "synthetic-action-canary", "synthetic-invalid-time"):
            assert canary not in mixed.text

        last = client.get(AUDIT, params={**filters, "limit": 2, "cursor": broken})
        assert last.status_code == 200, last.text
        assert last.json()["next_cursor"] is None
        assert [event["id"] for event in last.json()["events"]] == [older]
        [created] = last.json()["events"]
        assert created["id"] == older and created["action"] == "asset.create"
        assert created["before"] is None and created["after"] == before
        assert neighbor_canary not in last.text
        assert [event.id for event in read_audit(client, **filters).events] == [newer, broken, older]

        def ids(**params: str) -> set[int]:
            return {event.id for event in read_audit(client, **params).events}

        assert {other_kind, other_actor} <= ids(asset_id="fabric")
        assert {other_asset, other_actor} <= ids(actor_kind="host")
        assert other_asset in ids(actor_kind="host", actor_id=actor_id)
        assert other_kind in ids(actor_kind="account", actor_id=actor_id)
        assert other_actor in ids(actor_kind="host", actor_id="b" * 64)

        if action == "asset.update":
            selected = client.get(AUDIT, params={**filters, "action": "asset.update"})
            assert selected.status_code == 200, selected.text
            assert selected.json()["events"] == [updated, marker]
        assert ids(**filters, action="asset.create") == {older}
        assert client.get(AUDIT, params={**filters, "action": "unavailable"}).status_code == 422


def test_audit_does_not_show_success_when_selection_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    select = audit.select_events
    calls = 0

    def interrupt() -> int:
        nonlocal calls
        calls += 1
        return 1

    def failing_select(conn: sqlite3.Connection, *args: Any, **kwargs: Any) -> list[sqlite3.Row]:
        conn.set_progress_handler(interrupt, 1)
        try:
            return select(conn, *args, **kwargs)
        except sqlite3.OperationalError as exc:
            assert str(exc) == "interrupted"
            raise
        finally:
            conn.set_progress_handler(None, 0)

    with fixture_client(database) as client:
        login(client, editor)
        assert read_audit(client).events
        monkeypatch.setattr(audit, "select_events", failing_select)
        response = TestClient(client.app, base_url=ORIGIN, cookies=client.cookies, raise_server_exceptions=False).get(
            AUDIT,
        )
        assert calls >= 1
        assert response.status_code == 503, response.text
        assert response.json() == {"detail": "Inventory is unavailable"}


@pytest.mark.parametrize("error_type", [RuntimeError, KeyError])
def test_audit_does_not_hide_projection_faults_as_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: type[Exception],
) -> None:
    database = seeded(tmp_path)
    editor = provision(database, "editor")
    calls = 0

    def fault(*_args: object) -> None:
        nonlocal calls
        calls += 1
        raise error_type("synthetic-projection-fault")

    with fixture_client(database) as client:
        login(client, editor)
        monkeypatch.setattr(audit, "project_detail", fault)
        with pytest.raises(error_type, match="synthetic-projection-fault"):
            client.get(AUDIT)
        assert calls >= 1


@pytest.mark.usefixtures("full_password_cost")
def test_v1_seed_filters_work_after_v2_account_and_current_startup(tmp_path: Path) -> None:
    database = materialize("v2-account", tmp_path)
    username, password, _, _ = provision_v2(database, "v2-account")
    operator = "fixture-operator"
    account = Account(username, password)
    host_id = hashlib.sha256(operator.encode()).hexdigest()
    actor = {"actor_kind": "host", "actor_id": host_id}
    with closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        original = conn.execute(
            "SELECT id, actor_id, actor_label, occurred_at FROM audit_events WHERE action = 'seed'",
        ).fetchone()
        assert original["actor_id"] is None and original["actor_label"] == operator

    with fixture_client(database) as client, closing(connect(database)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
        security = login(client, account)
        renamed = client.patch(
            INVENTORY + "/assets/standby", headers=write_headers(client, security),
            json={"name": "Renamed legacy UPS"},
        )
        assert renamed.status_code == 200
        retired = client.patch(
            INVENTORY + "/assets/standby", headers=write_headers(client, security), json={"retire": True},
        )
        assert retired.status_code == 200
        added = client.post(
            INVENTORY + "/assets", headers=write_headers(client, security),
            json={"kind": "ups", "name": "New UPS after migration"},
        )
        assert added.status_code == 201

        selected = read_audit(client, asset_id="standby", **actor)
        assert [event.action for event in selected.events] == ["seed"]
        [seed] = selected.events
        assert isinstance(seed, AuditEntry)
        assert seed.id == original["id"] and seed.occurred_at == datetime.fromisoformat(original["occurred_at"])
        assert seed.action == "seed" and seed.revision == 1
        assert seed.actor.model_dump() == {"kind": "host", "id": host_id, "label": operator}
        assert seed.subject.model_dump() == {"kind": "site", "id": "demo-dual"}
        assert seed.before is None
        assert detail(seed.after) == {
            "inventory_revision": "dual-001",
            "seed_sha256": conn.execute("SELECT seed_sha256 FROM site").fetchone()[0],
        }
        assert read_audit(client, asset_id=added.json()["id"], **actor).events == []
        assert read_audit(client, asset_id="standby", actor_kind="host", actor_id="0" * 64).events == []
        first = read_audit(client, limit=1, **actor)
        assert [event.action for event in first.events] == ["account.create"]
        assert first.next_cursor is not None
        last = read_audit(client, limit=1, cursor=first.next_cursor, **actor)
        assert last.events == [seed] and last.next_cursor is None
        assert [event.action for event in read_audit(client, action="seed", **actor).events] == ["seed"]
        created = read_audit(client, action="account.create", **actor).events
        assert {event.action for event in created} == {"account.create"}
        assert read_audit(client, action="account.create", asset_id="standby", **actor).events == []

        broken = insert_audit_row(conn, action="asset.update", asset="standby", actor_id=host_id,
                                  actor_label=operator, after="{synthetic-invalid-json")
        filters = {**actor, "asset_id": "standby"}
        mixed = client.get(AUDIT, params={**filters, "limit": 2, "cursor": broken + 1})
        assert mixed.status_code == 200, mixed.text
        marker = {"id": broken, "action": "unavailable"}
        assert mixed.json() == {"events": [marker, seed.model_dump(mode="json", exclude_unset=True)],
                                "next_cursor": None}
        boundary = client.get(AUDIT, params={**filters, "limit": 1, "cursor": broken + 1})
        assert boundary.status_code == 200, boundary.text
        assert boundary.json() == {"events": [marker], "next_cursor": broken}
        last = read_audit(client, **filters, limit=1, cursor=broken)
        assert last.events == [seed] and last.next_cursor is None
        past_seed = read_audit(client, **filters, cursor=seed.id)
        assert past_seed.events == [] and past_seed.next_cursor is None
        assert read_audit(client, **filters, action="seed").events == [seed]
        assert read_audit(client, **filters, action="account.create").events == []
        assert read_audit(client, asset_id=added.json()["id"], cursor=broken, **actor).events == []


def test_audit_filters_by_action(tmp_path: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    editor = provision(database, "editor")
    with fixture_client(database) as client:
        for _ in range(3):
            denied_login(client, editor.username, "wrong-" + token_hex(8))
        login(client, editor)
        everything = read_audit(client, limit=100).events
        expected = [event.id for event in everything if event.action == "login.failed"]
        assert len(expected) == 3 and len(everything) > 3
        assert [event.id for event in read_audit(client, action="login.failed").events] == expected
        first = read_audit(client, action="login.failed", limit=2)
        assert [event.id for event in first.events] == expected[:2] and first.next_cursor is not None
        rest = read_audit(client, action="login.failed", limit=2, cursor=first.next_cursor)
        assert [event.id for event in rest.events] == expected[2:] and rest.next_cursor is None
        assert read_audit(client, action="login.failed", actor_kind="account").events == []
        success = read_audit(client, action="login.success", actor_kind="account").events
        assert [event.action for event in success] == ["login.success"]
        assert client.get(AUDIT, params={"action": "login.unknown"}).status_code == 422
