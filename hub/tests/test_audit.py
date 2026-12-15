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

from hub.api.audit import AuditDetail, AuditPage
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
    with fixture_client(database) as client:
        denied = client.get(AUDIT)
        assert denied.status_code == 401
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
        changed = cli(
            database, "accounts", "role", editor.username, "--role", "viewer", "--operator", "host-test",
        )
        assert changed.returncode == 0, changed.stderr
        assert client.get(AUDIT).status_code == 401
        login(client, editor)
        assert client.get(AUDIT).status_code == 403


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
            assert event.actor.model_dump() == {"kind": "host", "id": host_id, "label": operator}
            assert event.subject.model_dump() == {"kind": "account", "id": subject_id}
            assert event.occurred_at.utcoffset() == UTC.utcoffset(None)
            assert event.revision is None
            assert detail(event.before) == before
            assert detail(event.after) == after

        successful = read_audit(client, actor_kind="account", actor_id=subject_id).events
        assert [event.action for event in successful] == ["logout", "login.success"]
        for event in successful:
            assert event.actor.model_dump() == {"kind": "account", "id": subject_id, "label": subject.username}
            assert event.subject.id == subject_id
            assert event.occurred_at == clock.now
            assert event.before is None
            assert detail(event.after) == (None if event.action == "logout" else {"outcome": "success"})

        failed = read_audit(client, actor_kind="unauthenticated").events
        assert [event.subject.id for event in failed] == ["unknown", subject_id]
        for event in failed:
            assert event.action == "login.failed"
            assert event.actor.model_dump() == {"kind": "unauthenticated", "id": None, "label": "Unauthenticated"}
            assert event.subject.kind == "account"
            assert event.occurred_at == clock.now
            assert event.before is None
            assert detail(event.after) == {"outcome": "rejected"}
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
        revisions = [event.revision for event in reversed(read_audit(client).events) if event.revision is not None]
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
