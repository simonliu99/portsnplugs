import sqlite3
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.auth.http import DEVICE_COOKIE, SESSION_COOKIE
from hub.auth.store import SESSION_SECONDS, change_account
from hub.db import connect, transaction
from hub.models import stamp
from hub.tests.operator_controls import journal
from hub.tests.operator_controls.custody import Custody
from hub.tests.operator_controls.harness import PREFIX, CommitLost, Harness, no_fault
from hub.tests.operator_controls.peer import (
    NEIGHBOR_OUTLET,
    NEIGHBOR_PORT,
    OUTLET,
    PORT,
    Direction,
    Peer,
    ReadPurpose,
    Reading,
    Receipt,
    State,
    Target,
    Timeline,
)
from hub.tests.readers import query
from hub.tests.support import ORIGIN, Account, TestClock, login, provision, seeded
from hub.tests.test_accounts import account_row, call, snapshot
from hub.tests.test_machine_access import bearer, issue

WAIT = 10


class Barrier:
    def __init__(self) -> None:
        self.reached = Event()
        self.release = Event()

    def hold(self) -> None:
        self.reached.set()
        assert self.release.wait(WAIT), "Synthetic barrier was not released"

    def arrived(self) -> None:
        assert self.reached.wait(WAIT), "Synthetic barrier was not reached"


@dataclass
class Case:
    database: Path
    clock: TestClock
    ticks: list[int]
    peer: Peer
    custody: Custody
    editor: Account
    other: Account

    @contextmanager
    def run(
        self, *, database: Path | None = None, candidate: str | None = None,
    ) -> Iterator[tuple[Harness, TestClient]]:
        db = database or self.database
        app = create_app(database=db, fixture="dual", origin=ORIGIN, machine_enabled=True,
                         schedule=False, clock=self.clock, announce=lambda _line: None)
        harness = Harness(app, ORIGIN, self.custody, fresh=candidate is None, candidate=candidate)
        with TestClient(app, base_url=ORIGIN) as client:
            yield harness, client

    def enroll(self, harness: Harness, client: TestClient) -> dict[str, str]:
        self.editor = Account(self.editor.username, harness.enroll(self.editor.username))
        return login(client, self.editor)


@pytest.fixture
def controls(tmp_path: Path) -> Case:
    db, clock, ticks = seeded(tmp_path), TestClock(), [0]
    peer = Peer(Timeline(), lambda: ticks[0], lambda: stamp(clock()))
    return Case(db, clock, ticks, peer, Custody(peer, frozenset((PORT, OUTLET))),
                provision(db, "editor"), provision(db, "editor"))


def cookie(client: TestClient) -> str:
    token = client.cookies.get(SESSION_COOKIE)
    assert token is not None
    return token


def arm(harness: Harness, client: TestClient, target: Target, desired: Direction) -> None:
    token = cookie(client)
    approval = harness.attest(token, target, desired)
    harness.authorize_arm(token, approval)


def preview(client: TestClient, security: dict[str, str]) -> dict[str, Any]:
    response = client.post(f"{PREFIX}/preview", headers=security)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def confirm(client: TestClient, security: dict[str, str], proof: dict[str, Any]) -> httpx.Response:
    return client.post(f"{PREFIX}/confirm", headers=security, json={key: proof[key] for key in ("token", "operation")})


def status(client: TestClient, proof: dict[str, Any]) -> httpx.Response:
    return client.get(f"{PREFIX}/status/{proof['operation']}")


def view(client: TestClient, target: Target, operation: str = "") -> dict[str, Any]:
    response = client.get(f"{PREFIX}/view/{target.scope}", params={"operation": operation} if operation else None)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def reconcile(client: TestClient, security: dict[str, str], proof: dict[str, Any]) -> httpx.Response:
    return client.post(f"{PREFIX}/reconcile", headers=security, json={"operation": proof["operation"]})


def attempt(db: Path, operation: str) -> sqlite3.Row:
    row, = query(db, "SELECT * FROM test_control_attempt WHERE operation = ?", operation)
    return row


def no_handoff(peer: Peer) -> None:
    assert len(peer.handoffs) == 0, "Unexpected raw synthetic handoff"
    assert len(peer.effects) == 0


def test_operator_authority(controls: Case) -> None:
    viewer = provision(controls.database)
    with controls.run() as (harness, editor), closing(TestClient(editor.app, base_url=ORIGIN)) as other:
        security = controls.enroll(harness, editor)
        arm(harness, editor, PORT, "disabled")
        machine = bearer(issue(controls.database, harness.auth.store.verify_site, controls.clock))
        with closing(TestClient(editor.app, base_url=ORIGIN)) as anon:
            bootstrap = anon.get("/auth/bootstrap")
            assert bootstrap.status_code == 200
            assert anon.post(f"{PREFIX}/preview", headers=security).status_code == 401
            assert anon.get("/api/machine/v1/sources", headers=machine).status_code == 200
            assert anon.get(f"{PREFIX}/view/port", headers=machine).status_code == 403
            for method, path, kwargs in (
                ("GET", "/view/port", {}),
                ("GET", "/status/" + "0" * 32, {}),
                ("POST", "/preview", {}),
                ("POST", "/confirm", {"json": {"operation": "0" * 32, "token": "0" * 64}}),
                ("POST", "/reconcile", {"json": {"operation": "0" * 32}}),
            ):
                assert editor.request(method, PREFIX + path, headers={**security, **machine}, **kwargs).status_code == 403
        assert editor.post(f"{PREFIX}/preview", headers={**security, "Host": "wrong.test"}).status_code == 400
        assert editor.post(f"{PREFIX}/preview", headers={**security, "Origin": "https://wrong.test"}).status_code == 403
        assert editor.post(f"{PREFIX}/preview", headers={**security, "X-CSRF-Token": "wrong"}).status_code == 403
        assert editor.get(f"http://portsnplugs.test{PREFIX}/view/port").status_code == 400
        assert other.post(f"{PREFIX}/preview", headers=login(other, viewer)).status_code == 403
        assert other.post(f"{PREFIX}/preview", headers=login(other, controls.other)).status_code == 403
        active = preview(editor, security)
        assert confirm(other, login(other, controls.other), active).status_code == 409
        with closing(TestClient(editor.app, base_url=ORIGIN)) as remembered:
            device = editor.cookies.get(DEVICE_COOKIE)
            assert device
            remembered.cookies.set(DEVICE_COOKIE, device)
            assert remembered.post(f"{PREFIX}/preview", headers=security).status_code == 401
        no_handoff(controls.peer)
        assert confirm(editor, security, active).json() == {"outcome": "verified"}
        assert len(controls.peer.handoffs) == 1


def test_operator_reset_stale_grant(controls: Case) -> None:
    with controls.run() as (harness, editor), closing(TestClient(editor.app, base_url=ORIGIN)) as other:
        controls.enroll(harness, editor)
        admin = login(other, controls.other)
        account_id = account_row(controls.database, controls.editor)["id"]
        reset = call(other, admin, "reset", target=account_id)
        assert reset.status_code == 200, reset.text
        controls.editor = Account(controls.editor.username, reset.json()["password"])
        login(editor, controls.editor)
        assert editor.get("/api/v1/power").status_code == 200
        token = cookie(editor)
        approval = harness.attest(token, OUTLET, "off")
        with pytest.raises(Exception, match="Synthetic control grant required") as error:
            harness.authorize_arm(token, approval)
        assert getattr(error.value, "status_code", None) == 403
        no_handoff(controls.peer)
        security = controls.enroll(harness, editor)
        arm(harness, editor, OUTLET, "off")
        assert confirm(editor, security, preview(editor, security)).json() == {"outcome": "verified"}
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def fail_at(stage: str, fault: Exception) -> Callable[[str], None]:
    def inject(current: str) -> None:
        if current == stage:
            raise fault

    return inject


def test_operator_grant_audit_atomic(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        old = snapshot(controls.database)
        grants = [tuple(row) for row in query(controls.database, "SELECT * FROM test_control_grant")]
        harness.fault = fail_at("grant-audit", sqlite3.OperationalError("Synthetic audit failure"))
        with pytest.raises(sqlite3.OperationalError, match="Synthetic audit failure"):
            harness.enroll(controls.editor.username)
        assert snapshot(controls.database) == old
        assert [tuple(row) for row in query(controls.database, "SELECT * FROM test_control_grant")] == grants
        harness.fault = no_fault
        arm(harness, client, PORT, "disabled")
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}


@pytest.mark.parametrize(
    ("target", "before", "desired", "neighbor"),
    (
        (PORT, "disabled", "enabled", NEIGHBOR_PORT), (PORT, "enabled", "disabled", NEIGHBOR_PORT),
        (OUTLET, "off", "on", NEIGHBOR_OUTLET), (OUTLET, "on", "off", NEIGHBOR_OUTLET),
    ),
    ids=("enable-port", "disable-port", "energize-outlet", "deenergize-outlet"),
)
def test_operator_one_handoff(
    controls: Case, target: Target, before: Direction, desired: Direction, neighbor: Target,
) -> None:
    peer = controls.peer
    peer.states[target], peer.states[neighbor] = before, desired
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        assert harness.observations.poll(target)
        arm(harness, client, target, desired)
        proof = preview(client, security)
        assert (proof["before"], proof["desired"], proof["attribute"]) == (before, desired, target.attribute)

        def committed(receipt: Receipt) -> None:
            row = attempt(controls.database, receipt.operation)
            assert row["terminal"] is None and row["reservation"] < receipt.order
            assert view(client, target)["observation"]["quality"] == "historical"
            assert query(
                controls.database, "SELECT action FROM audit_events WHERE id = ?", row["attempt_event"],
            )[0][0] == "test_control.attempt"

        peer.before_response = committed
        response = confirm(client, security, proof)
        assert response.status_code == 200, response.text
        assert response.json() == {"outcome": "verified"}
        handoff, = peer.handoffs
        assert (handoff.target, handoff.desired) == (target, desired)
        assert peer.effects == [handoff]
        assert peer.states[target] == peer.states[neighbor] == desired
        row = attempt(controls.database, proof["operation"])
        assert row["terminal"] == "verified"
        audit, = query(controls.database, "SELECT action FROM audit_events WHERE id = ?", row["terminal_event"])
        assert audit[0] == "test_control.verified"
        assert view(client, target)["observation"]["quality"] == "historical"
        assert harness.observations.poll(target)
        after = view(client, target)["observation"]
        assert after["state"] == desired and after["quality"] == "current" and after["boundary"] == row["boundary"]
        assert confirm(client, security, proof).status_code == 409
        assert len(peer.handoffs) == 1


@pytest.mark.parametrize(("target", "bad"), [(PORT, "disabled"), (OUTLET, "transition"), (OUTLET, None)])
def test_operator_second_state(controls: Case, target: Target, bad: State | None) -> None:
    direction: Direction = "disabled" if target == PORT else "off"
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, target, direction)
        proof = preview(client, security)
        controls.peer.answers["preflight"] = (target, bad, True)
        response = confirm(client, security, proof)
        assert response.status_code == 200, response.text
        assert controls.peer.reads[-1][0] == "preflight" and controls.peer.reads[-1][1].target == target
        no_handoff(controls.peer)
        assert response.json()["outcome"] != "verified"
        assert confirm(client, security, proof).status_code == 409
        no_handoff(controls.peer)
        controls.peer.answers.clear()
        arm(harness, client, target, direction)
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


@pytest.mark.parametrize(
    "action", ("logout", "reset", "host-reset", "password", "revoke-all", "disable-enable", "demote-promote",
               "replace-login", "revoke-grant", "recovery"),
)
def test_operator_committed_authority_changes(controls: Case, action: str) -> None:
    with controls.run() as (harness, client), closing(TestClient(client.app, base_url=ORIGIN)) as other:
        security = controls.enroll(harness, client)
        admin = login(other, controls.other)
        user = account_row(controls.database, controls.editor)["id"]
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        match action:
            case "logout":
                assert client.post("/auth/logout", headers=security).status_code == 204
            case "reset":
                assert call(other, admin, "reset", target=user).status_code == 200
            case "host-reset":
                change_account(controls.database, controls.editor.username, "reset", "synthetic reset",
                               controls.clock(), password="Updated synthetic password")
            case "password":
                assert call(client, security, "password", current=controls.editor.password).status_code == 204
            case "revoke-all":
                assert call(client, security, "own-revoke").status_code == 204
            case "disable-enable":
                assert call(other, admin, "disable", target=user).status_code == 204
                change_account(controls.database, controls.editor.username, "enable", "synthetic enable", controls.clock())
            case "demote-promote":
                for role in ("viewer", "editor"):
                    assert call(other, admin, "role", target=user, body={"role": role}).status_code == 204
            case "replace-login":
                security = login(client, controls.editor)
            case "revoke-grant":
                harness.revoke(controls.editor.username)
            case "recovery":
                from hub.auth.store import reenable_login, review_recovery
                from hub.tests.test_accounts import pending

                pending(controls.database, controls.editor)
                recovered = review_recovery(controls.database, controls.editor.username, harness.auth.store.verify_site)
                password = reenable_login(
                    controls.database, recovered, "synthetic recovery", controls.clock(), harness.auth.store.verify_site,
                )
                security = login(client, Account(controls.editor.username, password))
            case _:
                raise AssertionError(action)
        refused = confirm(client, security, proof)
        assert refused.status_code in (401, 409) or refused.json() == {"outcome": "no-attempt"}
        no_handoff(controls.peer)


@pytest.mark.parametrize("owner_first", (True, False))
def test_operator_two_sessions_and_confirmations(controls: Case, owner_first: bool) -> None:
    with controls.run() as (harness, owner), closing(TestClient(owner.app, base_url=ORIGIN)) as rival:
        if owner_first:
            security = controls.enroll(harness, owner)
            competing = login(rival, controls.editor)
        else:
            competing = controls.enroll(harness, rival)
            security = login(owner, controls.editor)
        assert cookie(owner) != cookie(rival)
        arm(harness, owner, PORT, "disabled")
        proof = preview(owner, security)
        assert rival.post(f"{PREFIX}/preview", headers=competing).status_code == 409
        assert confirm(rival, competing, proof).status_code == 409
        barrier = Barrier()
        controls.peer.before_response = lambda _receipt: barrier.hold()
        with ThreadPoolExecutor(max_workers=1) as workers:
            sent = workers.submit(confirm, owner, security, proof)
            try:
                barrier.arrived()
                assert confirm(owner, security, proof).status_code == 409
                assert confirm(rival, competing, proof).status_code == 409
            finally:
                barrier.release.set()
            assert sent.result(WAIT).json() == {"outcome": "verified"}
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def test_operator_stale_preview_after_stop_and_rearm(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        barrier = Barrier()
        controls.peer.after_read = lambda purpose, _reading: barrier.hold() if purpose == "preview" else None
        arm(harness, client, PORT, "disabled")
        with ThreadPoolExecutor(max_workers=1) as workers:
            late = workers.submit(client.post, f"{PREFIX}/preview", headers=security)
            try:
                barrier.arrived()
                harness.stop()
                arm(harness, client, OUTLET, "off")
            finally:
                barrier.release.set()
            assert late.result(WAIT).status_code == 409
        no_handoff(controls.peer)
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}
        assert [entry.target for entry in controls.peer.handoffs] == [OUTLET]


@pytest.mark.parametrize(
    "fault", ("proof-expiry", "arm-expiry",
              "clock", "stop", "custody", "session-expiry", "writer-busy"),
)
def test_operator_final_refusals(controls: Case, fault: str) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, PORT, "disabled")
        proof = preview(client, security)
        location = "after-session-query" if fault == "session-expiry" else "before-writer"
        barrier = Barrier()
        harness.fault = lambda stage: barrier.hold() if stage == location else None
        with ThreadPoolExecutor(max_workers=1) as threads:
            result = threads.submit(confirm, client, security, proof)
            try:
                barrier.arrived()
                match fault:
                    case "proof-expiry":
                        controls.ticks[0] += 10
                    case "arm-expiry":
                        controls.ticks[0] += 60
                    case "clock":
                        controls.custody.clock_trusted = False
                    case "stop":
                        harness.stop()
                    case "custody":
                        controls.custody.recovery_available = False
                    case "session-expiry":
                        controls.clock.advance(SESSION_SECONDS)
                        assert controls.ticks[0] == 0
                    case "writer-busy":
                        with closing(connect(controls.database)) as busy, transaction(busy, write=True):
                            barrier.release.set()
                            assert result.result(WAIT).json() == {"outcome": "held"}
                    case _:
                        raise AssertionError(fault)
            finally:
                barrier.release.set()
            response = result.result(WAIT)
        assert response.json()["outcome"] in ("no-send", "held")
        no_handoff(controls.peer)


@pytest.mark.parametrize(
    ("field", "value"), [("peer", "wrong"), ("profile", "wrong"), ("configuration", 2), ("authenticated", False)],
)
def test_operator_second_identity(controls: Case, field: str, value: str | int | bool) -> None:
    from dataclasses import replace

    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, PORT, "disabled")
        proof = preview(client, security)
        target = PORT if field == "authenticated" else replace(PORT, **{field: value})
        controls.peer.answers["preflight"] = (target, "enabled", field != "authenticated")
        assert confirm(client, security, proof).json() == {"outcome": "no-send"}
        no_handoff(controls.peer)


@pytest.mark.parametrize("action", ("logout", "reset", "grant-revoke"))
@pytest.mark.parametrize("commits_first", (True, False))
def test_operator_auth_writer_order(controls: Case, action: str, commits_first: bool) -> None:
    with controls.run() as (harness, client), closing(TestClient(client.app, base_url=ORIGIN)) as other:
        security = controls.enroll(harness, client)
        admin = login(other, controls.other)
        account_id = account_row(controls.database, controls.editor)["id"]
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        barrier = Barrier()
        location = "before-writer" if commits_first else "after-handoff"
        harness.fault = lambda stage: barrier.hold() if stage == location else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            task = workers.submit(confirm, client, security, proof)
            try:
                barrier.arrived()
                if action == "logout":
                    assert client.post("/auth/logout", headers=security).status_code == 204
                elif action == "reset":
                    assert call(other, admin, "reset", target=account_id).status_code == 200
                else:
                    harness.revoke(controls.editor.username)
                assert other.get("/api/v1/power").status_code == 200
                assert attempt(controls.database, proof["operation"])["terminal"] is None
            finally:
                barrier.release.set()
            response = task.result(WAIT)
        if commits_first:
            assert response.json() == {"outcome": "no-send"}
            no_handoff(controls.peer)
        else:
            assert response.json() == {"outcome": "verified"}
            assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


@pytest.mark.parametrize(
    ("at", "expected", "sends"),
    [
        ("attempt-audit", "no-attempt", 0), ("before-reservation-commit", "no-attempt", 0),
        ("after-reservation-commit", "held", 0), ("terminal-audit", "held", 1),
        ("before-terminal-commit", "held", 1), ("after-terminal-commit", "verified", 1),
    ],
)
def test_operator_commit_evidence(controls: Case, at: str, expected: str, sends: int) -> None:
    failure = CommitLost() if at.startswith("after-") else sqlite3.OperationalError("Synthetic write refusal")
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        assert harness.observations.poll(OUTLET)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        harness.fault = fail_at(at, failure)
        assert confirm(client, security, proof).json() == {"outcome": expected}
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == sends
        result = status(client, proof)
        assert result.headers["cache-control"] == "no-store"
        assert result.json()["outcome"] == expected
        observation = view(client, OUTLET)["observation"]
        assert observation["quality"] == "historical"
        if expected == "verified":
            row = attempt(controls.database, proof["operation"])
            assert row["boundary"] == observation["boundary"] == result.json()["boundary"]
            assert harness.observations.poll(OUTLET)
        if expected == "held":
            assert not harness.observations.poll(OUTLET)


def test_operator_ack_cannot_close_unsettled_result(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        peer = controls.peer
        peer.auto_effect = False
        peer.answers["verify"] = (OUTLET, "off", True)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        response = confirm(client, security, proof)
        assert response.json() == {"outcome": "held"}
        pending = attempt(controls.database, proof["operation"])
        assert pending["terminal_event"] is None and len(peer.handoffs) == 1 and not peer.effects
        early = peer.reads[-1][1]
        barrier = Barrier()

        def hold_read(purpose: ReadPurpose, _reading: Reading) -> None:
            if purpose == "reconcile":
                barrier.hold()

        peer.after_read = hold_read
        peer.answers["reconcile"] = (OUTLET, "off", True)
        harness.attest(cookie(client), OUTLET, "off")
        with ThreadPoolExecutor(max_workers=1) as workers:
            late = workers.submit(reconcile, client, security, proof)
            try:
                barrier.arrived()
                peer.settle(peer.handoffs[0], apply=True)
                assert peer.settled_at[proof["operation"]] > early.started
            finally:
                barrier.release.set()
            assert late.result(WAIT).status_code == 409
        assert attempt(controls.database, proof["operation"])["terminal_event"] is None
        peer.after_read = lambda _purpose, _reading: None
        assert reconcile(client, security, proof).json() == {"outcome": "reconciled"}
        terminal = attempt(controls.database, proof["operation"])
        assert terminal["boundary"] == view(client, OUTLET)["observation"]["boundary"]
        assert len(peer.handoffs) == len(peer.effects) == 1


@pytest.mark.parametrize("answer", ("wrong-target", "unchanged", "no-state", "unauthenticated"))
def test_operator_bad_readback_keeps_hold(controls: Case, answer: str) -> None:
    target = NEIGHBOR_OUTLET if answer == "wrong-target" else OUTLET
    state: State | None = "on" if answer == "unchanged" else None if answer == "no-state" else "off"
    controls.peer.answers["verify"] = (target, state, answer != "unauthenticated")
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "held"}
        assert status(client, proof).json()["outcome"] == "held"
        assert not harness.observations.poll(OUTLET)
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def test_operator_no_arrival_and_private_status(controls: Case) -> None:
    with controls.run() as (harness, client), closing(TestClient(client.app, base_url=ORIGIN)) as other:
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert status(client, proof).json() == {"outcome": "pending", "boundary": None}
        assert client.get(f"{PREFIX}/status/" + "0" * 32).json()["outcome"] == "unknown"
        assert query(controls.database, "SELECT * FROM test_control_attempt") == []
        login(other, controls.other)
        assert other.get("/api/v1/power").status_code == 200
        assert status(other, proof).status_code == 403
        assert view(other, OUTLET, proof["operation"])["operation"] is None
        harness.stop()
        assert status(client, proof).json()["outcome"] == "no-attempt"
        assert confirm(client, security, proof).status_code == 409
        assert harness.observations.poll(OUTLET)
        no_handoff(controls.peer)


@pytest.mark.parametrize("copy_phase", ("pending", "before-attempt", "same-generation-loss", "terminal"))
def test_operator_reopen_snapshot(controls: Case, tmp_path: Path, copy_phase: str) -> None:
    copied = tmp_path / "candidate" / "snapshot.db"
    copied.parent.mkdir()
    peer = controls.peer
    peer.auto_effect = copy_phase == "terminal"
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        candidate = harness.context[0]
        with closing(connect(controls.database)) as conn:
            stock_generation = conn.execute("SELECT generation FROM auth_restore_state").fetchone()[0]
        assert harness.observations.poll(OUTLET)
        cached = view(client, OUTLET)["observation"]
        if copy_phase in ("before-attempt", "same-generation-loss"):
            journal.snapshot(controls.database, copied)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        outcome = confirm(client, security, proof).json()["outcome"]
        assert outcome == ("verified" if copy_phase == "terminal" else "held")
        if copy_phase in ("pending", "terminal"):
            journal.snapshot(controls.database, copied)
        owner = harness.owner
    if copy_phase == "same-generation-loss":
        copied.replace(controls.database)
        copied = controls.database
    coverage = frozenset((PORT, OUTLET))
    with controls.run(database=copied, candidate=candidate) as (replacement, client):
        assert replacement.context != harness.context
        with closing(connect(copied)) as conn:
            assert conn.execute("SELECT generation FROM auth_restore_state").fetchone()[0] == stock_generation
        security = controls.enroll(replacement, client)
        with pytest.raises(Exception, match="Prior synthetic owner needs retirement|Independent settlement"):
            replacement.recover(coverage)
        assert view(client, OUTLET, proof["operation"])["observation"]["quality"] == "historical"
        assert status(client, proof).json()["outcome"] == "unknown"
        assert not replacement.observations.poll(OUTLET)
        controls.custody.retire(owner)
        assert controls.custody.claim(replacement.owner, fresh=False)
        approval = replacement.attest(cookie(client), OUTLET, "on")
        with pytest.raises(Exception, match="Synthetic custody or mapping changed"):
            replacement.authorize_arm(cookie(client), approval)
        with pytest.raises(Exception, match="Independent settlement"):
            replacement.recover(frozenset((OUTLET,)))
        if copy_phase != "terminal":
            with pytest.raises(Exception, match="Independent settlement"):
                replacement.recover(coverage)
            assert len(peer.handoffs) == 1 and not peer.effects
            peer.settle(peer.handoffs[0], apply=True)
        replacement.recover(coverage)
        if copy_phase == "pending":
            assert status(client, proof).json()["outcome"] == "held"
            assert not replacement.observations.poll(OUTLET)
            replacement.attest(cookie(client), OUTLET, "off")
            assert reconcile(client, security, proof).json() == {"outcome": "reconciled"}
        elif copy_phase == "terminal":
            assert status(client, proof).json()["outcome"] == "verified"
        else:
            assert status(client, proof).json()["outcome"] == "unknown"
            assert query(copied, "SELECT * FROM test_control_no_attempt") == []
            assert proof["operation"] in controls.custody.gaps
        old = view(client, OUTLET)["observation"]
        assert (old["state"], old["sampled_at"], old["quality"]) == ("on", cached["sampled_at"], "historical")
        assert replacement.observations.poll(OUTLET)
        assert view(client, OUTLET)["observation"]["state"] == "off"
        assert len(peer.handoffs) == len(peer.effects) == 1
        peer.auto_effect = True
        arm(replacement, client, OUTLET, "on")
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}
        assert len(peer.handoffs) == len(peer.effects) == 2


def test_operator_poll_boundaries(controls: Case) -> None:
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        assert harness.observations.poll(OUTLET)
        assert harness.observations.poll(PORT)
        cached = view(client, OUTLET)["observation"]
        old_poll, held_poll = Barrier(), Barrier()

        def hold(purpose: ReadPurpose, reading: Reading) -> None:
            if purpose == "poll" and reading.target == OUTLET:
                (held_poll if peer.handoffs else old_poll).hold()

        peer.after_read = hold
        with ThreadPoolExecutor(max_workers=2) as threads:
            before_attempt = threads.submit(harness.observations.poll, OUTLET)
            try:
                old_poll.arrived()
                arm(harness, client, OUTLET, "off")
                proof = preview(client, security)
                assert confirm(client, security, proof).json() == {"outcome": "held"}
                before_effect = threads.submit(harness.observations.poll, OUTLET)
                held_poll.arrived()
                assert view(client, OUTLET)["observation"]["quality"] == "historical"
                assert view(client, PORT)["observation"]["quality"] == "current"
                assert status(client, proof).json()["outcome"] == "held"
                peer.settle(peer.handoffs[0], apply=True)
                harness.attest(cookie(client), OUTLET, "off")
                assert reconcile(client, security, proof).json() == {"outcome": "reconciled"}
            finally:
                old_poll.release.set()
                held_poll.release.set()
            assert not before_attempt.result(WAIT)
            assert not before_effect.result(WAIT)
        peer.after_read = lambda _purpose, _reading: None
        peer.answers["poll"] = (OUTLET, None, True)
        assert not harness.observations.poll(OUTLET)
        stale = view(client, OUTLET)["observation"]
        assert (stale["state"], stale["sampled_at"], stale["quality"]) == ("on", cached["sampled_at"], "historical")
        peer.answers.clear()
        controls.clock.advance(1)
        assert harness.observations.poll(OUTLET)
        fresh = view(client, OUTLET)["observation"]
        assert (fresh["state"], fresh["quality"]) == ("off", "current") and fresh["sampled_at"] > stale["sampled_at"]
        assert len(peer.handoffs) == len(peer.effects) == 1


@pytest.mark.parametrize("fault", ("audit", "revocation", "active-worker"))
def test_operator_reconciliation_cannot_clear_without_authority(controls: Case, fault: str) -> None:
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        barrier = Barrier()
        if fault == "active-worker":
            peer.before_response = lambda _receipt: barrier.hold()
            with ThreadPoolExecutor(max_workers=1) as workers:
                sending = workers.submit(confirm, client, security, proof)
                try:
                    barrier.arrived()
                    peer.settle(peer.handoffs[0], apply=True)
                    assert reconcile(client, security, proof).status_code == 409
                finally:
                    barrier.release.set()
                assert sending.result(WAIT).json() == {"outcome": "verified"}
        else:
            assert confirm(client, security, proof).json() == {"outcome": "held"}
            peer.settle(peer.handoffs[0], apply=True)
            harness.attest(cookie(client), OUTLET, "off")
            if fault == "audit":
                harness.fault = fail_at("terminal-audit", sqlite3.OperationalError("Synthetic audit refusal"))
                assert reconcile(client, security, proof).status_code == 503
            else:
                peer.after_read = lambda purpose, _reading: barrier.hold() if purpose == "reconcile" else None
                with ThreadPoolExecutor(max_workers=1) as workers:
                    finding = workers.submit(reconcile, client, security, proof)
                    try:
                        barrier.arrived()
                        harness.revoke(controls.editor.username)
                    finally:
                        barrier.release.set()
                    assert finding.result(WAIT).status_code == 403
            assert attempt(controls.database, proof["operation"])["terminal_event"] is None
            assert view(client, OUTLET)["observation"]["quality"] != "current"
        assert len(peer.handoffs) == len(peer.effects) == 1


def test_operator_contradictory_journal(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "verified"}
        with closing(connect(controls.database)) as conn, transaction(conn, write=True):
            conn.execute("UPDATE test_control_attempt SET terminal_event = attempt_event")
        assert status(client, proof).json()["outcome"] == "unknown"
        approval = harness.attest(cookie(client), OUTLET, "on")
        with pytest.raises(Exception, match="Synthetic.*"):
            harness.authorize_arm(cookie(client), approval)
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1
