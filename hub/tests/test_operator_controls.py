import asyncio
import json
import sqlite3
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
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
    Reading,
    ReadPurpose,
    Receipt,
    State,
    Target,
    Timeline,
)
from hub.tests.readers import query
from hub.tests.support import (
    INVENTORY,
    ORIGIN,
    Account,
    TestClock,
    login,
    provision,
    seeded,
    write_headers,
)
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
    editor: Account = field(repr=False)
    other: Account = field(repr=False)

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
    return str(token)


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
    reply: httpx.Response = client.post(
        f"{PREFIX}/confirm", headers=security, json={key: proof[key] for key in ("token", "operation")},
    )
    return reply


def status(client: TestClient, proof: dict[str, Any]) -> httpx.Response:
    reply: httpx.Response = client.get(f"{PREFIX}/status/{proof['operation']}")
    return reply


def view(client: TestClient, target: Target, operation: str = "") -> dict[str, Any]:
    response = client.get(f"{PREFIX}/view/{target.scope}", params={"operation": operation} if operation else None)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def reconcile(client: TestClient, security: dict[str, str], proof: dict[str, Any]) -> httpx.Response:
    reply: httpx.Response = client.post(
        f"{PREFIX}/reconcile", headers=security, json={"operation": proof["operation"]},
    )
    return reply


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
            anon.cookies.clear()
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
            fence, = query(
                controls.database, "SELECT boundary, blocked FROM test_control_observation WHERE scope = ?", target.scope,
            )
            assert tuple(fence) == (row["reservation"], 1)
            assert query(
                controls.database, "SELECT action FROM audit_events WHERE id = ?", row["attempt_event"],
            )[0][0] == "test_control.attempt"

        peer.before_handoff = committed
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


@pytest.mark.parametrize("changed", ("token", "operation"))
def test_operator_confirm_binding_requires_the_issued_values(controls: Case, changed: str) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        flipped = ("1" if proof[changed][0] == "0" else "0") + proof[changed][1:]
        assert confirm(client, security, {**proof, changed: flipped}).status_code == 409
        assert query(controls.database, "SELECT * FROM test_control_attempt") == []
        no_handoff(controls.peer)
        assert confirm(client, security, proof).json() == {"outcome": "verified"}
        assert confirm(client, security, proof).status_code == 409
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def test_operator_stale_preview_after_stop_and_rearm(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        barrier = Barrier()
        controls.peer.after_read = (
            lambda purpose, reading: barrier.hold() if purpose == "preview" and reading.target == PORT else None
        )
        arm(harness, client, PORT, "disabled")
        with ThreadPoolExecutor(max_workers=1) as workers:
            late = workers.submit(client.post, f"{PREFIX}/preview", headers=security)
            try:
                barrier.arrived()
                harness.stop()
                arm(harness, client, OUTLET, "off")
                controls.peer.auto_effect = False
                proof = preview(client, security)
                assert confirm(client, security, proof).json() == {"outcome": "held"}
                assert [receipt.target for receipt in controls.peer.handoffs] == [OUTLET]
                controls.peer.settle(controls.peer.handoffs[0], apply=True)
                harness.attest(cookie(client), OUTLET, "off")
                assert reconcile(client, security, proof).json() == {"outcome": "reconciled"}
                arm(harness, client, PORT, "disabled")
            finally:
                barrier.release.set()
            assert late.result(WAIT).status_code == 409
        assert [receipt.target for receipt in controls.peer.handoffs] == [OUTLET]
        controls.peer.auto_effect = True
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}
        assert [entry.target for entry in controls.peer.handoffs] == [OUTLET, PORT]


@pytest.mark.parametrize(
    "fault", ("proof-expiry", "arm-expiry",
              "clock", "stop", "shutdown", "custody", "session-expiry", "writer-busy"),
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
                    case "shutdown":
                        harness.close_admission()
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
    ("target", "authenticated"),
    [(replace(PORT, peer="wrong"), True), (replace(PORT, profile="wrong"), True),
     (replace(PORT, configuration=2), True), (PORT, False)],
)
def test_operator_second_identity(controls: Case, target: Target, authenticated: bool) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, PORT, "disabled")
        proof = preview(client, security)
        controls.peer.answers["preflight"] = (target, "enabled", authenticated)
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
        login(other, Account(controls.other.username, harness.enroll(controls.other.username)))
        assert status(other, proof).status_code == 404
        assert view(other, OUTLET, proof["operation"])["operation"] is None
        harness.stop()
        assert status(client, proof).json()["outcome"] == "no-attempt"
        assert confirm(client, security, proof).status_code == 409
        assert harness.observations.poll(OUTLET)
        no_handoff(controls.peer)


def committed_recovery(database: Path) -> list[sqlite3.Row]:
    return query(
        database, "SELECT * FROM audit_events WHERE action IN ('test_control.gap', 'test_control.recovery') ORDER BY id",
    )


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
        assert harness.observations.poll(NEIGHBOR_OUTLET)
        alias = view(client, NEIGHBOR_OUTLET)["observation"]
        assert alias["quality"] == "current"
        if copy_phase in ("before-attempt", "same-generation-loss"):
            journal.snapshot(controls.database, copied)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        if copy_phase == "terminal":
            harness.fault = fail_at("after-terminal-commit", CommitLost())
        outcome = confirm(client, security, proof).json()["outcome"]
        terminal_before_loss = attempt(controls.database, proof["operation"]) if copy_phase == "terminal" else None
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
        with pytest.raises(Exception, match="Exclusive synthetic ownership"):
            replacement.recover(coverage)
        assert view(client, OUTLET, proof["operation"])["observation"]["quality"] == "historical"
        assert status(client, proof).json()["outcome"] == "unknown"
        assert not replacement.observations.poll(OUTLET)
        archived_alias = view(client, NEIGHBOR_OUTLET)["observation"]
        assert archived_alias["quality"] == "historical"
        assert archived_alias["sampled_at"] == alias["sampled_at"]
        assert not replacement.observations.poll(NEIGHBOR_OUTLET)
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
        if copy_phase == "same-generation-loss":
            old = Barrier()
            peer.after_read = lambda purpose, _reading: old.hold() if purpose == "poll" else None
            with ThreadPoolExecutor(max_workers=1) as workers:
                poll = workers.submit(replacement.observations.poll, OUTLET)
                try:
                    old.arrived()
                    peer.settle(peer.handoffs[0], apply=True)
                    replacement.recover(coverage)
                finally:
                    old.release.set()
                assert not poll.result(WAIT)
            peer.after_read = lambda _purpose, _reading: None
            peer.answers["poll"] = (OUTLET, None, True)
            assert not replacement.observations.poll(OUTLET)
            peer.answers.clear()
        else:
            if copy_phase != "terminal":
                peer.settle(peer.handoffs[0], apply=True)
            replacement.recover(coverage)
        if copy_phase == "pending":
            assert status(client, proof).json()["outcome"] == "held"
            assert not replacement.observations.poll(OUTLET)
            replacement.attest(cookie(client), OUTLET, "off")
            assert reconcile(client, security, proof).json() == {"outcome": "reconciled"}
        elif copy_phase == "terminal":
            assert terminal_before_loss is not None
            assert status(client, proof).json() == {
                "outcome": "verified", "boundary": terminal_before_loss["boundary"],
            }
            recovered = attempt(copied, proof["operation"])
            assert recovered["terminal_event"] == terminal_before_loss["terminal_event"]
            terminal_events = query(
                copied, "SELECT id FROM audit_events WHERE subject_id = ? AND action = 'test_control.verified'",
                proof["operation"],
            )
            assert [event["id"] for event in terminal_events] == [recovered["terminal_event"]]
        else:
            assert status(client, proof).json()["outcome"] == "unknown"
            assert query(copied, "SELECT * FROM test_control_no_attempt") == []
            assert proof["operation"] in controls.custody.gaps
            events = committed_recovery(copied)
            boundary, = {json.loads(event["after_json"])["boundary"] for event in events}
            site = replacement.site
            assert [(event["action"], event["subject_id"], json.loads(event["after_json"])) for event in events] == [
                ("test_control.gap", proof["operation"],
                 {"site": site, "scope": "outlet", "state": None, "boundary": boundary}),
                ("test_control.recovery", candidate, {"site": site, "scope": None, "state": None, "boundary": boundary}),
            ]
            assert boundary > peer.settled_at[proof["operation"]]
            fences = query(copied, "SELECT DISTINCT boundary, blocked FROM test_control_observation")
            assert [tuple(fence) for fence in fences] == [(boundary, 0)]
            assert query(copied, "SELECT id FROM audit_events WHERE subject_id = ? AND action != 'test_control.gap'",
                         proof["operation"]) == []
        old = view(client, OUTLET)["observation"]
        assert (old["state"], old["sampled_at"], old["quality"]) == ("on", cached["sampled_at"], "historical")
        assert replacement.observations.poll(OUTLET)
        assert view(client, OUTLET)["observation"]["state"] == "off"
        assert view(client, NEIGHBOR_OUTLET)["observation"]["quality"] == "historical"
        assert replacement.observations.poll(NEIGHBOR_OUTLET)
        assert view(client, NEIGHBOR_OUTLET)["observation"]["quality"] == "current"
        assert len(peer.handoffs) == len(peer.effects) == 1
        peer.auto_effect = True
        arm(replacement, client, OUTLET, "on")
        assert confirm(client, security, preview(client, security)).json() == {"outcome": "verified"}
        assert len(peer.handoffs) == len(peer.effects) == 2


def test_operator_gap_audit_failure_keeps_quarantine(
    controls: Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    copy, custody, peer = tmp_path / "gap-copy.db", controls.custody, controls.peer
    with controls.run() as (original, client):
        security = controls.enroll(original, client)
        assert original.observations.poll(PORT)
        journal.snapshot(controls.database, copy)
        arm(original, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "verified"}
    custody.retire(original.owner)
    with controls.run(database=copy, candidate=original.context[0]) as (replacement, client):
        controls.enroll(replacement, client)
        record = journal.record

        def refuse_gap(conn: sqlite3.Connection, actor: Any, now: Any, event: journal.Event, **fields: Any) -> int:
            if event == "gap":
                raise sqlite3.OperationalError("Synthetic gap audit failure")
            return record(conn, actor, now, event, **fields)

        def recovery_state() -> list[tuple[Any, ...]]:
            return [tuple(row) for table in ("test_control_context", "test_control_observation")
                    for row in query(copy, f"SELECT * FROM {table} ORDER BY 1")]

        before = recovery_state()
        with monkeypatch.context() as patched:
            patched.setattr(journal, "record", refuse_gap)
            with pytest.raises(sqlite3.OperationalError, match="Synthetic gap audit failure"):
                replacement.recover(custody.commissioned)
        assert recovery_state() == before and committed_recovery(copy) == []
        assert custody.reviewed is None and proof["operation"] not in custody.gaps
        with pytest.raises(HTTPException, match="Synthetic custody or mapping changed"):
            arm(replacement, client, PORT, "disabled")
        assert view(client, PORT)["observation"]["quality"] == "historical"
        assert not replacement.observations.poll(PORT)
        replacement.recover(custody.commissioned)
        assert [event["action"] for event in committed_recovery(copy)] == ["test_control.gap", "test_control.recovery"]
        assert len(peer.handoffs) == len(peer.effects) == 1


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
        node = client.get(f"{PREFIX}/view/outlet", params={"node": "compute"})
        assert node.status_code == 200
        assert node.json()["observation"] == stale
        assert node.json()["sources"]["outlet"] == stale
        assert node.json()["sources"]["port"]["quality"] == "current"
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


def test_operator_canceled_waiter_keeps_writer_owner(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        barrier = Barrier()
        controls.peer.before_response = lambda _receipt: barrier.hold()

        async def cancel_request() -> None:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=client.app), base_url=ORIGIN, cookies=client.cookies,
            ) as transport:
                waiter = asyncio.create_task(transport.post(
                    PREFIX + "/confirm", headers=security,
                    json={"token": proof["token"], "operation": proof["operation"]},
                ))
                try:
                    await asyncio.to_thread(barrier.arrived)
                    waiter.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await waiter
                    assert harness.active == proof["operation"]
                    response = await transport.post(
                        PREFIX + "/reconcile", headers=security, json={"operation": proof["operation"]},
                    )
                    assert response.status_code == 409
                    replay = await transport.post(
                        PREFIX + "/confirm", headers=security,
                        json={"token": proof["token"], "operation": proof["operation"]},
                    )
                    assert replay.status_code == 409
                finally:
                    barrier.release.set()

        assert client.portal is not None
        client.portal.call(cancel_request)
    assert harness.active is None
    assert attempt(controls.database, proof["operation"])["terminal"] == "verified"
    assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


@pytest.mark.parametrize("settlement", ("before-read", "after-read", "none"))
def test_operator_verification_is_post_settlement(controls: Case, settlement: str) -> None:
    peer = controls.peer
    peer.auto_effect = False
    peer.answers["verify"] = (OUTLET, "off", True)
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        if settlement == "before-read":
            peer.before_response = lambda receipt: peer.settle(receipt, apply=True)
        elif settlement == "after-read":
            def settle_after_sample(purpose: ReadPurpose, _reading: Reading) -> None:
                if purpose == "verify":
                    peer.settle(peer.handoffs[0], apply=True)

            peer.after_read = settle_after_sample
        restored = confirm(client, security, proof)
        assert restored.status_code == 200, restored.text
        row = attempt(controls.database, proof["operation"])
        observed = view(client, OUTLET)["observation"]
        if settlement == "before-read":
            assert row["terminal"] == restored.json()["outcome"] == "verified"
            assert row["boundary"] == observed["boundary"]
            assert row["terminal_event"] is not None
        else:
            assert restored.json()["outcome"] == "held"
            assert row["terminal_event"] is None
            assert row["reservation"] == observed["boundary"]
        assert len(peer.handoffs) == 1


@pytest.mark.parametrize("mutation", ("change", "disable", "delete", "recreate", "enable", "remap", "create-unrelated"))
@pytest.mark.parametrize("before_admission", (True, False))
def test_operator_reader_writer_order(tmp_path: Path, mutation: str, before_admission: bool) -> None:
    from hub.inventory.seed import import_seed
    from hub.inventory.write import DiscoveredComponent
    from hub.readers.device import Found
    from hub.readers.device import Target as ReaderTarget
    from hub.tests.readers import READERS, SITE_ID, reader_site

    database, site = reader_site(tmp_path / "live")
    clock = TestClock()
    raw = Path("fixtures/seeds/dual.yaml").read_bytes().replace(b"site_id: demo-dual", f"site_id: {SITE_ID}".encode())
    import_seed(database, raw, "synthetic seed", clock(), expected_profile=f"live:{SITE_ID}")
    account, operator = provision(database, "editor"), provision(database, "editor")
    peer = Peer(Timeline(), lambda: 0, lambda: stamp(clock()))
    custody = Custody(peer, frozenset((PORT, OUTLET)))
    reader_calls: list[str | None] = []

    async def read_switch(target: ReaderTarget, identity: str | None) -> Found:
        assert target.host == "127.0.0.1"
        reader_calls.append(identity)
        return Found(
            ("synthetic-test-switch",), "synthetic-read",
            components=tuple(DiscoveredComponent("port", key) for key in ("p1", "p2", "p3")),
        )

    app = create_app(
        database=database, site=site, origin=ORIGIN, clock=clock, schedule=False,
        egress=lambda address: str(address) == "127.0.0.1", readers={"snmp-switch": read_switch},
        announce=lambda _line: None,
    )
    harness = Harness(app, ORIGIN, custody, fresh=True)
    with TestClient(app, base_url=ORIGIN) as client, closing(TestClient(app, base_url=ORIGIN)) as other:
        security = login(client, Account(account.username, harness.enroll(account.username)))
        admin = login(other, operator)
        draft = {
            "asset_id": "fabric", "adapter": "snmp-switch", "host": "127.0.0.1",
            "credential": {"community": "only-synthetic-reader"},
        }

        def create_source() -> str:
            reply = other.post(READERS, headers=admin, json=draft)
            assert reply.status_code == 201, reply.text
            return str(reply.json()["id"])

        def enable_source(source: str) -> None:
            reply = other.post(
                f"{READERS}/{source}/enable", headers={**admin, "If-Match": '"reader-1"'},
                json={"identity": "synthetic-test-switch"},
            )
            assert reply.status_code == 200, reply.text

        source_id = create_source()
        source = f"{READERS}/{source_id}"
        enable_source(source_id)
        assert reader_calls == ["synthetic-test-switch"]
        arm(harness, client, PORT, "disabled")
        proof = preview(client, security)
        barrier = Barrier()
        location = "before-writer" if before_admission else "after-handoff"
        harness.fault = lambda stage: barrier.hold() if stage == location else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            result = workers.submit(confirm, client, security, proof)
            try:
                barrier.arrived()
                match mutation:
                    case "change":
                        reply = other.patch(
                            source, headers={**admin, "If-Match": '"reader-1"'}, json={"interval_seconds": 90},
                        )
                        assert reply.status_code == 200, reply.text
                    case "disable":
                        assert other.post(source + "/disable", headers=admin).status_code == 200
                    case "delete":
                        assert other.delete(source, headers=admin).status_code == 204
                    case "recreate":
                        assert other.delete(source, headers=admin).status_code == 204
                        replacement = create_source()
                        assert replacement != source_id
                        enable_source(replacement)
                    case "enable":
                        assert other.post(source + "/disable", headers=admin).status_code == 200
                        enable_source(source_id)
                        assert len(reader_calls) == 2
                    case "remap":
                        ended = other.patch(
                            INVENTORY + "/links/network-compute", headers=write_headers(other, admin), json={"end": True},
                        )
                        assert ended.status_code == 200, ended.text
                        remapped = other.post(INVENTORY + "/links", headers=write_headers(other, admin), json={
                            "kind": "ethernet", "a": {"asset_id": "fabric", "component_id": "p2"},
                            "b": {"asset_id": "compute", "component_id": "eth0"},
                            "confirmed": True, "evidence_note": "Synthetic verified link",
                        })
                        assert remapped.status_code == 201, remapped.text
                    case "create-unrelated":
                        added = other.post(
                            READERS, headers=admin, json={
                                "adapter": "nut", "host": "127.0.0.1", "name": "Unrelated synthetic UPS",
                                "options": {"ups_name": "synthetic"},
                            },
                        )
                        assert added.status_code == 201, added.text
                    case _:
                        raise AssertionError(mutation)
                assert other.get("/api/v1/networking").status_code == 200
            finally:
                barrier.release.set()
            finished = result.result(WAIT)
        assert peer.reads[1][0] == "preflight" and peer.reads[1][1].state == "enabled"
        if before_admission and mutation != "create-unrelated":
            assert finished.json() == {"outcome": "no-send"}
            no_handoff(peer)
        else:
            assert finished.json() == {"outcome": "verified"}
            assert len(peer.handoffs) == len(peer.effects) == 1


def test_operator_late_reconciliation_cannot_close_later_hold(controls: Case) -> None:
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        first = preview(client, security)
        assert confirm(client, security, first).json() == {"outcome": "held"}
        peer.settle(peer.handoffs[0], apply=True)
        harness.attest(cookie(client), OUTLET, "off")
        assert reconcile(client, security, first).json() == {"outcome": "reconciled"}
        arm(harness, client, OUTLET, "on")
        second = preview(client, security)
        assert confirm(client, security, second).json() == {"outcome": "held"}
        assert reconcile(client, security, first).status_code == 409
        assert status(client, second).json()["outcome"] == "held"
        assert attempt(controls.database, second["operation"])["terminal_event"] is None
        assert len(peer.handoffs) == 2 and len(peer.effects) == 1


def test_operator_stop_disposition_precedes_next_reservation(controls: Case) -> None:
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        canceled = preview(client, security)
        barrier = Barrier()
        harness.fault = lambda stage: barrier.hold() if stage == "before-stop-disposition" else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            retiring = workers.submit(harness.stop)
            try:
                barrier.arrived()
                with pytest.raises(HTTPException, match="Synthetic action unavailable"):
                    arm(harness, client, OUTLET, "off")
                assert status(client, canceled).json()["outcome"] == "pending"
                no_handoff(peer)
            finally:
                barrier.release.set()
            retiring.result(WAIT)
        assert status(client, canceled).json()["outcome"] == "no-attempt"
        arm(harness, client, OUTLET, "off")
        permitted = preview(client, security)
        assert confirm(client, security, permitted).json() == {"outcome": "held"}
        assert len(peer.handoffs) == 1 and peer.handoffs[0].operation == permitted["operation"]
        reservation = attempt(controls.database, permitted["operation"])["reservation"]
        for scope in (OUTLET, NEIGHBOR_OUTLET):
            observed = view(client, scope)["observation"]
            assert observed["boundary"] == reservation and observed["quality"] != "current"
        assert status(client, permitted).json() == {"outcome": "held", "boundary": reservation}


@pytest.mark.parametrize("damaged", (OUTLET, NEIGHBOR_OUTLET))
def test_operator_contradictory_reservation_fence(controls: Case, damaged: Target) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        barrier = Barrier()
        harness.fault = lambda stage: barrier.hold() if stage == "before-writer" else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            request = workers.submit(confirm, client, security, proof)
            try:
                barrier.arrived()
                with closing(connect(controls.database)) as conn, transaction(conn, write=True):
                    changed = conn.execute(
                        "UPDATE test_control_observation SET boundary = boundary + 1 WHERE scope = ? AND blocked = 1",
                        (damaged.scope,),
                    )
                    assert changed.rowcount == 1
            finally:
                barrier.release.set()
            assert request.result(WAIT).json() == {"outcome": "unknown"}
        no_handoff(controls.peer)
        assert attempt(controls.database, proof["operation"])["terminal_event"] is None
        assert status(client, proof).json()["outcome"] == "unknown"


def test_operator_stale_view_snapshot_cannot_inhibit_admission(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        assert harness.observations.poll(OUTLET)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        view_barrier, writer_barrier = Barrier(), Barrier()

        def pause(stage: str) -> None:
            if stage == "after-view-snapshot":
                view_barrier.hold()
            if stage == "before-writer":
                writer_barrier.hold()

        harness.fault = pause
        with ThreadPoolExecutor(max_workers=2) as workers:
            older = workers.submit(view, client, OUTLET, proof["operation"])
            try:
                view_barrier.arrived()
                confirming = workers.submit(confirm, client, security, proof)
                writer_barrier.arrived()
                view_barrier.release.set()
                before = older.result(WAIT)
                assert before["operation"]["outcome"] in ("pending", "unknown")
                assert status(client, proof).json()["outcome"] == "held"
                assert not harness.inhibited
            finally:
                view_barrier.release.set()
                writer_barrier.release.set()
            assert confirming.result(WAIT).json() == {"outcome": "verified"}
        assert status(client, proof).json()["outcome"] == "verified"
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def test_operator_recovery_requires_same_ownership_interval(controls: Case, tmp_path: Path) -> None:
    copy = tmp_path / "recovery-copy.db"
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (original, operator):
        security = controls.enroll(original, operator)
        original_candidate = original.context[0]
        assert original.observations.poll(OUTLET)
        journal.snapshot(controls.database, copy)
        with controls.run(database=copy, candidate=original_candidate) as (replacement, browser):
            witnessed: list[str] = []
            replacement.fault = witnessed.append
            with pytest.raises(HTTPException, match="Exclusive synthetic ownership"):
                replacement.recover(controls.custody.commissioned)
            assert "before-recovery-settlement" not in witnessed
            controls.custody.retire(original.owner)
            assert controls.custody.claim(replacement.owner, fresh=False)
            controls.enroll(replacement, browser)
            barrier = Barrier()
            replacement.fault = lambda stage: barrier.hold() if stage == "after-recovery-settlement" else None
            with ThreadPoolExecutor(max_workers=1) as workers:
                trial = workers.submit(replacement.recover, controls.custody.commissioned)
                try:
                    barrier.arrived()
                    controls.custody.retire(replacement.owner)
                    assert controls.custody.claim(original.owner, fresh=False)
                    original.recover(controls.custody.commissioned)
                    arm(original, operator, OUTLET, "off")
                    proof = preview(operator, security)
                    assert confirm(operator, security, proof).json() == {"outcome": "held"}
                    assert len(peer.handoffs) == 1 and not peer.effects
                    controls.custody.retire(original.owner)
                    assert controls.custody.claim(replacement.owner, fresh=False)
                finally:
                    barrier.release.set()
                with pytest.raises(HTTPException, match="Synthetic custody changed during recovery"):
                    trial.result(WAIT)
            assert status(browser, proof).json()["outcome"] == "unknown"
            assert view(browser, OUTLET)["observation"]["quality"] == "historical"
            replacement.fault = no_fault
            with pytest.raises(HTTPException, match="Independent settlement"):
                replacement.recover(controls.custody.commissioned)
            token = cookie(browser)
            approval = replacement.attest(token, OUTLET, "off")
            with pytest.raises(HTTPException, match="Synthetic custody"):
                replacement.authorize_arm(token, approval)
            peer.settle(peer.handoffs[0], apply=True)
            replacement.recover(controls.custody.commissioned)
            assert replacement.observations.poll(OUTLET)
            assert view(browser, OUTLET)["observation"]["quality"] == "current"
            assert status(browser, proof).json()["outcome"] == "unknown"
            assert len(peer.handoffs) == len(peer.effects) == 1


def test_operator_view_spanning_recovery_remains_historical(controls: Case, tmp_path: Path) -> None:
    copy = tmp_path / "view-copy.db"
    with controls.run() as (original, client):
        controls.enroll(original, client)
        assert original.observations.poll(OUTLET)
        assert original.observations.poll(NEIGHBOR_OUTLET)
        journal.snapshot(controls.database, copy)
    controls.custody.retire(original.owner)
    with controls.run(database=copy, candidate=original.context[0]) as (replacement, browser):
        controls.enroll(replacement, browser)
        late = Barrier()
        replacement.fault = lambda stage: late.hold() if stage == "after-view-snapshot" else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            reading = workers.submit(view, browser, NEIGHBOR_OUTLET)
            try:
                late.arrived()
                replacement.recover(controls.custody.commissioned)
            finally:
                late.release.set()
            snapshot_view = reading.result(WAIT)
        assert snapshot_view["observation"]["quality"] == "historical"
        assert snapshot_view["sources"]["outlet"]["quality"] == "historical"
        assert replacement.observations.poll(NEIGHBOR_OUTLET)
        assert replacement.observations.poll(OUTLET)
        assert view(browser, NEIGHBOR_OUTLET)["observation"]["quality"] == "current"
        assert view(browser, OUTLET)["observation"]["quality"] == "current"


@pytest.mark.parametrize("shown", (PORT, NEIGHBOR_PORT, OUTLET, NEIGHBOR_OUTLET), ids=lambda target: target.scope)
def test_operator_returning_owner_keeps_earlier_view_historical(controls: Case, tmp_path: Path, shown: Target) -> None:
    target = PORT if shown.attribute == "admin" else OUTLET
    before: Direction = "enabled" if target == PORT else "on"
    desired: Direction = "disabled" if target == PORT else "off"
    copy, custody = tmp_path / "other-volume.db", controls.custody
    with controls.run() as (first, client):
        controls.enroll(first, client)
        assert first.observations.poll(target) and first.observations.poll(shown)
        journal.snapshot(controls.database, copy)
        with controls.run(database=copy, candidate=first.context[0]) as (second, browser):
            security = controls.enroll(second, browser)
            custody.retire(first.owner)
            assert custody.claim(second.owner, fresh=False)
            second.recover(custody.commissioned)
            arm(second, browser, target, desired)
            assert confirm(browser, security, preview(browser, security)).json() == {"outcome": "verified"}
            late = Barrier()
            first.fault = lambda stage: late.hold() if stage == "after-view-snapshot" else None
            with ThreadPoolExecutor(max_workers=1) as workers:
                reading = workers.submit(view, client, shown)
                try:
                    late.arrived()
                    custody.retire(second.owner)
                    assert custody.claim(first.owner, fresh=False)
                    first.recover(custody.commissioned)
                finally:
                    late.release.set()
                earlier = reading.result(WAIT)
        first.fault = no_fault
        assert earlier["sources"][target.scope]["state"] == before
        assert (earlier["observation"]["quality"], earlier["sources"][target.scope]["quality"]) == ("historical",) * 2
        assert view(client, shown)["observation"]["quality"] == "historical"
        assert first.observations.poll(target) and first.observations.poll(shown)
        fresh = view(client, shown)
        assert (fresh["observation"]["quality"], fresh["sources"][target.scope]["quality"]) == ("current",) * 2
        assert fresh["sources"][target.scope]["state"] == desired
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


@pytest.mark.parametrize("fault", ("stale", "failed"))
def test_operator_stale_or_failed_verification_stays_held(controls: Case, fault: str) -> None:
    def interrupt(purpose: ReadPurpose, _proof: Reading) -> None:
        if purpose == "verify":
            if fault == "stale":
                controls.ticks[0] += 10
            else:
                raise TimeoutError("Synthetic verification timed out")

    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        controls.peer.after_read = interrupt
        assert harness.observations.poll(OUTLET)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "held"}
        assert attempt(controls.database, proof["operation"])["terminal_event"] is None
        assert view(client, OUTLET)["observation"]["quality"] == "historical"
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == 1


def test_operator_reconciliation_owns_the_hold_until_result_drains(controls: Case) -> None:
    peer = controls.peer
    peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        first = preview(client, security)
        assert confirm(client, security, first).json() == {"outcome": "held"}
        peer.settle(peer.handoffs[0], apply=True)
        token = cookie(client)
        approval = harness.attest(token, OUTLET, "on")
        caught = Barrier()
        peer.after_read = lambda purpose, _reading: caught.hold() if purpose == "reconcile" else None
        with ThreadPoolExecutor(max_workers=1) as workers:
            settling = workers.submit(reconcile, client, security, first)
            try:
                caught.arrived()
                with pytest.raises(HTTPException, match="Synthetic action unavailable"):
                    harness.authorize_arm(token, approval)
                assert status(client, first).json()["outcome"] == "held"
                assert len(peer.handoffs) == 1
            finally:
                caught.release.set()
            assert settling.result(WAIT).json() == {"outcome": "reconciled"}
        harness.authorize_arm(token, approval)
        next_proof = preview(client, security)
        assert confirm(client, security, next_proof).json() == {"outcome": "held"}
        final = attempt(controls.database, next_proof["operation"])
        assert final["terminal_event"] is None and status(client, next_proof).json()["outcome"] == "held"
        assert len(peer.handoffs) == 2 and len(peer.effects) == 1


def test_operator_handoff_is_inside_the_writer_and_stop_guard(controls: Case) -> None:
    with controls.run() as (harness, client), closing(TestClient(client.app, base_url=ORIGIN)) as other:
        login(other, controls.other)
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        seen: list[tuple[str, bool]] = []

        def writer_free() -> bool:
            try:
                with closing(connect(controls.database, timeout=0)) as conn, transaction(conn, write=True):
                    return True
            except sqlite3.OperationalError:
                return False

        def stop_guard_free() -> bool:
            free = controls.custody.lock.acquire(blocking=False)
            if free:
                controls.custody.lock.release()
            return free

        with ThreadPoolExecutor(max_workers=1) as elsewhere:
            def at_handoff(_receipt: Receipt) -> None:
                seen.append(("handoff writer", writer_free()))
                seen.append(("handoff stop guard", elsewhere.submit(stop_guard_free).result(WAIT)))

            def at_response(_receipt: Receipt) -> None:
                seen.append(("response writer", writer_free()))
                seen.append(("response read", other.get("/api/v1/power").status_code == 200))

            controls.peer.before_handoff, controls.peer.before_response = at_handoff, at_response
            assert confirm(client, security, proof).json() == {"outcome": "verified"}
        assert seen == [
            ("handoff writer", False), ("handoff stop guard", False), ("response writer", True), ("response read", True),
        ]


@pytest.mark.parametrize("purpose", ("verify", "reconcile"))
def test_operator_custody_lost_during_settlement_keeps_hold(controls: Case, purpose: ReadPurpose) -> None:
    peer = controls.peer
    peer.auto_effect = purpose == "verify"
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)

        def lose(current: ReadPurpose, _reading: Reading) -> None:
            if current == purpose:
                controls.custody.recovery_available = False

        peer.after_read = lose
        assert confirm(client, security, proof).json() == {"outcome": "held"}
        if purpose == "reconcile":
            peer.settle(peer.handoffs[0], apply=True)
            harness.attest(cookie(client), OUTLET, "off")
            assert reconcile(client, security, proof).status_code == 409
        assert attempt(controls.database, proof["operation"])["terminal_event"] is None
        assert len(peer.handoffs) == 1


def test_operator_unsent_hold_reconciles_as_no_send(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        harness.fault = fail_at("after-reservation-commit", CommitLost())
        assert confirm(client, security, proof).json() == {"outcome": "held"}
        harness.fault = no_fault
        harness.attest(cookie(client), OUTLET, "off")
        assert reconcile(client, security, proof).json() == {"outcome": "no-send"}
        assert status(client, proof).json()["outcome"] == "no-send"
        no_handoff(controls.peer)


@pytest.mark.parametrize("target", (OUTLET, PORT))
def test_operator_open_hold_refuses_another_arm(controls: Case, target: Target) -> None:
    controls.peer.auto_effect = False
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)
        assert confirm(client, security, proof).json() == {"outcome": "held"}
        with pytest.raises(HTTPException, match="Synthetic action unavailable"):
            arm(harness, client, target, "on" if target == OUTLET else "disabled")
        with closing(connect(controls.database)) as conn, pytest.raises(sqlite3.IntegrityError, match="test_control_only_hold"):
            with transaction(conn, write=True):
                conn.execute("CREATE TEMP TABLE copied AS SELECT * FROM test_control_attempt")
                conn.execute("UPDATE copied SET operation = ?, attempt_event = (SELECT min(id) FROM audit_events)", ("0" * 32,))
                conn.execute("INSERT INTO test_control_attempt SELECT * FROM copied")
        assert len(controls.peer.handoffs) == 1


def test_operator_inhibited_view_is_not_current(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        assert harness.observations.poll(PORT)
        assert view(client, PORT)["observation"]["quality"] == "current"
        arm(harness, client, OUTLET, "off")
        proof = preview(client, security)

        def damage(stage: str) -> None:
            if stage == "before-writer":
                with closing(connect(controls.database)) as conn, transaction(conn, write=True):
                    conn.execute("UPDATE test_control_observation SET boundary = boundary + 1 WHERE scope = 'outlet'")

        harness.fault = damage
        assert confirm(client, security, proof).json() == {"outcome": "unknown"}
        shown = view(client, PORT)
        assert shown["observation"]["quality"] == shown["sources"]["port"]["quality"] == "historical"
        no_handoff(controls.peer)


@pytest.mark.parametrize(
    ("submitted", "handoff", "outcome"), ((59, 59, "verified"), (60, 60, "no-attempt"), (59, 60, "no-send")),
    ids=("before", "submitted-at", "reached-in-flight"),
)
def test_operator_arm_deadline_bounds_a_fresh_proof(controls: Case, submitted: int, handoff: int, outcome: str) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, PORT, "disabled")
        controls.ticks[0] = 59
        proof = preview(client, security)

        def advance(stage: str) -> None:
            if stage == "before-writer":
                controls.ticks[0] = handoff

        harness.fault = advance
        controls.ticks[0] = submitted
        assert client.get("/api/v1/power").status_code == 200
        assert confirm(client, security, proof).json() == {"outcome": outcome}
        assert len(controls.peer.handoffs) == len(controls.peer.effects) == int(outcome == "verified")


def test_operator_arm_deadline_refuses_first_preview_before_any_read(controls: Case) -> None:
    with controls.run() as (harness, client):
        security = controls.enroll(harness, client)
        arm(harness, client, PORT, "disabled")
        controls.ticks[0] = 60
        assert client.post(f"{PREFIX}/preview", headers=security).status_code == 409
        assert controls.peer.reads == []
        no_handoff(controls.peer)


def test_operator_remap_fences_cached_and_held_polls(controls: Case) -> None:
    with controls.run() as (harness, client), closing(TestClient(client.app, base_url=ORIGIN)) as other:
        controls.enroll(harness, client)
        admin = login(other, controls.other)
        assert harness.observations.poll(PORT)
        assert view(client, PORT)["observation"]["quality"] == "current"
        held = Barrier()
        controls.peer.after_read = lambda _purpose, _reading: held.hold()
        with ThreadPoolExecutor(max_workers=1) as workers:
            late = workers.submit(harness.observations.poll, PORT)
            try:
                held.arrived()
                ended = other.patch(
                    INVENTORY + "/links/network-compute", headers=write_headers(other, admin), json={"end": True},
                )
                assert ended.status_code == 200, ended.text
                assert view(client, PORT)["observation"]["quality"] == "historical"
            finally:
                held.release.set()
            assert late.result(WAIT) is False
        controls.peer.after_read = lambda _purpose, _reading: None
        assert harness.observations.poll(PORT)
        assert view(client, PORT)["observation"]["quality"] == "current"


@pytest.mark.parametrize(
    ("answered", "authenticated"), ((replace(OUTLET, peer="wrong"), True), (NEIGHBOR_OUTLET, True), (OUTLET, False)),
    ids=("wrong-peer", "neighbor", "unauthenticated"),
)
def test_operator_misattributed_poll_is_refused(controls: Case, answered: Target, authenticated: bool) -> None:
    with controls.run() as (harness, client):
        controls.enroll(harness, client)
        controls.peer.answers["poll"] = (answered, "off", authenticated)
        assert not harness.observations.poll(OUTLET)
        assert view(client, OUTLET)["observation"]["quality"] == "unavailable"
