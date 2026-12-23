import asyncio
import hmac
import sqlite3
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex, token_urlsafe
from typing import Annotated, Literal

from fastapi import APIRouter, FastAPI, HTTPException, Request
from pydantic import StringConstraints

from hub.api.read import Catalog, Snapshot
from hub.audit.write import host_actor
from hub.auth.http import AuthHTTP, canonical_origin
from hub.auth.store import hash_password, lookup_account, mutate_account, token_digest
from hub.db import connect, transaction
from hub.models import StrictModel, stamp
from hub.tests.operator_controls import authority, journal
from hub.tests.operator_controls.authority import Login
from hub.tests.operator_controls.custody import Approval, Custody, LedgerEntry, aliases, mapping
from hub.tests.operator_controls.observations import Observation, Observations, attributed, row_for
from hub.tests.operator_controls.peer import (
    OUTLET,
    PORT,
    STATES,
    TARGETS,
    Direction,
    Reading,
    Scope,
    Target,
)

PREFIX = "/api/v1/test-operator-controls"
HOST = host_actor("synthetic-custodian")
OperationId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
ConfirmToken = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Outcome = Literal["unknown", "pending", "held", "verified", "no-send", "no-attempt", "reconciled"]
Hook = Callable[[str], None]
ARM_SECONDS = 60
PROOF_SECONDS = 10
BUSY_SECONDS = 0.1


class CommitLost(Exception):
    pass


def no_fault(_stage: str) -> None:
    pass


def conflict(reason: str) -> HTTPException:
    return HTTPException(409, reason)


@dataclass(frozen=True)
class Arm:
    id: str
    approval: Approval
    deadline: int


@dataclass
class Slot:
    id: str
    arm: Arm
    token: str | None = None
    proof: Reading | None = None
    expires: int = 0


class Confirmation(StrictModel):
    operation: OperationId
    token: ConfirmToken


class Reconciliation(StrictModel):
    operation: OperationId


class Harness:
    def __init__(
        self, app: FastAPI, origin: str, custody: Custody, *, fresh: bool, candidate: str | None = None,
    ) -> None:
        if not origin.startswith("https://"):
            raise ValueError("Synthetic harness requires HTTPS")
        self.auth = AuthHTTP(app.state.setup.store, canonical_origin(origin))
        self.database: Path = self.auth.store.database
        self.custody, self.peer = custody, custody.peer
        self.fresh, self.expected_candidate = fresh, candidate
        self.owner = token_hex(16)
        self.arm: Arm | None = None
        self.slot: Slot | None = None
        self.active: str | None = None
        self.closing = False
        self.inhibited = False
        self.stopped: str | None = None
        self.disposing: str | None = None
        self.reconciling = False
        self.recovering = False
        self.fault: Hook = no_fault
        self._worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="test-control-writer")
        self.site = ""
        self.context = ("", "")
        self.observations = Observations(self.database, self.site, self.owner, custody)
        if fresh:
            journal.install(self.database)
        app.include_router(self.router(), include_in_schema=False)
        lifespan = app.router.lifespan_context

        @asynccontextmanager
        async def mounted(application: FastAPI) -> AsyncIterator[None]:
            try:
                async with lifespan(application):
                    self.open()
                    yield
            finally:
                self.close_admission()
                await asyncio.to_thread(self._worker.shutdown, cancel_futures=False)

        app.router.lifespan_context = mounted

    def close_admission(self) -> None:
        with self.custody.lock:
            self.closing = True
            self.arm = self.slot = None

    def open(self) -> None:
        with closing(connect(self.database)) as conn, transaction(conn, write=True):
            journal.check_schema(conn)
            self.site = str(self.auth.store.verify_site(conn)["id"])
            candidate, recovery = journal.context(conn, self.site)
            if not self.fresh:
                if candidate != self.expected_candidate:
                    raise ValueError("Unapproved test snapshot candidate")
                recovery = token_hex(16)
                conn.execute("UPDATE test_control_context SET recovery = ?", (recovery,))
            self.context = (candidate, recovery)
        self.observations = Observations(self.database, self.site, self.owner, self.custody)
        self.custody.claim(self.owner, fresh=self.fresh)
        if self.fresh:
            with self.writer() as conn, self.custody.lock:
                if self.custody.reviewed == self.owner:
                    conn.execute("UPDATE test_control_context SET review = ?", (self.custody.review,))

    def check_context(self, conn: sqlite3.Connection) -> None:
        self.auth.store.verify_site(conn)
        if journal.context(conn, self.site) != self.context:
            raise conflict("Test recovery context changed")

    @contextmanager
    def writer(self) -> Iterator[sqlite3.Connection]:
        with closing(connect(self.database, timeout=BUSY_SECONDS)) as conn:
            journal.writer_settings(conn)
            with transaction(conn, write=True):
                self.check_context(conn)
                yield conn

    def enroll(self, username: str) -> str:
        password = token_urlsafe(32)
        credential = hash_password(password)
        with self.writer() as conn, self.custody.lock:
            row = lookup_account(conn, username)
            if row is None or row["role"] != "editor" or not row["enabled"]:
                raise ValueError("Named enabled synthetic editor required")
            mutate_account(conn, row, "reset", HOST, self.auth.store.clock(), new_hash=credential)
            updated = lookup_account(conn, username)
            assert updated is not None
            conn.execute(
                "INSERT OR REPLACE INTO test_control_grant VALUES (?, ?, ?, ?, ?)",
                (row["id"], updated["epoch"], self.site, self.context[1], self.custody.commissioning),
            )
            self.fault("grant-audit")
            journal.record(conn, HOST, self.auth.store.clock(), "grant", site=self.site, subject=row["id"])
        return password

    def revoke(self, username: str) -> None:
        with self.writer() as conn, self.custody.lock:
            row = lookup_account(conn, username)
            assert row is not None
            conn.execute("DELETE FROM test_control_grant WHERE account = ?", (row["id"],))
            journal.record(conn, HOST, self.auth.store.clock(), "revoke", site=self.site, subject=row["id"])

    def attest(self, token: str, target: Target, direction: Direction) -> Approval:
        with closing(connect(self.database)) as conn, transaction(conn):
            self.check_context(conn)
            session = self.auth.store.resolve(conn, token)
            association = mapping(conn, target)
            if session is None or association is None or direction not in STATES[target.attribute]:
                raise conflict("Synthetic commissioning unavailable")
            digest = token_digest(token)
            row = conn.execute("SELECT epoch FROM sessions WHERE token_hash = ?", (digest,)).fetchone()
            return self.custody.attest(target, direction, association, self.site, self.context, digest,
                                       session.account_id, row["epoch"])

    def authorize_arm(self, token: str, approval: Approval) -> None:
        with self.writer() as conn, self.custody.lock:
            session = self.auth.store.resolve(conn, token)
            if session is None:
                raise HTTPException(401, "Sign in required")
            digest = token_digest(token)
            row = conn.execute("SELECT epoch, expires_at FROM sessions WHERE token_hash = ?", (digest,)).fetchone()
            current = Login(session, digest, row["epoch"], row["expires_at"], self.site, self.context)
            authority.require_grant(conn, current, self.custody)
            self.check_approval(conn, current, approval)
            if (
                self.closing or self.inhibited or self.arm is not None or self.active is not None
                or self.reconciling or self.recovering or self.disposing is not None or conn.execute(
                    "SELECT 1 FROM test_control_attempt WHERE terminal IS NULL"
                ).fetchone() is not None
            ):
                raise conflict("Synthetic action unavailable")
            for operation, entry in self.custody.ledger.items():
                if entry.attempted and operation not in self.custody.gaps:
                    try:
                        outcome, _boundary = self.read_result(conn, operation)
                    except ValueError:
                        outcome = "unknown"
                    if outcome not in ("verified", "no-send", "reconciled"):
                        self.inhibited = True
                        raise conflict("Synthetic journal continuity unavailable")
            self.arm = Arm(token_hex(16), approval, self.peer.monotonic() + ARM_SECONDS)

    def check_approval(
        self, conn: sqlite3.Connection, current: Login, approval: Approval, *, reviewed: bool = True,
    ) -> None:
        if (
            not self.custody.current(self.owner, approval, reviewed=reviewed) or current.site != approval.site
            or current.context != approval.context or current.token_hash != approval.session
            or current.session.account_id != approval.account or current.epoch != approval.epoch
            or mapping(conn, approval.target) != approval.mapping
        ):
            raise conflict("Synthetic custody or mapping changed")

    def check_arm(self, conn: sqlite3.Connection, current: Login, arm: Arm) -> None:
        authority.require_grant(conn, current, self.custody)
        self.check_approval(conn, current, arm.approval)
        if self.closing or self.inhibited or self.peer.monotonic() >= arm.deadline:
            raise conflict("Synthetic arm ended")

    def proof_valid(self, proof: Reading, target: Target) -> bool:
        return attributed(proof, target) and 0 <= self.peer.monotonic() - proof.monotonic < PROOF_SECONDS

    def preview(self, request: Request) -> dict[str, object]:
        with closing(connect(self.database)) as conn, transaction(conn), self.custody.lock:
            current = authority.login(self.auth, conn, request, write=True)
            arm = self.arm
            if arm is None or self.slot is not None:
                raise conflict("Synthetic preview unavailable")
            self.check_arm(conn, current, arm)
            slot = Slot(token_hex(16), arm)
            self.slot = slot
            self.custody.ledger[slot.id] = LedgerEntry(arm.approval.target, self.owner, arm.approval.account, False)
        approval = arm.approval
        try:
            proof = self.peer.read(approval.target, "preview")
            with closing(connect(self.database)) as conn, transaction(conn), self.custody.lock:
                current = authority.login(self.auth, conn, request, write=True)
                if self.slot is not slot or self.arm is not arm:
                    raise conflict("Synthetic preview invalidated")
                self.check_arm(conn, current, arm)
                if not self.proof_valid(proof, approval.target) or proof.state == approval.direction:
                    raise conflict("Synthetic state unavailable or already requested")
                slot.proof, slot.token = proof, token_hex(32)
                slot.expires = min(arm.deadline, proof.monotonic + PROOF_SECONDS)
                return {
                    "operation": slot.id, "token": slot.token, "scope": approval.target.scope,
                    "target": approval.target.component, "attribute": approval.target.attribute,
                    "before": proof.state, "desired": approval.direction, "sampled_at": proof.sampled_at,
                    "interruption": approval.attached, "recovery": self.context[1],
                }
        except BaseException:
            with self.custody.lock:
                if self.slot is slot:
                    self.arm = self.slot = None
            raise

    def stop(self) -> None:
        with self.custody.lock:
            slot = self.slot
            self.arm = self.slot = None
            self.stopped = self.active
            if slot is not None:
                self.disposing = slot.id
        if slot is not None:
            try:
                self.fault("before-stop-disposition")
                self.record_no_attempt(slot)
            finally:
                with self.custody.lock:
                    self.disposing = None

    def record_no_attempt(self, slot: Slot) -> None:
        approval = slot.arm.approval
        with self.writer() as conn, self.custody.lock:
            ledger = self.custody.ledger.get(slot.id)
            if (
                ledger is None or ledger.attempted or self.custody.reviewed != self.owner
                or self.inhibited or conn.execute(
                    """
                    SELECT 1 FROM test_control_attempt
                    WHERE operation = ? OR (terminal IS NULL AND scope IN (?, ?))
                    """,
                    (slot.id, *aliases(approval.target.scope)),
                ).fetchone() is not None
            ):
                return
            boundary = self.peer.order.next()
            event = journal.record(
                conn, HOST, self.auth.store.clock(), "no-attempt", site=self.site, subject=slot.id,
                scope=approval.target.scope, boundary=boundary,
            )
            conn.execute(
                "INSERT INTO test_control_no_attempt VALUES (?, ?, ?, ?, ?)",
                (slot.id, approval.account, approval.target.scope, event, boundary),
            )
            conn.execute(
                "UPDATE test_control_observation SET boundary = ? WHERE scope IN (?, ?)", (boundary, *aliases(approval.target.scope)),
            )

    def consume(self, request: Request, body: Confirmation) -> Slot:
        with closing(connect(self.database)) as conn, transaction(conn), self.custody.lock:
            current = authority.login(self.auth, conn, request, write=True)
            slot = self.slot
            if (
                slot is None or slot.token is None or slot.id != body.operation
                or slot.arm.approval.session != current.token_hash or not hmac.compare_digest(slot.token, body.token)
            ):
                raise conflict("Synthetic confirmation unavailable")
            self.arm = self.slot = None
            self.active = slot.id
            return slot

    def reserve(self, slot: Slot, request: Request) -> None:
        approval = slot.arm.approval
        with self.writer() as conn, self.custody.lock:
            current = authority.login(self.auth, conn, request, write=True)
            self.check_arm(conn, current, slot.arm)
            if self.peer.monotonic() >= slot.expires:
                raise conflict("Synthetic preview expired")
            boundary = self.peer.order.next()
            self.fault("attempt-audit")
            audit = journal.record(
                conn, current.session.actor, self.auth.store.clock(), "attempt", site=self.site, subject=slot.id,
                scope=approval.target.scope, state=approval.direction, boundary=boundary,
            )
            conn.execute(
                """
                INSERT INTO test_control_attempt
                    (operation, arm, account, owner, recovery, scope, desired, attempt_event, reservation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (slot.id, slot.arm.id, approval.account, self.owner, self.context[1], approval.target.scope,
                 approval.direction, audit, boundary),
            )
            conn.execute(
                "UPDATE test_control_observation SET blocked = 1, boundary = ? WHERE scope IN (?, ?)",
                (boundary, *aliases(approval.target.scope)),
            )
            self.fault("before-reservation-commit")
        with self.custody.lock:
            self.custody.ledger[slot.id] = LedgerEntry(approval.target, self.owner, approval.account, True)
        self.fault("after-reservation-commit")

    def attempt(self, conn: sqlite3.Connection, operation: str) -> sqlite3.Row | None:
        row: sqlite3.Row | None = conn.execute(
            "SELECT * FROM test_control_attempt WHERE operation = ?", (operation,),
        ).fetchone()
        if row is not None and not journal.matches(
            conn, row["attempt_event"], "attempt", site=self.site, subject=operation, scope=row["scope"],
            state=row["desired"], boundary=row["reservation"], account=row["account"],
        ):
            raise ValueError("Contradictory test attempt evidence")
        return row

    @staticmethod
    def hold_fenced(conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        return all(
            fence["blocked"] and fence["boundary"] == row["reservation"]
            for fence in (row_for(conn, scope) for scope in aliases(row["scope"]))
        )

    def terminal(self, conn: sqlite3.Connection, row: sqlite3.Row, event: journal.Terminal, proof: Reading | None,
                 actor: Login | None) -> None:
        if not self.hold_fenced(conn, row):
            raise ValueError("Contradictory test hold evidence")
        operation, scope = row["operation"], row["scope"]
        boundary = self.peer.order.next()
        actual = proof.state if proof is not None else None
        self.fault("terminal-audit")
        audit = journal.record(
            conn, actor.session.actor if actor is not None else HOST, self.auth.store.clock(), event,
            site=self.site, subject=operation, scope=scope, state=actual, boundary=boundary,
        )
        closed = conn.execute(
            """
            UPDATE test_control_attempt SET terminal = ?, terminal_event = ?, boundary = ?, actual = ?
            WHERE operation = ? AND arm = ? AND terminal IS NULL
            """,
            (event, audit, boundary, actual, operation, row["arm"]),
        )
        if closed.rowcount != 1:
            raise conflict("Synthetic hold changed")
        conn.execute(
            "UPDATE test_control_observation SET blocked = 0, boundary = ? WHERE scope IN (?, ?)", (boundary, *aliases(scope)),
        )
        self.fault("before-terminal-commit")

    def read_result(self, conn: sqlite3.Connection, operation: str) -> tuple[Outcome, int | None]:
        row = self.attempt(conn, operation)
        if row is None:
            disposition = conn.execute(
                "SELECT * FROM test_control_no_attempt WHERE operation = ?", (operation,),
            ).fetchone()
            if disposition is not None:
                if not journal.matches(
                    conn, disposition["event"], "no-attempt", site=self.site, subject=operation,
                    scope=disposition["scope"], boundary=disposition["boundary"],
                ):
                    raise ValueError("Contradictory test no-attempt evidence")
                return "no-attempt", int(disposition["boundary"])
            with self.custody.lock:
                if operation in self.custody.gaps:
                    return "unknown", None
                entry = self.custody.ledger.get(operation)
                return ("pending" if entry is not None and not entry.attempted else "unknown"), None
        observation = row_for(conn, row["scope"])
        if row["terminal"] is None:
            if not self.hold_fenced(conn, row):
                raise ValueError("Contradictory test hold evidence")
            return "held", int(row["reservation"])
        if observation["boundary"] < row["boundary"] or not journal.matches(
            conn, row["terminal_event"], row["terminal"], site=self.site, subject=operation, scope=row["scope"],
            state=row["actual"], boundary=row["boundary"],
        ):
            raise ValueError("Contradictory test terminal evidence")
        return row["terminal"], int(row["boundary"])

    def durable_result(self, operation: str) -> Outcome:
        try:
            with closing(connect(self.database)) as conn, transaction(conn):
                self.check_context(conn)
                outcome, _boundary = self.read_result(conn, operation)
            if outcome == "unknown":
                with self.custody.lock:
                    self.inhibited = True
            return outcome
        except (ValueError, sqlite3.Error, HTTPException):
            with self.custody.lock:
                self.inhibited = True
            return "unknown"

    def certify_no_send(self, slot: Slot) -> None:
        with self.writer() as conn, self.custody.lock:
            row = self.attempt(conn, slot.id)
            if (
                row is not None and row["owner"] == self.owner and self.custody.reviewed == self.owner
                and self.active == slot.id and not any(receipt.operation == slot.id for receipt in self.peer.handoffs)
            ):
                self.terminal(conn, row, "no-send", None, None)
        self.fault("after-terminal-commit")

    def perform(self, slot: Slot, request: Request) -> Outcome:
        receipt = None
        reserved = False
        approval = slot.arm.approval
        try:
            try:
                self.reserve(slot, request)
                reserved = True
            except CommitLost:
                return self.durable_result(slot.id)
            self.fault("before-preflight")
            proof = self.peer.read(approval.target, "preflight")
            self.fault("before-writer")
            with self.writer() as conn:
                current = authority.login(self.auth, conn, request, write=True)
                self.fault("after-session-query")
                with self.custody.lock:
                    self.check_arm(conn, current, slot.arm)
                    preview = slot.proof
                    row = self.attempt(conn, slot.id)
                    if (
                        preview is None or proof.started <= preview.started or proof.state != preview.state
                        or not self.proof_valid(proof, approval.target) or self.peer.monotonic() >= slot.expires
                        or stamp(self.auth.store.clock()) >= current.expires_at or self.active != slot.id
                        or self.stopped == slot.id
                        or row is None or row["terminal"] is not None or row["arm"] != slot.arm.id
                        or row["recovery"] != self.context[1] or not self.hold_fenced(conn, row)
                    ):
                        raise conflict("Synthetic handoff refused")
                    receipt = self.peer.handoff(slot.id, approval.target, approval.direction)
            self.fault("after-handoff")
            self.peer.response(receipt)
            verified = self.peer.read(approval.target, "verify")
            settled = self.peer.settlement(slot.id)
            if (
                settled is not None and verified.started > max(settled, receipt.order)
                and self.proof_valid(verified, approval.target) and verified.state == approval.direction
            ):
                with self.writer() as conn, self.custody.lock:
                    row = self.attempt(conn, slot.id)
                    if row is None or self.active != slot.id or row["terminal"] is not None:
                        raise ValueError("Synthetic hold lost")
                    if (
                        not self.custody.current(self.owner, approval)
                        or not self.proof_valid(verified, approval.target)
                    ):
                        raise conflict("Synthetic custody changed during settlement")
                    self.terminal(conn, row, "verified", verified, current)
                self.fault("after-terminal-commit")
        except (HTTPException, sqlite3.Error, ValueError, TimeoutError, CommitLost):
            try:
                if receipt is None:
                    if reserved:
                        self.certify_no_send(slot)
                    else:
                        self.record_no_attempt(slot)
            except (HTTPException, sqlite3.Error, ValueError, CommitLost):
                pass

        return self.durable_result(slot.id)

    def run_claimed(self, slot: Slot, request: Request) -> Outcome:
        try:
            return self.perform(slot, request)
        finally:
            with self.custody.lock:
                self.active = self.stopped = None

    async def confirm(self, request: Request, body: Confirmation) -> Outcome:
        slot = self.consume(request, body)
        future = asyncio.wrap_future(self._worker.submit(self.run_claimed, slot, request))

        def collect(result: asyncio.Future[Outcome]) -> None:
            if not result.cancelled():
                result.exception()

        future.add_done_callback(collect)
        return await asyncio.shield(future)

    def recover(self, coverage: frozenset[Target]) -> None:
        with self.custody.lock:
            if (
                self.custody.owner != self.owner or self.active is not None or self.reconciling
                or self.recovering or self.arm is not None or self.disposing is not None or self.closing
            ):
                raise conflict("Exclusive synthetic ownership required for recovery")
            version = self.custody.version
            self.recovering = True
        try:
            self.fault("before-recovery-settlement")
            if coverage != self.custody.commissioned or not self.peer.settled_targets(coverage):
                raise conflict("Independent settlement and full synthetic coverage required")
            self.fault("after-recovery-settlement")
            with self.writer() as conn, self.custody.lock:
                if (
                    self.custody.owner != self.owner or self.custody.version != version
                    or not self.custody.recovery_available or self.closing
                ):
                    raise conflict("Synthetic custody changed during recovery")
                rows = conn.execute("SELECT operation FROM test_control_attempt").fetchall()
                present = {str(row["operation"]) for row in rows}
                for operation in present:
                    self.read_result(conn, operation)
                lost = {
                    operation for operation, entry in self.custody.ledger.items()
                    if entry.attempted and operation not in present
                }
                boundary = self.peer.order.next()
                for operation in sorted(lost):
                    journal.record(
                        conn, HOST, self.auth.store.clock(), "gap", site=self.site, subject=operation,
                        scope=self.custody.ledger[operation].target.scope, boundary=boundary,
                    )
                journal.record(
                    conn, HOST, self.auth.store.clock(), "recovery", site=self.site, subject=self.context[0],
                    boundary=boundary,
                )
                conn.execute("UPDATE test_control_observation SET boundary = ? WHERE blocked = 0", (boundary,))
                review = token_hex(16)
                conn.execute("UPDATE test_control_context SET review = ?", (review,))
            with self.custody.lock:
                if self.custody.owner != self.owner or self.custody.version != version:
                    raise conflict("Synthetic custody changed during recovery")
                self.custody.gaps.update(lost)
                self.custody.approve_review(self.owner, review)
                self.inhibited = False
        finally:
            with self.custody.lock:
                self.recovering = False

    def reconcile(self, request: Request, operation: str) -> Outcome:
        with closing(connect(self.database)) as conn, transaction(conn), self.custody.lock:
            if self.active is not None or self.reconciling or self.recovering or self.closing:
                raise conflict("Synthetic attempt is still draining")
            current = authority.login(self.auth, conn, request, write=True)
            authority.require_grant(conn, current, self.custody)
            row = self.attempt(conn, operation)
            approval = self.custody.approval
            if row is None or row["terminal"] is not None or approval is None or approval.target.scope != row["scope"]:
                raise conflict("Synthetic hold unavailable")
            self.check_approval(conn, current, approval)
            self.reconciling = True
        try:
            proof = self.peer.read(approval.target, "reconcile")
            settlement = self.peer.settlement(operation)
            receipt = next((value for value in self.peer.handoffs if value.operation == operation), None)
            if (
                not self.proof_valid(proof, approval.target)
                or (receipt is not None and (settlement is None or proof.started <= settlement))
                or not self.peer.settled_targets(frozenset((approval.target,)))
            ):
                raise conflict("Independent synthetic settlement unavailable")
            with self.writer() as conn, self.custody.lock:
                current = authority.login(self.auth, conn, request, write=True)
                authority.require_grant(conn, current, self.custody)
                self.check_approval(conn, current, approval)
                hold = self.attempt(conn, operation)
                if (
                    self.closing or hold is None or hold["terminal"] is not None
                    or hold["arm"] != row["arm"] or hold["reservation"] != row["reservation"]
                    or not self.hold_fenced(conn, hold)
                    or not self.proof_valid(proof, approval.target)
                ):
                    raise conflict("Synthetic hold changed")
                self.terminal(conn, hold, "reconciled" if receipt is not None else "no-send", proof, current)
            self.fault("after-terminal-commit")
            return self.durable_result(operation)
        except CommitLost:
            return self.durable_result(operation)
        finally:
            with self.custody.lock:
                self.reconciling = False

    def status(
        self, conn: sqlite3.Connection, current: Login, operation: str, scope: Scope | None = None,
    ) -> dict[str, object] | None:
        authority.require_grant(conn, current, self.custody)
        with self.custody.lock:
            entry = self.custody.ledger.get(operation)
            if entry is None:
                return {"outcome": "unknown", "boundary": None}
            if entry.account != current.session.account_id or (scope is not None and scope != entry.target.scope):
                return None
            if self.inhibited or self.custody.reviewed != self.owner:
                return {"outcome": "unknown", "boundary": None}
        try:
            outcome, boundary = self.read_result(conn, operation)
        except ValueError:
            outcome, boundary = "unknown", None
        return {"outcome": outcome, "boundary": boundary}

    def view(
        self, request: Request, scope: Scope, operation: str | None, node: str | None,
    ) -> dict[str, object]:
        with closing(connect(self.database)) as conn, transaction(conn):
            current = authority.login(self.auth, conn, request)
            self.check_context(conn)
            self.fault("after-view-snapshot")
            visible = None
            if operation is not None:
                try:
                    visible = self.status(conn, current, operation, scope)
                except HTTPException as exc:
                    if exc.status_code != 403:
                        raise
            observation: Observation = self.observations.view(conn, TARGETS[scope])
            sources = {target.scope: self.observations.view(conn, target) for target in (PORT, OUTLET)}
            if self.inhibited:
                for sample in (observation, *sources.values()):
                    if sample["quality"] == "current":
                        sample["quality"] = "historical"
            inventory = Snapshot(
                conn, Catalog((), None), self.auth.store.clock(), self.auth.store.verify_site(conn),
            )
            return {
                "observation": observation, "operation": visible, "recovery": current.context[1],
                "switches": inventory.switches(node), "pdus": inventory.pdus(node),
                "sources": sources,
            }

    def router(self) -> APIRouter:
        router = APIRouter(prefix=PREFIX)

        @router.post("/preview")
        def preview(request: Request) -> dict[str, object]:
            authority.request_boundary(self.auth, request)
            return self.preview(request)

        @router.post("/confirm")
        async def confirm(request: Request, body: Confirmation) -> dict[str, Outcome]:
            authority.request_boundary(self.auth, request)
            return {"outcome": await self.confirm(request, body)}

        @router.post("/reconcile")
        def reconcile(request: Request, body: Reconciliation) -> dict[str, Outcome]:
            authority.request_boundary(self.auth, request)
            try:
                return {"outcome": self.reconcile(request, body.operation)}
            except sqlite3.Error as exc:
                raise HTTPException(503, "Synthetic reconciliation unavailable") from exc

        @router.get("/status/{operation}")
        def status(request: Request, operation: OperationId) -> dict[str, object]:
            authority.request_boundary(self.auth, request)
            with closing(connect(self.database)) as conn, transaction(conn):
                current = authority.login(self.auth, conn, request)
                result = self.status(conn, current, operation)
                if result is None:
                    raise HTTPException(404, "Synthetic status unavailable")
                return result

        @router.get("/view/{scope}")
        def view(
            request: Request, scope: Scope, operation: OperationId | None = None, node: str | None = None,
        ) -> dict[str, object]:
            authority.request_boundary(self.auth, request)
            return self.view(request, scope, operation, node)

        return router
