import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal, TypedDict

from hub.db import connect, transaction
from hub.tests.operator_controls import journal
from hub.tests.operator_controls.custody import Custody, aliases, mapping
from hub.tests.operator_controls.peer import STATES, Reading, Scope, Target

Quality = Literal["current", "historical", "unavailable"]


class Observation(TypedDict):
    state: str | None
    sampled_at: str | None
    quality: Quality
    boundary: int
    sample_boundary: int | None


def row_for(conn: sqlite3.Connection, scope: Scope) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute("SELECT * FROM test_control_observation WHERE scope = ?", (scope,)).fetchone()
    if row is None:
        raise ValueError("Missing synthetic observation boundary")
    return row


def attributed(reading: Reading, target: Target) -> bool:
    return reading.authenticated and reading.target == target and reading.state in STATES[target.attribute]


class Observations:
    def __init__(self, database: Path, site: str, owner: str, custody: Custody) -> None:
        self.database, self.site, self.owner, self.custody = database, site, owner, custody

    def poll(self, target: Target) -> bool:
        with closing(connect(self.database)) as conn, transaction(conn):
            context = journal.context(conn, self.site)
            row = row_for(conn, target.scope)
            generation = row["boundary"]
            association = mapping(conn, target)
            eligible_at_start = self.eligible(conn, row, target)
            if association is None:
                return False
        reading = self.custody.peer.read(target, "poll")
        if not attributed(reading, target):
            return False
        with closing(connect(self.database)) as conn, transaction(conn, write=True), self.custody.lock:
            current = row_for(conn, target.scope)
            if (
                journal.context(conn, self.site) != context or current["boundary"] != generation
                or not eligible_at_start or reading.started <= generation
                or not self.eligible(conn, current, target) or mapping(conn, target) != association
            ):
                return False
            conn.execute(
                """
                UPDATE test_control_observation
                SET state = ?, sample_at = ?, sample_boundary = ?, sample_mapping = ? WHERE scope = ?
                """,
                (reading.state, reading.sampled_at, generation, association, target.scope),
            )
        return True

    def eligible(self, conn: sqlite3.Connection, row: sqlite3.Row, target: Target) -> bool:
        if row["blocked"]:
            return False
        if not any(target.scope in aliases(pin.scope) for pin in self.custody.commissioned):
            return True
        stored = conn.execute("SELECT review FROM test_control_context WHERE singleton = 1").fetchone()
        with self.custody.lock:
            return bool(
                stored and stored["review"] and stored["review"] == self.custody.review
                and self.custody.reviewed == self.owner
            )

    def view(self, conn: sqlite3.Connection, target: Target) -> Observation:
        row = row_for(conn, target.scope)
        association = mapping(conn, target)
        quality: Quality = "historical" if row["state"] is not None else "unavailable"
        if (
            row["state"] is not None and row["sample_boundary"] == row["boundary"]
            and self.eligible(conn, row, target) and association is not None and association == row["sample_mapping"]
        ):
            quality = "current"
        return {
            "state": row["state"], "sampled_at": row["sample_at"], "quality": quality,
            "boundary": row["boundary"], "sample_boundary": row["sample_boundary"],
        }
