import json
import sqlite3
from dataclasses import dataclass
from secrets import token_hex
from threading import RLock

from hub.tests.operator_controls.peer import Direction, Peer, Scope, Target

PARTS: dict[Scope, tuple[str, str, str]] = {
    "port": ("fabric", "p3", "port"),
    "outlet": ("strip-a", "o1", "outlet"),
    "neighbor-port": ("fabric", "p2", "port"),
    "neighbor-outlet": ("strip-a", "o2", "outlet"),
}
SOURCES = {"fabric": "source-switch", "strip-a": "source-pdu-a"}



def aliases(scope: Scope) -> tuple[Scope, Scope]:
    return ("port", "neighbor-port") if scope in ("port", "neighbor-port") else ("outlet", "neighbor-outlet")


def mapping(conn: sqlite3.Connection, target: Target) -> str | None:
    asset, component, kind = PARTS[target.scope]
    part = conn.execute(
        """
        SELECT c.label, c.device_key, c.bank_id FROM components c JOIN assets a ON a.id = c.asset_id
        WHERE c.asset_id = ? AND c.id = ? AND c.kind = ? AND c.retired_at IS NULL AND a.retired_at IS NULL
        """,
        (asset, component, kind),
    ).fetchone()
    source = conn.execute(
        """
        SELECT b.id, b.object_id, b.generation, b.suspended, b.restore_inhibited,
            b.manifest_digest, r.revision, r.adapter
        FROM source_bindings b LEFT JOIN reader_sources r ON b.id = r.id
        WHERE b.asset_id = ? AND (b.id = ? OR r.id IS NOT NULL)
        """,
        (asset, SOURCES[asset]),
    ).fetchall()
    links = conn.execute(
        """
        SELECT id, kind, a_asset, a_component, b_asset, b_component, revision FROM links
        WHERE ended_at IS NULL AND ((a_asset = ? AND a_component = ?) OR (b_asset = ? AND b_component = ?))
        ORDER BY id
        """,
        (asset, component, asset, component),
    ).fetchall()
    if part is None or len(source) != 1 or source[0]["suspended"] or source[0]["restore_inhibited"]:
        return None
    return json.dumps([tuple(part), tuple(source[0]), [tuple(link) for link in links]])


@dataclass(frozen=True)
class Approval:
    version: int
    target: Target
    direction: Direction
    mapping: str
    site: str
    context: tuple[str, str]
    session: str
    account: str
    epoch: int
    attached: str
    recovery: str


@dataclass(frozen=True)
class LedgerEntry:
    target: Target
    owner: str
    account: str
    attempted: bool


class Custody:
    def __init__(self, peer: Peer, commissioned: frozenset[Target]) -> None:
        self.lock = RLock()
        self.peer = peer
        self.commissioned = commissioned
        self.commissioning = token_hex(16)
        self.owner: str | None = None
        self.reviewed: str | None = None
        self.review: str | None = None
        self.version = 0
        self.recovery_available = True
        self.clock_trusted = True
        self.approval: Approval | None = None
        self.ledger: dict[str, LedgerEntry] = {}
        self.gaps: set[str] = set()

    def claim(self, owner: str, *, fresh: bool) -> bool:
        with self.lock:
            if self.owner is not None:
                return False
            self.owner = owner
            if fresh and not self.ledger:
                self.approve_review(owner, token_hex(16))
            return True

    def approve_review(self, owner: str, review: str) -> None:
        with self.lock:
            self.reviewed, self.review = owner, review

    def retire(self, owner: str) -> None:
        with self.lock:
            if self.owner == owner:
                self.invalidate()
                self.owner = self.reviewed = self.review = None

    def invalidate(self) -> None:
        with self.lock:
            self.version += 1
            self.approval = None

    def attest(
        self, target: Target, direction: Direction, association: str, site: str,
        context: tuple[str, str], session: str, account: str, epoch: int,
    ) -> Approval:
        with self.lock:
            if target not in self.commissioned or not self.recovery_available:
                raise ValueError("No synthetic custody approval")
            self.version += 1
            self.approval = Approval(
                self.version, target, direction, association, site, context, session, account, epoch,
                "synthetic-independent-load", "synthetic-independent-recovery",
            )
            return self.approval

    def current(self, owner: str, approval: Approval, *, reviewed: bool = True) -> bool:
        return (
            self.owner == owner and (not reviewed or self.reviewed == owner)
            and self.recovery_available and self.clock_trusted and self.approval == approval
        )
