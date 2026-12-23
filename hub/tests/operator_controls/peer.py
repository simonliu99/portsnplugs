from collections.abc import Callable
from dataclasses import dataclass
from threading import RLock
from typing import Literal

Scope = Literal["port", "outlet", "neighbor-port", "neighbor-outlet"]
State = Literal["enabled", "disabled", "on", "off", "transition"]
Direction = Literal["enabled", "disabled", "on", "off"]
ReadPurpose = Literal["preview", "preflight", "verify", "reconcile", "poll"]


@dataclass(frozen=True)
class Target:
    scope: Scope
    peer: str
    component: str
    attribute: Literal["admin", "energized"]
    profile: str = "synthetic-v1"
    configuration: int = 1


PORT = Target("port", "synthetic-switch", "access-1", "admin")
OUTLET = Target("outlet", "synthetic-pdu", "load-1", "energized")
NEIGHBOR_PORT = Target("neighbor-port", PORT.peer, "access-2", "admin")
NEIGHBOR_OUTLET = Target("neighbor-outlet", OUTLET.peer, "load-2", "energized")
TARGETS = {target.scope: target for target in (PORT, OUTLET, NEIGHBOR_PORT, NEIGHBOR_OUTLET)}
STATES = {"admin": ("enabled", "disabled"), "energized": ("on", "off")}


@dataclass(frozen=True)
class Reading:
    target: Target
    state: State | None
    authenticated: bool
    started: int
    monotonic: int
    sampled_at: str


@dataclass(frozen=True)
class Receipt:
    operation: str
    target: Target
    desired: Direction
    order: int


class Timeline:
    def __init__(self) -> None:
        self._order = 0
        self._lock = RLock()

    def next(self) -> int:
        with self._lock:
            self._order += 1
            return self._order


def ignore_read(_purpose: ReadPurpose, _reading: Reading) -> None:
    pass


def ignore_receipt(_receipt: Receipt) -> None:
    pass


class Peer:
    def __init__(self, order: Timeline, monotonic: Callable[[], int], wall: Callable[[], str]) -> None:
        self.order = order
        self.monotonic = monotonic
        self.wall = wall
        self.states: dict[Target, State] = {
            PORT: "enabled", OUTLET: "on", NEIGHBOR_PORT: "disabled", NEIGHBOR_OUTLET: "off",
        }
        self.reads: list[tuple[ReadPurpose, Reading]] = []
        self.handoffs: list[Receipt] = []
        self.effects: list[Receipt] = []
        self.settled_at: dict[str, int] = {}
        self.answers: dict[ReadPurpose, tuple[Target, State | None, bool]] = {}
        self.after_read: Callable[[ReadPurpose, Reading], None] = ignore_read
        self.before_handoff: Callable[[Receipt], None] = ignore_receipt
        self.before_response: Callable[[Receipt], None] = ignore_receipt
        self.auto_effect = True
        self.acknowledge = True
        self._lock = RLock()

    def read(self, target: Target, purpose: ReadPurpose) -> Reading:
        with self._lock:
            actual, state, authenticated = self.answers.get(purpose, (target, self.states[target], True))
            reading = Reading(actual, state, authenticated, self.order.next(), self.monotonic(), self.wall())
            self.reads.append((purpose, reading))
        self.after_read(purpose, reading)
        return reading

    def handoff(self, operation: str, target: Target, desired: Direction) -> Receipt:
        with self._lock:
            if target not in (PORT, OUTLET) or desired not in STATES[target.attribute]:
                raise AssertionError("Independent peer rejected the handoff permission")
            receipt = Receipt(operation, target, desired, self.order.next())
            self.before_handoff(receipt)
            self.handoffs.append(receipt)
            return receipt

    def response(self, receipt: Receipt) -> bool:
        self.before_response(receipt)
        if self.auto_effect:
            self.settle(receipt, apply=True)
        return self.acknowledge

    def settle(self, receipt: Receipt, *, apply: bool) -> None:
        with self._lock:
            assert receipt in self.handoffs and receipt.operation not in self.settled_at
            if apply:
                self.states[receipt.target] = receipt.desired
                self.effects.append(receipt)
            self.settled_at[receipt.operation] = self.order.next()

    def settlement(self, operation: str) -> int | None:
        with self._lock:
            return self.settled_at.get(operation)

    def settled_targets(self, targets: frozenset[Target]) -> bool:
        with self._lock:
            return all(
                receipt.operation in self.settled_at for receipt in self.handoffs if receipt.target in targets
            )
