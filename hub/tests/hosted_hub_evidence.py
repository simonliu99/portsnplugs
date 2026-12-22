import json
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

BOUNDARY = "hub/tests/test_inventory_http.py"
PHASES = ("setup", "call", "teardown")
OUTCOMES = ("passed", "failed", "skipped")


class EvidenceError(Exception):
    pass


def partition(path: str) -> str:
    return "first" if path <= BOUNDARY else "second"


def selection(nodeids: list[str], arm: str) -> list[str]:
    if arm in ("reference", "serial"):
        return nodeids
    return [nodeid for nodeid in nodeids if partition(nodeid.split("::", 1)[0]) == arm]


def write_json(path: Path, value: object) -> None:
    pending = path.with_suffix(".pending")
    pending.write_text(json.dumps(value), encoding="utf-8")
    pending.replace(path)


def read_nodeids(path: Path) -> list[str]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or not value or not all(isinstance(node, str) and "::" in node for node in value):
        raise EvidenceError("collection-invalid")
    nodes = [str(node) for node in value]
    if len(nodes) != len(set(nodes)):
        raise EvidenceError("collection-duplicate")
    return nodes


@dataclass
class WorkerLedger:
    completed: dict[str, tuple[str, ...]] = field(default_factory=dict)
    phase_counts: Counter[tuple[str, str]] = field(default_factory=Counter)
    phase_seconds: dict[str, float] = field(default_factory=lambda: dict.fromkeys(PHASES, 0.0))
    expected: int = 0
    collected: int = 0
    incomplete: int = 0
    truncated: bool = False
    overhead: float | None = None


def read_ledger(directory: Path, universe: list[str], arm: str, deadline_reached: bool) -> WorkerLedger:
    expected = selection(universe, arm)
    if not expected:
        raise EvidenceError("selection-empty")
    ledger = WorkerLedger(expected=len(expected))
    collection = directory / "collection.json"
    rows = directory / "outcomes.jsonl"
    if not collection.is_file():
        if deadline_reached and not rows.exists():
            return ledger
        raise EvidenceError("collection-missing")
    nodes = read_nodeids(collection)
    ledger.collected = len(nodes)
    if nodes != expected:
        raise EvidenceError("collection-order-or-coverage")
    records = rows.read_text(encoding="utf-8").splitlines(keepends=True) if rows.exists() else []
    if records and not records[-1].endswith("\n"):
        records.pop()
        ledger.truncated = True
    pending: list[str] = []
    position = 0
    for line in records:
        node, phase, outcome, duration = json.loads(line)
        if position >= len(nodes) or node != nodes[position]:
            raise EvidenceError("protocol-order-or-duplicate")
        if type(duration) not in (float, int) or duration < 0 or not math.isfinite(duration):
            raise EvidenceError("phase-duration-invalid")
        expected_phases = PHASES if not pending or pending[0] == "passed" else ("setup", "teardown")
        if len(pending) >= len(expected_phases) or phase != expected_phases[len(pending)] or outcome not in OUTCOMES:
            raise EvidenceError("protocol-phase-invalid")
        ledger.phase_counts[(phase, outcome)] += 1
        ledger.phase_seconds[phase] += duration
        pending.append(outcome)
        if phase == "teardown":
            ledger.completed[nodes[position]] = tuple(pending)
            pending.clear()
            position += 1
    ledger.incomplete = len(nodes) - len(ledger.completed)
    if not deadline_reached and (ledger.incomplete or ledger.truncated):
        raise EvidenceError("protocol-incomplete")
    if not deadline_reached and any(ledger.phase_counts[phase, "failed"] for phase in PHASES):
        raise EvidenceError("protocol-failed")
    session = directory / "session.json"
    if session.is_file():
        outcome = json.loads(session.read_text(encoding="utf-8"))
        exit_code = outcome["exit"]
        if type(exit_code) is not int or (not deadline_reached and exit_code != 0):
            raise EvidenceError("session-exit-invalid")
        value = outcome["ledger_seconds"]
        if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
            raise EvidenceError("ledger-overhead-invalid")
        ledger.overhead = float(value)
    elif not deadline_reached:
        raise EvidenceError("session-outcome-missing")
    return ledger


def report_ledger(arm: str, ledger: WorkerLedger) -> None:
    print(f"worker={arm} expected={ledger.expected} collected={ledger.collected} "
          f"complete={len(ledger.completed)} incomplete={ledger.expected - len(ledger.completed)} "
          f"truncated={str(ledger.truncated).lower()} "
          f"ledger_seconds={ledger.overhead if ledger.overhead is not None else 'unavailable'}", flush=True)
    for phase in PHASES:
        counts = " ".join(f"{outcome}={ledger.phase_counts[phase, outcome]}" for outcome in OUTCOMES)
        print(f"worker={arm} phase={phase} {counts} summed_seconds={ledger.phase_seconds[phase]:.3f}", flush=True)
