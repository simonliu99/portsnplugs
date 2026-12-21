import json
import time
from pathlib import Path

import pytest

from hub.tests.hosted_hub_evidence import partition, selection, write_json


class Ledger:
    def __init__(self, root: Path, work: Path, arm: str, reference: Path | None) -> None:
        self.root = root
        self.work = work
        self.arm = arm
        self.reference = reference
        self.nodeids: dict[str, str] = {}
        self.overhead = 0.0

    def pytest_collection_modifyitems(self, config: pytest.Config, items: list[pytest.Item]) -> None:
        canonical = {
            item.nodeid: item.path.relative_to(self.root).as_posix() + "::" + item.nodeid.split("::", 1)[1]
            for item in items
        }
        if len(canonical) != len(items) or len(set(canonical.values())) != len(items):
            raise pytest.UsageError("comparison collection has duplicate node IDs")
        if self.arm in ("first", "second"):
            retained = [item for item in items if partition(item.path.relative_to(self.root).as_posix()) == self.arm]
            retained_set = set(retained)
            config.hook.pytest_deselected(items=[item for item in items if item not in retained_set])
            items[:] = retained
        self.nodeids = {item.nodeid: canonical[item.nodeid] for item in items}

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        ordered = [self.nodeids[item.nodeid] for item in session.items]
        write_json(self.work / "collection.json", ordered)
        if not ordered:
            raise pytest.UsageError("comparison collection is empty")
        if self.reference is not None:
            expected = json.loads(self.reference.read_text(encoding="utf-8"))
            if ordered != selection(expected, self.arm):
                raise pytest.UsageError("comparison collection differs from the independent reference")

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        start = time.monotonic()
        record = (self.nodeids[report.nodeid], report.when, report.outcome, report.duration)
        with (self.work / "outcomes.jsonl").open("a", encoding="utf-8") as ledger:
            ledger.write(json.dumps(record) + "\n")
        self.overhead += time.monotonic() - start

    def pytest_sessionfinish(self, exitstatus: int) -> None:
        write_json(self.work / "session.json", {"exit": exitstatus, "ledger_seconds": self.overhead})
