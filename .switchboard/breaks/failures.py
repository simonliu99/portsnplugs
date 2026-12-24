"""Pytest plugin: write each failure's own test line and message as one JSON object per line."""

import json
import os
from collections.abc import Iterator
from typing import Any

import pytest


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    report: Any = yield
    if report.failed and call.excinfo is not None:
        frames = [entry for entry in call.excinfo.traceback if entry.name == item.name.partition("[")[0]]
        record = {"test": item.nodeid.partition("::")[2], "when": report.when, "type": call.excinfo.typename,
                  "line": str(frames[0].statement).strip().splitlines()[0] if frames else "",
                  "message": call.excinfo.exconly().splitlines()[0][:160]}
        with open(os.environ["FAILURES"], "a") as stream:
            stream.write(json.dumps(record) + "\n")
    return report
