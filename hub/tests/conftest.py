"""Redact setup codes and machine credentials from pytest reports."""

import re
from collections.abc import Generator

import pytest

from hub.auth.setup import CODE
from hub.tests.readers import nut_servers, readers, simulator_log
from hub.tests.sentry import snmp_records, snmp_server

# Reader source fixtures, shared by the reader, backup, export and live cases.
__all__ = ["nut_servers", "readers", "simulator_log", "snmp_records", "snmp_server"]
REDACTED = "[redacted]"
PRIVATE_VALUE = re.compile(rf"{CODE.pattern}|(?<![0-9a-f])[0-9a-f]{{32}}\.[0-9a-f]{{64}}(?![0-9a-f])")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None],
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    # Captured output triggers a failure. Pytest's rewritten assertions can also include header arguments.
    report = yield
    phase = str(report.when)
    printed = False
    sections: list[tuple[str, str]] = []
    for name, content in report.sections:
        if PRIVATE_VALUE.search(content):
            printed = printed or name.endswith(phase)
            content = PRIVATE_VALUE.sub(REDACTED, content)
        sections.append((name, content))
    report.sections = sections
    failure = report.longreprtext
    if PRIVATE_VALUE.search(failure):
        failure = PRIVATE_VALUE.sub(REDACTED, failure)
        report.longrepr = failure
    if printed:
        message = f"A setup code or machine credential appeared in the {report.when} output of {item.nodeid}"
        report.longrepr = f"{failure}\n{message}" if report.failed else message
        report.outcome = "failed"
    return report


import json
import platform
from pathlib import Path
from importlib.metadata import version

_D85 = Path.cwd().parent
_manifest = json.loads((_D85 / "manifest.json").read_text())

def _record(**event):
    with (_D85 / "events.jsonl").open("a") as stream:
        print(json.dumps(event), file=stream)

def pytest_collection_modifyitems(session, config, items):
    by_id = {item.nodeid: item for item in items}
    assert items and len(by_id) == len(items)
    ids = _manifest["ids"]
    if ids is not None:
        assert ids and len(ids) == len(set(ids)) and set(ids) <= by_id.keys()
        config.hook.pytest_deselected(items=[item for item in items if item.nodeid not in ids])
        items[:] = [by_id[node] for node in ids]
    _record(all=list(by_id), selected=[item.nodeid for item in items],
            toolchain=[platform.platform(), platform.python_version(), version("pytest"), version("pyyaml")])

def pytest_runtest_logstart(nodeid, location):
    _record(start=nodeid)

def pytest_runtest_call(item):
    if "tmp_path" in item.funcargs:
        tmp = item.funcargs["tmp_path"]
        _record(node=item.nodeid, tmp=str(tmp), fresh=not any(tmp.iterdir()))

def pytest_runtest_logreport(report):
    _record(node=report.nodeid, phase=report.when, outcome=report.outcome)

