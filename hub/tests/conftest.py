"""Hub test hooks: no setup code reaches pytest output."""

from collections.abc import Generator

import pytest

from hub.auth.setup import CODE
from hub.tests.readers import nut_servers, readers, simulator_log
from hub.tests.sentry import snmp_records, snmp_server

# Reader source fixtures, shared by the reader, backup, export and live cases.
__all__ = ["nut_servers", "readers", "simulator_log", "snmp_records", "snmp_server"]
REDACTED = "[redacted]"


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None],
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    # Reports carry setup codes only as [redacted]; a code printed in a phase fails it.
    report = yield
    phase = str(report.when)
    printed = False
    sections: list[tuple[str, str]] = []
    for name, content in report.sections:
        if CODE.search(content):
            printed = printed or name.endswith(phase)
            content = CODE.sub(REDACTED, content)
        sections.append((name, content))
    report.sections = sections
    failure = report.longreprtext
    if CODE.search(failure):
        failure = CODE.sub(REDACTED, failure)
        report.longrepr = failure
    if printed:
        message = f"A setup code appeared in the {report.when} output of {item.nodeid}"
        report.longrepr = f"{failure}\n{message}" if report.failed else message
        report.outcome = "failed"
    return report
