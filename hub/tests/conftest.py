"""Redact setup codes and machine credentials from pytest reports."""

import re
from collections.abc import Generator

import pytest
from argon2 import PasswordHasher

from hub.auth import store
from hub.auth.setup import CODE
from hub.tests.readers import nut_servers, readers, simulator_log
from hub.tests.sentry import snmp_records, snmp_server

# Reader source fixtures, shared by the reader, backup, export and live cases.
__all__ = ["nut_servers", "readers", "simulator_log", "snmp_records", "snmp_server"]
REDACTED = "[redacted]"
PRIVATE_VALUE = re.compile(rf"{CODE.pattern}|(?<![0-9a-f])[0-9a-f]{{32}}\.[0-9a-f]{{64}}(?![0-9a-f])")


class QuickHasher(PasswordHasher):
    def check_needs_rehash(self, hash: str | bytes) -> bool:
        assert not super().check_needs_rehash(hash), "A case that signs in with a stored hash needs full_password_cost"
        return False


FULL_COST = store._HASHER
QUICK_COST = QuickHasher(
    time_cost=1, memory_cost=10_000, parallelism=FULL_COST.parallelism, hash_len=FULL_COST.hash_len,
    salt_len=FULL_COST.salt_len, type=FULL_COST.type,
)


@pytest.fixture
def full_password_cost() -> None:
    """Keep the product's password hashing cost for one case."""


@pytest.fixture(autouse=True)
def quick_password_cost(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if "full_password_cost" not in request.fixturenames:
        monkeypatch.setattr(store, "_HASHER", QUICK_COST)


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
