import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEST_PATH = ROOT / "hub/tests/test_sequence_validation.py"
OPTIONS = (
    "-p hub.tests.d91_probe_observer -vv --tb=no --show-capture=no -rN "
    "-k 'test_hosted_comparison_commits_terminal_outcome and (complete or candidate-deadline or candidate-cancel)'"
)
TEST_NAME = "test_hosted_comparison_commits_terminal_outcome"
SITE = 374


def node_id(item):
    return item.path.relative_to(ROOT).as_posix() + "::" + item.nodeid.split("::", 1)[1]


class Observer:
    def __init__(self, receipt):
        self.receipt = receipt
        self.roster = []
        self.events = []
        self.active = None
        self.comparisons = []

    def pytest_collection_finish(self, session):
        self.roster = [node_id(item) for item in session.items]

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_call(self, item):
        self.active = item
        self.comparisons = []
        try:
            return (yield)
        finally:
            self.active = None

    def pytest_assertrepr_compare(self, op, left, right):
        item = self.active
        if not isinstance(item, pytest.Function) or item.path != TEST_PATH or item.originalname != TEST_NAME:
            return None
        if op != "==" or type(left) is not bool or type(right) is not bool:
            return None
        frame = sys._getframe(1)
        while frame is not None:
            if frame.f_code is item.obj.__code__ and frame.f_lineno == SITE:
                self.comparisons.append({"kind": "bool-equality", "left": left, "right": right})
                break
            frame = frame.f_back
        return None

    def causal_data(self, item, call):
        if (not isinstance(item, pytest.Function) or item.path != TEST_PATH or item.originalname != TEST_NAME
                or call.excinfo is None or type(call.excinfo.value) is not AssertionError):
            return None
        trace = call.excinfo.value.__traceback__
        matching_frames = 0
        while trace is not None:
            if trace.tb_frame.f_code is item.obj.__code__ and trace.tb_lineno == SITE:
                matching_frames += 1
            trace = trace.tb_next
        if matching_frames == 1 and len(self.comparisons) == 1:
            return {"site": SITE, "exception": "AssertionError", **self.comparisons[0]}
        return None

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_makereport(self, item, call):
        report = yield
        cause = self.causal_data(item, call) if report.when == "call" and report.failed else None
        self.events.append({"node": node_id(item), "phase": report.when, "outcome": report.outcome,
                            "xfail": hasattr(report, "wasxfail"), "cause": cause})
        return report

    def pytest_sessionfinish(self, session, exitstatus):
        with self.receipt.open("x", encoding="utf-8") as f:
            json.dump({"roster": self.roster, "events": self.events, "exit": int(exitstatus)}, f, allow_nan=False)
            f.write("\n")


def pytest_configure(config):
    if os.environ.pop("PYTEST_ADDOPTS", None) != OPTIONS:
        raise pytest.UsageError("unexpected scratch probe pytest options")
    receipt = Path(os.environ.pop("PORTSNPLUGS_D91_PROBE_RECEIPT", ""))
    if not receipt.is_absolute() or receipt.exists():
        raise pytest.UsageError("scratch probe receipt must be a fresh absolute path")
    config.pluginmanager.register(Observer(receipt), "d91-prior-head-observer")
