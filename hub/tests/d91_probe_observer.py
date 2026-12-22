import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEST_PATH = ROOT / "hub/tests/test_sequence_validation.py"
OPTIONS = "-p hub.tests.d91_probe_observer -vv --tb=no --show-capture=no -rN"
MARKER = "unpublished synthetic process data"
SITES = {
    "test_hosted_comparison_collection_and_reports": 88,
    "test_hosted_comparison_refuses_invalid_evidence": 117,
    "test_hosted_comparison_workers_share_cutoff": 126,
    "test_hosted_comparison_stops_and_checks_ready_unit": 232,
}
EXCEPTION_SITE = "test_hosted_comparison_refuses_invalid_evidence"


def node_id(item):
    return item.path.relative_to(ROOT).as_posix() + "::" + item.nodeid.split("::", 1)[1]


def comparison(operator, left, right, line):
    if line == 88 and operator == "==" and type(left) is int and type(right) is int:
        return {"kind": "int-equality", "left": left, "right": right}
    if line == 126 and operator == "==" and type(left) is float and type(right) is float:
        return {"kind": "float-equality", "left": left, "right": right}
    if line == 232 and operator == "not in" and type(left) is str and left == MARKER and type(right) is str:
        return {"kind": "marker-membership", "member": left in right}
    return {"kind": "unexpected"}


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
        if not isinstance(item, pytest.Function) or item.path != TEST_PATH:
            return None
        site = SITES.get(item.originalname)
        if site is None or item.originalname == EXCEPTION_SITE:
            return None
        frame = sys._getframe(1)
        while frame is not None:
            if frame.f_code is item.obj.__code__ and frame.f_lineno == site:
                self.comparisons.append(comparison(op, left, right, site))
                break
            frame = frame.f_back
        return None

    def causal_data(self, item, call):
        if not isinstance(item, pytest.Function) or item.path != TEST_PATH or call.excinfo is None:
            return None
        name = item.originalname
        site = SITES.get(name)
        if site is None:
            return None
        error_type = type(call.excinfo.value)
        trace = call.excinfo.value.__traceback__
        test_frames = 0
        no_exception_frames = 0
        while trace is not None:
            frame = trace.tb_frame
            if frame.f_code is item.obj.__code__ and trace.tb_lineno == site:
                test_frames += 1
            if name == EXCEPTION_SITE and frame.f_code is pytest.RaisesExc.__exit__.__code__:
                values = frame.f_locals
                names = ("exc_type", "exc_val", "exc_tb")
                if all(key in values and values[key] is None for key in names):
                    no_exception_frames += 1
            trace = trace.tb_next
        if test_frames != 1:
            return None
        if name == EXCEPTION_SITE and error_type is pytest.fail.Exception and no_exception_frames == 1:
            return {"site": site, "exception": "pytest.fail.Exception", "kind": "no-exception"}
        if error_type is AssertionError and len(self.comparisons) == 1:
            return {"site": site, "exception": "AssertionError", **self.comparisons[0]}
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
    config.pluginmanager.register(Observer(receipt), "d91-scratch-observer")
