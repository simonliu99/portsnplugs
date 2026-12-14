import json
import sys
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfoNotFoundError

import pytest

from scripts import check_dependency_advisories as check


def package(ecosystem: str, name: str, version: str) -> dict[str, Any]:
    return {"package": {"name": name, "version": version, "ecosystem": ecosystem}}


@pytest.fixture
def scan_results(tmp_path: Path) -> list[dict[str, Any]]:
    """Reduced from the recorded OSV-Scanner 2.7.1 lockfile report."""
    (tmp_path / "hub").mkdir()
    (tmp_path / "web").mkdir()
    (tmp_path / "scripts").mkdir()
    (tmp_path / "hub/requirements.lock").write_text("typing_extensions==4.16.0\n")
    (tmp_path / "hub/requirements-dev.lock").write_text("pytest==9.0.3\n")
    (tmp_path / "web/package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/vite": {"version": "7.3.8", "dev": True},
            "node_modules/vite/node_modules/@esbuild/darwin-arm64": {
                "version": "0.27.3", "optional": True
            },
        },
    }))
    (tmp_path / "scripts/dependency-advisories.toml").write_text("exceptions = []\n")
    canary = {
        **package("PyPI", "h11", "0.14.0"),
        "vulnerabilities": [
            {"id": "PYSEC-2026-348", "aliases": ["CVE-2025-43859", "GHSA-vqfr-h8mv-ghfj"]},
            {"id": "GHSA-vqfr-h8mv-ghfj", "aliases": ["CVE-2025-43859", "PYSEC-2026-348"]},
        ],
        "groups": [{
            "ids": ["PYSEC-2026-348", "GHSA-vqfr-h8mv-ghfj"],
            "aliases": ["CVE-2025-43859", "GHSA-vqfr-h8mv-ghfj", "PYSEC-2026-348"],
            "max_severity": "9.1",
        }],
    }
    return [
        {"source": {"type": "lockfile", "path": str(tmp_path / lock)}, "packages": rows}
        for lock, rows in (
            ("run/canary/requirements.txt", [canary]),
            ("hub/requirements.lock", [package("PyPI", "typing-extensions", "4.16.0")]),
            ("hub/requirements-dev.lock", [package("PyPI", "pytest", "9.0.3")]),
            ("web/package-lock.json", [
                package("npm", "@esbuild/darwin-arm64", "0.27.3"),
                package("npm", "vite", "7.3.8"),
            ]),
        )
    ]


def run_with_report(
    monkeypatch: pytest.MonkeyPatch, root: Path, report: str | None, raw_exit: int,
) -> int:
    def scan(scanner: Path, checkout: Path, run: Path, canary: Path) -> int:
        assert scanner == run / "osv-scanner"
        assert checkout == root
        assert canary.read_text() == "h11==0.14.0\n"
        if report is not None:
            (run / "report.json").write_text(report)
        return raw_exit

    monkeypatch.setattr(sys, "argv", ["check_dependency_advisories.py", "--run", str(root / "run")])
    monkeypatch.setattr(check, "ROOT", root)
    monkeypatch.setattr(check, "download_scanner", lambda run: run / "osv-scanner")
    monkeypatch.setattr(check, "scanner_versions", lambda scanner: ("2.7.1", "0.5.3"))
    monkeypatch.setattr(check, "scan", scan)
    return check.main()


def test_complete_report_passes_with_only_the_canary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_with_report(monkeypatch, tmp_path, json.dumps({"results": scan_results}), 1) == 0
    stdout = capsys.readouterr().out
    assert "web/package-lock.json: matched 2 distinct npm package versions" in stdout
    assert "source=OSV fetch=unavailable" not in stdout
    assert stdout.splitlines()[-1].endswith("outcome=passed")


@pytest.mark.parametrize(("problem", "raw_exit", "message"), [
    ("quiet-canary", 0, "advisory backend returned no canary finding"),
    ("quiet-canary", 1, "advisory backend returned no canary finding"),
    ("missing-canary", 1, "advisory backend returned no canary finding"),
    ("omitted-package", 1, "web/package-lock.json inventory mismatch: missing"),
    ("tool-error", 127, "OSV-Scanner exited 127"),
    ("missing-json", 1, "report.json"),
    ("invalid-json", 1, "Expecting value"),
])
def test_incomplete_scan_errors(
    problem: str, raw_exit: int, message: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    if problem in {"quiet-canary", "tool-error"}:
        scan_results[0]["packages"] = [package("PyPI", "h11", "0.14.0")]
    if problem == "missing-canary":
        scan_results.pop(0)
    if problem == "omitted-package":
        scan_results[-1]["packages"].pop(0)
    report: str | None = json.dumps({"results": scan_results})
    if problem == "invalid-json":
        report = "not JSON"
    if problem == "missing-json":
        report = None
    assert run_with_report(monkeypatch, tmp_path, report, raw_exit) == 2
    output = capsys.readouterr()
    assert message in output.err
    assert output.out.splitlines()[-1].endswith("source=OSV fetch=unavailable outcome=error")


ENTRY = """
[[exceptions]]
ecosystem = "PyPI"
package = "Typing_Extensions"
advisory = "CVE-2026-10000"
reason = "Pinned until compatibility testing finishes"
expires = 2026-12-15
"""


def test_alias_exception_is_scoped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    entry = ENTRY.replace("expires = 2026-12-15", "expires = 2099-12-15")
    (tmp_path / "scripts/dependency-advisories.toml").write_text(entry)
    alias_group = {
        "vulnerabilities": [{"id": "OSV-2026-1", "aliases": ["CVE-2026-10000"]}],
        "groups": [{"ids": ["OSV-2026-1"], "aliases": ["CVE-2026-10000"]}],
    }
    scan_results[1]["packages"][0].update(alias_group)
    scan_results[2]["packages"][0].update(alias_group)
    scan_results[1]["packages"][0]["vulnerabilities"].append({"id": "OSV-2026-2"})
    scan_results[1]["packages"][0]["groups"].append({"ids": ["OSV-2026-2"], "aliases": []})
    assert run_with_report(monkeypatch, tmp_path, json.dumps({"results": scan_results}), 1) == 1
    stdout = capsys.readouterr().out
    assert "allowed hub/requirements.lock: PyPI typing-extensions==4.16.0 OSV-2026-1 via CVE" in stdout
    assert "blocked hub/requirements.lock: PyPI typing-extensions==4.16.0 OSV-2026-2" in stdout
    assert "blocked hub/requirements-dev.lock: PyPI pytest==9.0.3 OSV-2026-1" in stdout


@pytest.mark.parametrize(("entry", "error"), [
    (ENTRY.replace("Pinned until compatibility testing finishes", "  "), "nonblank"),
    (ENTRY.replace("expires = 2026-12-15", 'expires = "2026-12-15"'), "TOML date"),
    (ENTRY.replace("ecosystem = \"PyPI\"", 'ecosystem = "pip"'), "PyPI or npm"),
    (ENTRY + ENTRY.replace("Typing_Extensions", "typing-extensions"), "duplicate exception"),
])
def test_invalid_exceptions(tmp_path: Path, entry: str, error: str) -> None:
    path = tmp_path / "exceptions.toml"
    path.write_text(entry)
    with pytest.raises(check.CheckError, match=error):
        check.load_exceptions(path, date(2026, 12, 14))


def test_exception_expiry_boundary(tmp_path: Path) -> None:
    path = tmp_path / "exceptions.toml"
    path.write_text(ENTRY)
    key = ("PyPI", "typing-extensions", "CVE-2026-10000")
    assert check.load_exceptions(path, date(2026, 12, 14))[key].expires == date(2026, 12, 15)
    with pytest.raises(check.CheckError, match="Typing_Extensions.*expired on 2026-12-15"):
        check.load_exceptions(path, date(2026, 12, 15))


def test_expired_exception_errors_with_clean_project_locks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    entry = ENTRY.replace("expires = 2026-12-15", "expires = 2000-01-01")
    (tmp_path / "scripts/dependency-advisories.toml").write_text(entry)
    assert run_with_report(monkeypatch, tmp_path, json.dumps({"results": scan_results}), 1) == 2
    output = capsys.readouterr()
    assert "PyPI / Typing_Extensions / CVE-2026-10000: expired on 2000-01-01" in output.err
    assert output.out.splitlines()[-1].endswith("outcome=error")


def test_missing_pacific_zone_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    def missing_zone(key: str) -> None:
        assert key == "America/Los_Angeles"
        raise ZoneInfoNotFoundError(key)

    monkeypatch.setattr(check, "ZoneInfo", missing_zone)
    monkeypatch.setattr(sys, "argv", ["check_dependency_advisories.py", "--run", str(tmp_path / "run")])
    assert check.main() == 2
    assert "cannot load America/Los_Angeles" in capsys.readouterr().err


@pytest.mark.parametrize(("utc", "code", "status"), [
    (datetime(2026, 12, 15, 7, 59, 59, tzinfo=UTC), 0, "fetch=2026-12-14 23:59:59 PST outcome=passed"),
    (datetime(2026, 12, 15, 8, 0, 0, tzinfo=UTC), 2, "fetch=2026-12-15 00:00:00 PST outcome=error"),
])
def test_expiry_uses_the_pacific_date(
    utc: datetime, code: int, status: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    class Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> "Clock":
            return utc.astimezone(tz)  # type: ignore[return-value]

    (tmp_path / "scripts/dependency-advisories.toml").write_text(ENTRY)
    monkeypatch.setattr(check, "datetime", Clock)
    assert run_with_report(monkeypatch, tmp_path, json.dumps({"results": scan_results}), 1) == code
    assert capsys.readouterr().out.splitlines()[-1].endswith(status)


@pytest.mark.parametrize(("problem", "message"), [
    ("extra-source", "unexpected OSV report sources"),
    ("ungrouped-vulnerability", "advisory groups disagree with the vulnerability records"),
    ("wrong-ecosystem", "hub/requirements.lock expected a PyPI package"),
])
def test_inconsistent_report_errors(
    problem: str, message: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    scan_results: list[dict[str, Any]], capsys: pytest.CaptureFixture[str],
) -> None:
    if problem == "extra-source":
        scan_results.append({
            "source": {"type": "lockfile", "path": str(tmp_path / "other/requirements.txt")},
            "packages": [package("PyPI", "idna", "3.21")],
        })
    if problem == "ungrouped-vulnerability":
        scan_results[2]["packages"][0]["vulnerabilities"] = [{"id": "OSV-2026-3"}]
    if problem == "wrong-ecosystem":
        scan_results[1]["packages"][0]["package"]["ecosystem"] = "npm"
    assert run_with_report(monkeypatch, tmp_path, json.dumps({"results": scan_results}), 1) == 2
    output = capsys.readouterr()
    assert message in output.err
    assert output.out.splitlines()[-1].endswith("outcome=error")
