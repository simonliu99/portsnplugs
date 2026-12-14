"""Materialize checked-in SQLite fixtures for upgrade and recovery tests."""

import argparse
import ipaddress
import json
import re
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from typing import NotRequired, TypedDict, cast

FIXTURES = (Path(__file__).parent / "../../fixtures/compat").resolve()


class FixtureProvenance(TypedDict):
    schema_version: int
    journal_mode: str
    sqlite_sequence: bool
    sha256: str
    clock: NotRequired[str]
    varying: NotRequired[list[str]]


def provenance(directory: Path = FIXTURES) -> dict[str, FixtureProvenance]:
    return cast(dict[str, FixtureProvenance], json.loads((directory / "provenance.json").read_text(encoding="utf-8")))


def load(dump: Path, database: Path) -> None:
    name = dump.stem
    entry = provenance(dump.parent)[name]
    expected_mode = entry["journal_mode"]
    expected_version = entry["schema_version"]
    database.touch(mode=0o600, exist_ok=False)
    try:
        with closing(sqlite3.connect(database)) as conn:
            conn.executescript(dump.read_text(encoding="utf-8"))
            conn.execute(f"PRAGMA journal_mode = {expected_mode}").fetchone()
            actual_mode, = conn.execute("PRAGMA journal_mode").fetchone()
            if actual_mode != expected_mode:
                raise ValueError(f"{name}: expected journal_mode={expected_mode}, got {actual_mode}")
            actual_version, = conn.execute("PRAGMA user_version").fetchone()
            if actual_version != expected_version:
                raise ValueError(f"{name}: expected user_version={expected_version}, got {actual_version}")
    except BaseException:
        database.unlink()
        raise


def materialize(name: str, directory: Path) -> Path:
    database = directory / f"{name}.db"
    load(FIXTURES / f"{name}.sql", database)
    return database


def provision_v2(database: Path, name: str) -> tuple[str, str, str | None, str | None]:
    from argon2 import PasswordHasher, extract_parameters

    from hub.auth.store import token_digest

    assert name in ("v2-account", "v2-session")
    password = token_hex(24)
    cookie = csrf = None
    with closing(sqlite3.connect(database)) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        (username, legacy_hash), = conn.execute("SELECT username, password_hash FROM accounts").fetchall()
        parameters = extract_parameters(legacy_hash)
        replacement = PasswordHasher.from_parameters(parameters).hash(password)
        assert extract_parameters(replacement) == parameters, "Replacement Argon2 parameters differ"
        conn.execute("UPDATE accounts SET password_hash = ? WHERE username = ?", (replacement, username))
        if name == "v2-session":
            cookie = token_hex(32)
            csrf = token_hex(32)
            conn.execute("UPDATE sessions SET token_hash = ?, csrf_token = ?", (token_digest(cookie), csrf))
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
    return str(username), password, cookie, csrf


_ADDRESS = re.compile(
    r"(?<![\w:.])(?:[0-9a-f]*:[0-9a-f:.]+|(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![\w.])",
    re.IGNORECASE,
)
_ALLOWED_NETWORKS = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "2001:db8::/32", "::1/128",
)))
_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:localdomain|home\.arpa|intranet|internal|local|home|corp|lan)"
    r"(?![a-z0-9-]|\.[a-z0-9-])",
    re.IGNORECASE,
)
_USER_PATH = re.compile(r"/Users/|/home/|C:\\Users", re.IGNORECASE)
_REVISION = re.compile(r"\b[0-9a-f]{40}\b", re.IGNORECASE)


def scan_text(text: str) -> list[str]:
    findings = []
    for match in _ADDRESS.finditer(text):
        try:
            address = ipaddress.ip_address(match[0].rstrip("."))
        except ValueError:
            continue
        if not any(address in network for network in _ALLOWED_NETWORKS):
            findings.append(f"disallowed IPv{address.version} address")
    for pattern, finding in (
        (_INTERNAL_HOST, "internal hostname"),
        (_USER_PATH, "local user path"),
        (_REVISION, "40-hex revision token"),
    ):
        findings.extend(finding for _ in pattern.finditer(text))
    return findings


def scan_values(values: Iterable[object]) -> list[str]:
    return [finding for value in values if isinstance(value, str) for finding in scan_text(value)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["load"])
    parser.add_argument("dump", type=Path)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    load(args.dump, args.database)


if __name__ == "__main__":
    main()
