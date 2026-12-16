"""Find Bash test statements whose status needs an explicit consumer."""

import hashlib
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

VERSION = "3.15.0"
DIGESTS = {
    "darwin_amd64": "443074cbeda9421d3733e33f2600f918f92a0e3386dfd012379a7c933f06e89d",
    "darwin_arm64": "f47c095e05b61181986ae2043ff5025b6b7232ac194a75f519ab3f8e364653a9",
    "linux_amd64": "f2492d84c0608cccadabf7b1f94f0b669352f17c5d19ecac5f1418b6835f5e41",
    "linux_arm64": "80d76b688845a088c186a33842ab92678de473535e8c4a52a8777d0c69bd435a",
}
DOWNLOAD_TIMEOUT = 75
MINIMUM_FILES = 19
BASH_SHEBANG = re.compile(
    rb"#![ \t]*(?:/(?:[^/ \t]+/)*bash|/usr/bin/env[ \t]+(?:-S[ \t]+)?bash)(?:[ \t]|$)"
)
TEST_COMMANDS = {"TestClause": "[[ ]]", "ArithmCmd": "(( ))"}

type Finding = tuple[int, int, str]


class CheckError(Exception):
    """The Bash statement check could not establish a passing result."""


def download_parser(run: Path) -> Path:
    system = platform.system()
    machine = platform.machine()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine.lower(), machine.lower())
    target = f"{system.lower()}_{arch}"
    if target not in DIGESTS:
        raise CheckError(f"unsupported shfmt platform {system}/{machine}")
    run.mkdir(mode=0o700)
    parser = run / "shfmt"
    release = f"https://github.com/mvdan/sh/releases/download/v{VERSION}/shfmt_v{VERSION}_{target}"
    subprocess.run(
        [
            "curl", "--disable", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https", "--max-time", str(DOWNLOAD_TIMEOUT),
            "--output", str(parser), release,
        ],
        check=True,
        timeout=DOWNLOAD_TIMEOUT + 5,
    )
    with parser.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != DIGESTS[target]:
        raise CheckError(f"shfmt v{VERSION} SHA-256 mismatch for {target}")
    parser.chmod(0o700)
    return parser


def bash_source(first_line: bytes) -> bool:
    return BASH_SHEBANG.match(first_line.rstrip(b"\r\n")) is not None


def find_statements(parser: Path, source: bytes, label: str) -> list[Finding]:
    try:
        result = subprocess.run(
            [parser, "-ln=bash", "--to-json"], input=source, capture_output=True, timeout=5
        )
    except subprocess.TimeoutExpired as error:
        raise CheckError(f"{label}: Bash parse timed out") from error
    if result.returncode != 0:
        diagnostic = result.stderr.decode("utf-8", errors="replace").strip()
        raise CheckError(f"{label}: Bash parse failed: {diagnostic}")
    try:
        tree = json.loads(result.stdout)
    except ValueError as error:
        raise CheckError(f"{label}: invalid Bash parser output") from error
    findings: list[Finding] = []

    def visit(value: Any, handled: bool = False, function_body: bool = False) -> None:
        if isinstance(value, list):
            for item in value:
                visit(item)
            return
        if not isinstance(value, dict):
            return

        command = value.get("Cmd")
        if isinstance(command, dict):
            kind = command["Type"]
            asynchronous = value.get("Background") or value.get("Coprocess")
            handled = (handled or (function_body and kind in TEST_COMMANDS)) and not asynchronous
            if kind in TEST_COMMANDS and not handled:
                position = command["Pos"]
                findings.append((position["Line"], position["Col"], TEST_COMMANDS[kind]))
            visit(command, handled, function_body and not asynchronous)
            visit(value.get("Redirs"))
            return

        kind = value.get("Type")
        if kind == "BinaryCmd":
            visit(value["X"], value["Op"] in {"&&", "||"})
            visit(value["Y"], handled)
            return
        if kind == "FuncDecl":
            visit(value["Body"], function_body=True)
            return
        if function_body and kind in {"Block", "Subshell"}:
            statements = value.get("Stmts", [])
            tail = statements[-1:]
            visit(statements[:-1])
            if tail and tail[0].get("Cmd", {}).get("Type") in TEST_COMMANDS:
                visit(tail[0], handled=True)
            else:
                visit(tail)
            return

        for key, child in value.items():
            if key == "Hdoc":
                continue
            # The final statement supplies a condition list's status, including an untyped elif.
            if key == "Cond" and ("Then" in value or "Do" in value):
                visit(child[:-1])
                if child:
                    visit(child[-1], handled=True)
            else:
                visit(child)

    visit(tree)
    return sorted(findings)


def git_paths(root: Path) -> set[bytes]:
    tracked = subprocess.check_output(["git", "ls-files", "--stage", "-z"], cwd=root, timeout=10)
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root, timeout=10
    )
    paths = set(filter(None, untracked.split(b"\0")))
    for entry in filter(None, tracked.split(b"\0")):
        metadata, path = entry.split(b"\t", 1)
        if metadata.startswith(b"100"):
            paths.add(path)
    return paths


def scan(
    parser: Path, root: Path, paths: set[bytes], minimum: int = MINIMUM_FILES
) -> tuple[list[str], list[str]]:
    parsed: list[str] = []
    diagnostics: list[str] = []
    for name in sorted(paths):
        relative = os.fsdecode(name)
        source = root / relative
        if not source.is_file() or source.resolve() != source:
            continue
        with source.open("rb") as file:
            first = file.readline()
            if not bash_source(first):
                continue
            findings = find_statements(parser, first + file.read(), relative)
        parsed.append(relative)
        diagnostics.extend(f"{relative}:{line}:{column}: bare {operator}" for line, column, operator in findings)
    if len(parsed) < minimum:
        raise CheckError(f"Bash scan coverage below minimum: {len(parsed)} files, require {minimum}")
    return parsed, diagnostics
