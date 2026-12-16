"""Run the Bash policy fixtures and scan the checkout with one verified parser."""

import argparse
import subprocess
import sys
from pathlib import Path

from scripts.check_bash_statements import (
    MINIMUM_FILES,
    CheckError,
    Finding,
    bash_source,
    download_parser,
    find_statements,
    git_paths,
    scan,
)

FIXTURES: tuple[tuple[str, bytes, list[Finding]], ...] = (
    ("function tail", b'f() { [[ -n "$x" ]]; }\n', []),
    ("test before function tail", b'f() { [[ -n "$x" ]]; echo ok; }\n', [(1, 7, "[[ ]]")]),
    ("top-level group", b'{ [[ -n "$x" ]]; }\n', [(1, 3, "[[ ]]")]),
    ("nested function body", b'f() { if true; then (( 0 )); fi; }\n', [(1, 21, "(( ))")]),
    ("multiline test", b"[[ -n x &&\n   -n y ]] # trailing comment\n", [(1, 1, "[[ ]]")]),
    ("arithmetic command", b"(( 0 ))\n", [(1, 1, "(( ))")]),
    ("handled AND and OR", b"[[ -n x ]] && echo ok || exit 1\n", []),
    ("unhandled OR tail", b"false ||\n  [[ -n x ]]\n", [(2, 3, "[[ ]]")]),
    ("handled OR tail in condition", b"if false ||\n  [[ -n x ]]; then :; fi\n", []),
    ("inline if and elif", b"if [[ a ]]; then :; elif (( 0 )); then :; fi\n", []),
    ("multi-command condition", b"if\n  [[ a ]]\n  [[ b ]]\nthen\n  (( 0 ))\nfi\n", [
        (2, 3, "[[ ]]"), (5, 3, "(( ))"),
    ]),
    ("while and until bodies", b"while [[ a ]]; do\n  [[ b ]]\ndone\nuntil (( 0 )); do\n  (( 0 ))\ndone\n", [
        (2, 3, "[[ ]]"), (5, 3, "(( ))"),
    ]),
    ("command substitution", b"result=$(\n  (( 0 ))\n)\n", [(2, 3, "(( ))")]),
    ("pipeline and background", b"[[ a ]] | [[ b ]]\n(( 0 )) &\n", [
        (1, 1, "[[ ]]"), (1, 11, "[[ ]]"), (2, 1, "(( ))"),
    ]),
    ("negated test and semicolon", b":; ! [[ x ]]\n", [(1, 6, "[[ ]]")]),
    (
        "ignored comments and heredocs, followed by a real test",
        b"# [[ a ]]\ncat <<'LITERAL'\n[[ b ]]\nLITERAL\n"
        b"cat <<-TAB\n\t$( (( 0 )) )\n\tTAB\n[[ c ]] # trailing comment\n",
        [(8, 1, "[[ ]]")],
    ),
    ("quoted and nonstatement forms", b"bash -c '[[ a ]]'; [ x ]; x=$((0)); for ((;;)); do :; done\n", []),
)

SHEBANGS = (
    (b"#!/bin/bash\n", True),
    (b"#!/opt/local/bin/bash -eu\n", True),
    (b"#!/usr/bin/env bash\n", True),
    (b"#!/usr/bin/env -S bash -eu\n", True),
    (b"#!/bin/sh\n", False),
    (b"#!/usr/bin/env wrapper bash\n", False),
    (b"#!/usr/bin/env bashcraft\n", False),
    (b"echo bash\n", False),
)


def run_fixtures(parser: Path) -> None:
    for name, source, expected in FIXTURES:
        actual = find_statements(parser, source, name)
        if actual != expected:
            raise CheckError(f"Bash fixture {name}: expected {expected}, got {actual}")
    for source, expected_shebang in SHEBANGS:
        if bash_source(source) != expected_shebang:
            raise CheckError(f"Bash shebang fixture {source!r}: expected {expected_shebang}")
    try:
        find_statements(parser, b"if then\n", "malformed Bash")
    except CheckError as error:
        if not str(error).startswith("malformed Bash: Bash parse failed:"):
            raise
    else:
        raise CheckError("Bash fixture malformed Bash: expected a parse failure")
    print(f"{len(FIXTURES) + len(SHEBANGS) + 1} Bash fixture cases passed", flush=True)


def main() -> int:
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("--run", required=True, type=Path, help="new absolute run directory")
    run = arguments.parse_args().run
    if not run.is_absolute():
        arguments.error("--run must be an absolute path")

    root = Path(__file__).resolve().parents[2]
    try:
        parser = download_parser(run)
        run_fixtures(parser)
        paths, diagnostics = scan(parser, root, git_paths(root))
        for path in paths:
            print(f"parsed {path}", flush=True)
        if diagnostics:
            print("\n".join(diagnostics), file=sys.stderr)
            return 1
    except (CheckError, OSError, subprocess.SubprocessError) as error:
        print(f"bash-statements: {error}", file=sys.stderr)
        return 2
    print(f"{len(paths)} Bash files scanned (minimum {MINIMUM_FILES})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
