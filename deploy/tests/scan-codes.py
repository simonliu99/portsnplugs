"""Report whether an actual setup code value appears in the given files or directories.

Reads the code values on stdin, one per line, and the paths to scan as arguments. Every argument must exist:
a regular file, or a directory whose regular files are all scanned. Prints only a count line, never a value,
path or excerpt. Exit 0 when clean, 1 when a value is found, 2 on unusable input.
"""

import os
import re
import stat
import sys
from pathlib import Path
from typing import NoReturn

CODE = re.compile(r"[0-9a-f]{4}(?:-[0-9a-f]{4}){7}")


def refuse(message: str) -> NoReturn:
    print(f"setup code scan: {message}")
    raise SystemExit(2)


def inputs(arguments: list[str]) -> set[Path]:
    files: set[Path] = set()
    for argument in arguments:
        path = Path(argument)
        try:
            mode = path.stat().st_mode
        except OSError:
            refuse("a required input is missing")
        if stat.S_ISREG(mode):
            files.add(path.resolve())
        elif stat.S_ISDIR(mode):
            for root, _, names in os.walk(path):
                for name in names:
                    candidate = Path(root, name)
                    if candidate.is_file():
                        files.add(candidate.resolve())
        else:
            refuse("an input is neither a regular file nor a directory")
    return files


def main() -> int:
    text = sys.stdin.buffer.read().decode("ascii", "replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not all(CODE.fullmatch(line) and line.isascii() for line in lines):
        refuse("expected setup codes on stdin")
    codes = [line.encode("ascii") for line in lines]
    if not sys.argv[1:]:
        refuse("expected paths to scan")
    files = inputs(sys.argv[1:])
    found = 0
    for path in sorted(files):
        try:
            content = path.read_bytes()
        except OSError:
            refuse("an input is unreadable")
        if any(code in content for code in codes):
            found += 1
    if found:
        print(f"setup code value found in {found} files")
        return 1
    print(f"setup code scan: {len(files)} files, clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
