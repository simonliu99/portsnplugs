"""Serve a synthetic numeric walk to net-snmp's pass_persist handler."""

import bisect
import json
import sys
from pathlib import Path


def oid(value: str) -> tuple[int, ...]:
    return tuple(map(int, value.strip().lstrip(".").split(".")))


def main(path: Path, subtree: tuple[int, ...] = ()) -> None:
    rows = {}
    for line in path.read_text().splitlines():
        name, entry = line.split(" = ", 1)
        kind, raw = entry.split(": ", 1)
        key = oid(name)
        if key[:len(subtree)] != subtree:
            continue
        value = json.loads(raw) if kind == "STRING" else raw
        rows[key] = name, kind.lower(), value
    keys = sorted(rows)
    for action in sys.stdin:
        action = action.strip()
        if action == "PING":
            print("PONG", flush=True)
        elif action in ("get", "getnext"):
            name = oid(sys.stdin.readline())
            if action == "getnext":
                offset = bisect.bisect_right(keys, name)
                entry = rows[keys[offset]] if offset < len(keys) else None
            else:
                entry = rows.get(name)
            print(*entry, sep="\n", flush=True) if entry else print("NONE", flush=True)
        else:
            return


if __name__ == "__main__":
    main(Path(sys.argv[1]), oid(sys.argv[2]) if len(sys.argv) > 2 else ())
