"""Compare net-snmp's numeric walk with the complete expected fixture."""

import sys
from pathlib import Path


def rows(path: Path) -> list[str]:
    return path.read_text().splitlines()


expected, actual = [rows(Path(arg)) for arg in sys.argv[1:]]
terminal = " = No more variables left in this MIB View (It is past the end of the MIB tree)"
if actual and actual[-1].endswith(terminal):
    last_oid = actual.pop().removesuffix(terminal)
    assert actual and actual[-1].split(" = ", 1)[0] == last_oid
assert len(expected) >= 34 and actual == expected, (len(expected), len(actual))
print(f"net-snmp client matched {len(actual)} simulator rows")
