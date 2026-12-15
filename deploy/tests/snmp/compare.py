"""Compare net-snmp's numeric walk with the complete expected fixture."""

import sys
from pathlib import Path


def rows(path: Path) -> list[str]:
    return [line for line in path.read_text().splitlines() if line.startswith(".") and "End of MIB" not in line]


expected, actual = [rows(Path(arg)) for arg in sys.argv[1:]]
assert len(expected) >= 34 and actual == expected, (len(expected), len(actual))
print(f"net-snmp client matched {len(actual)} simulator rows")
