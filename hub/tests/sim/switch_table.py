"""Generate a synthetic switch's numeric walk and expected offline snapshot."""

import argparse
import json
from pathlib import Path

from hub.tests.sim.snmp import OID, Gauge, Walk

# Numeric assignments from RFCs 2863, 4188 and 4363, independent of the reader.
IF_TYPE = (1, 3, 6, 1, 2, 1, 2, 2, 1, 3)
IF_NAME = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1)
IF_HIGH_SPEED = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15)
BRIDGE_ADDRESS = (1, 3, 6, 1, 2, 1, 17, 1, 1, 0)
BRIDGE_IF_INDEX = (1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2)
BRIDGE_COLUMNS = ((1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2), (1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 3))
Q_COLUMNS = ((1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2), (1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 3))
CURRENT_COLUMN = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1, 4)
CURRENT_VLAN = (*CURRENT_COLUMN, 0)
STATIC_VLAN = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 2)
IDENTITY = "02:15:00:00:00:01"
PORT_A, PORT_B = "Ethernet 1/1", "Ethernet 1/2"
MAC_M, MAC_N, MAC_LEGACY = "02:15:00:00:01:10", "02:15:00:00:01:11", "02:15:00:00:01:12"


def octets(address: str) -> tuple[int, ...]:
    return tuple(bytes.fromhex(address.replace(":", "")))


def interfaces(walk: Walk, rows: tuple[tuple[int, str, int, int], ...]) -> None:
    for interface, name, kind, speed in rows:
        walk[(*IF_TYPE, interface)] = kind
        walk[(*IF_NAME, interface)] = name
        walk[(*IF_HIGH_SPEED, interface)] = Gauge(speed)


def fdb(walk: Walk, columns: tuple[OID, OID], rows: list[tuple[OID, int, int]]) -> None:
    for instance, port, status in rows:
        walk[(*columns[0], *instance)] = port
        walk[(*columns[1], *instance)] = status


def switch_walk(*, vlans: str = "current") -> Walk:
    walk: Walk = {BRIDGE_ADDRESS: bytes(octets(IDENTITY))}
    interfaces(walk, (
        (100, PORT_A, 6, 10000), (9, PORT_B, 6, 1000),
        (101, "Duplicated", 6, 1000), (102, "Duplicated", 6, 1000),
        (201, "Vlan 10", 135, 0), (202, "Port channel 1", 161, 20000), (203, "Loopback", 24, 0),
    ))
    # Bridge port 9 is deliberately absent even though Ethernet 1/2 has ifIndex 9.
    walk.update({(*BRIDGE_IF_INDEX, 2): 100, (*BRIDGE_IF_INDEX, 4): 9, (*BRIDGE_IF_INDEX, 6): 202})
    fdb(walk, Q_COLUMNS, [
        ((101, *octets(MAC_M)), 2, 3), ((101, *octets(MAC_N)), 2, 3),
        ((202, *octets(MAC_M)), 4, 3), ((202, *octets(MAC_N)), 4, 4),
        ((101, 2, 21, 0, 0, 2, 1), 9, 3), ((101, 2, 21, 0, 0, 2, 2), 6, 3),
        ((101, 2, 21, 0, 0, 2, 3), 0, 3), ((101, 2, 21, 0, 0, 2, 4), 2, 4),
    ])
    fdb(walk, BRIDGE_COLUMNS, [
        (octets(MAC_M), 2, 3), (octets(MAC_LEGACY), 2, 3),
        ((2, 21, 0, 0, 3, 1), 9, 3), ((2, 21, 0, 0, 3, 2), 6, 3),
        ((2, 21, 0, 0, 3, 3), 0, 3), ((2, 21, 0, 0, 3, 4), 2, 4),
    ])
    if vlans != "empty":
        column = STATIC_VLAN if vlans == "static" else CURRENT_VLAN
        for local in (0x42000014, 0x42000028):
            walk[(*column, local)] = b"\x40"
        if vlans in ("current", "current-local"):
            walk[(*STATIC_VLAN, 30)] = b"\x40"
        if vlans != "current-local":
            walk[(*column, 10)] = b"\x40\x80"  # Bridge ports 2 and 9.
    return walk


def snapshot(source_id: str, port_ids: tuple[str, str]) -> dict[str, object]:
    return {
        "format": "portsnplugs.switch-snapshot/1", "source_id": source_id,
        "identity": IDENTITY, "captured_at": None, "provenance": "Synthetic switch capture",
        "ports": [
            {"id": port_ids[0], "speed_mbps": 10000, "vlans": [10], "macs": [MAC_M, MAC_N, MAC_LEGACY]},
            {"id": port_ids[1], "speed_mbps": 1000, "vlans": [], "macs": [MAC_M]},
        ],
    }


def numeric_walk(walk: Walk) -> str:
    lines = []
    for oid, value in sorted(walk.items()):
        match value:
            case int():
                field = f"INTEGER: {value}"
            case str():
                field = f"STRING: {json.dumps(value)}"
            case bytes():
                field = f"OCTET: {value.hex(' ')}"
            case Gauge(number):
                field = f"GAUGE: {number}"
        lines.append("." + ".".join(map(str, oid)) + " = " + field + "\n")
    return "".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("walk", type=Path)
    parser.add_argument("snapshot", type=Path, nargs="?")
    arguments = parser.parse_args()
    arguments.walk.write_text(numeric_walk(switch_walk()))
    if arguments.snapshot:
        arguments.snapshot.write_text(json.dumps(snapshot("switch-source", ("port-a", "port-b")), indent=2) + "\n")


if __name__ == "__main__":
    main()
