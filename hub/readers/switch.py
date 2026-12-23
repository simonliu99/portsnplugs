"""Read Dell OS9 switch ports using standard IF-MIB and bridge objects."""

import logging
from collections import Counter, defaultdict
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from functools import partial

from hub.inventory.write import DiscoveredComponent
from hub.readers import ber, snmp, usm
from hub.readers.ber import OID
from hub.readers.device import Found, PortReading, ReaderFailure, Target

# Object assignments are recorded in fixtures/snmp/README.md.
IF_TYPE = (1, 3, 6, 1, 2, 1, 2, 2, 1, 3)
IF_NAME = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1)
IF_HIGH_SPEED = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15)
BRIDGE_ADDRESS = (1, 3, 6, 1, 2, 1, 17, 1, 1, 0)
BRIDGE_IF_INDEX = (1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2)
BRIDGE_FDB_PORT = (1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2)
BRIDGE_FDB_STATUS = (1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 3)
Q_FDB_PORT = (1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2)
Q_FDB_STATUS = (1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 3)
CURRENT_VLAN = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1, 4, 0)
STATIC_VLAN = (1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 2)
INTERFACE_LIMIT = 4096
PORT_LIMIT = 1024
FDB_LIMIT = 32_768
MAC_LIMIT = 4096
VLAN_LIMIT = 4094
PROVENANCE = "Dell OS9 SNMP"
logger = logging.getLogger(__name__)


def integer(row: snmp.Binding) -> int:
    if row.tag != ber.INTEGER:
        raise ReaderFailure("invalid_reply")
    return ber.signed_integer(row.value)


def speed(row: snmp.Binding) -> int:
    if row.tag != 0x42 or not 1 <= len(row.value) <= 5:
        raise ReaderFailure("invalid_reply")
    value = int.from_bytes(row.value, signed=True)
    if not 0 <= value <= 2**32 - 1:
        raise ReaderFailure("invalid_reply")
    return value


def index(row: snmp.Binding, prefix: OID, maximum: int) -> int:
    indices = row.oid[len(prefix):]
    if len(indices) != 1 or not 1 <= indices[0] <= maximum:
        raise ReaderFailure("invalid_reply")
    return indices[0]


def learned_macs(
    ports: tuple[snmp.Binding, ...], statuses: tuple[snmp.Binding, ...],
    port_prefix: OID, status_prefix: OID, bridge: dict[int, int],
    result: dict[int, set[str]],
) -> None:
    width = 7 if port_prefix == Q_FDB_PORT else 6
    status_by_index = {row.oid[len(status_prefix):]: integer(row) for row in statuses}
    for row in ports:
        instance = row.oid[len(port_prefix):]
        if len(instance) != width or any(octet > 255 for octet in instance[-6:]):
            raise ReaderFailure("invalid_reply")
        interface = bridge.get(integer(row))
        if interface is None or status_by_index.get(instance) != 3:
            continue
        result[interface].add(bytes(instance[-6:]).hex(":"))
        if len(result[interface]) > MAC_LIMIT:
            raise ReaderFailure("too_large")


async def membership(client: snmp.Client, bridge: dict[int, int]) -> dict[int, set[int]]:
    prefix: OID = CURRENT_VLAN
    rows = await client.walk(prefix, VLAN_LIMIT)
    if not rows:
        prefix = STATIC_VLAN
        rows = await client.walk(prefix, VLAN_LIMIT)
    result: dict[int, set[int]] = defaultdict(set)
    seen: set[int] = set()
    local_indexes = False
    for row in rows:
        suffix = row.oid[len(prefix):]
        if len(suffix) != 1:
            raise ReaderFailure("invalid_reply")
        vlan = suffix[0]
        if vlan > 4095:
            local_indexes = True
            continue
        if vlan == 0 or vlan > VLAN_LIMIT:
            continue
        if vlan in seen or row.tag != ber.OCTETS:
            raise ReaderFailure("invalid_reply")
        seen.add(vlan)
        for port, interface in bridge.items():
            byte_index, bit = divmod(port - 1, 8)
            if byte_index < len(row.value) and row.value[byte_index] & (0x80 >> bit):
                result[interface].add(vlan)
    if local_indexes:
        logger.warning("vlan_local_index_unsupported")
    return result


async def read(
    target: Target, identity: str | None,
    connect: Callable[[Target], AbstractAsyncContextManager[snmp.Client]] = snmp.connect,
) -> Found:
    async with connect(target) as client:
        address, = await client.get((BRIDGE_ADDRESS,))
        if address.tag in (0x80, 0x81):
            raise ReaderFailure("identity_mismatch")
        if address.tag != ber.OCTETS or len(address.value) != 6:
            raise ReaderFailure("invalid_reply")
        actual = address.value.hex(":")
        if identity is not None and identity != actual:
            raise ReaderFailure("identity_mismatch")
        if identity is None:
            return Found((actual,), PROVENANCE)

        name_rows = await client.walk(IF_NAME, INTERFACE_LIMIT)
        if not name_rows:
            raise ReaderFailure("invalid_reply")
        type_rows = await client.walk(IF_TYPE, INTERFACE_LIMIT)
        ethernet = {index(row, IF_TYPE, 2**31 - 1) for row in type_rows if integer(row) == 6}
        if len(ethernet) > PORT_LIMIT:
            raise ReaderFailure("too_large")
        names: dict[int, str] = {}
        for row in name_rows:
            interface = index(row, IF_NAME, 2**31 - 1)
            if interface in ethernet and (name := snmp.device_identifier(row, target.community)) is not None:
                names[interface] = name
        counts = Counter(names.values())
        names = {interface: name for interface, name in names.items() if counts[name] == 1}

        speed_rows = await client.walk(IF_HIGH_SPEED, INTERFACE_LIMIT)
        speeds = {index(row, IF_HIGH_SPEED, 2**31 - 1): speed(row) for row in speed_rows}
        bridge_rows = await client.walk(BRIDGE_IF_INDEX, INTERFACE_LIMIT)
        bridge = {
            index(row, BRIDGE_IF_INDEX, 65535): interface
            for row in bridge_rows if (interface := integer(row)) in names
        }
        q_ports = await client.walk(Q_FDB_PORT, FDB_LIMIT)
        q_statuses = await client.walk(Q_FDB_STATUS, FDB_LIMIT)
        ports = await client.walk(BRIDGE_FDB_PORT, FDB_LIMIT - len(q_ports))
        statuses = await client.walk(BRIDGE_FDB_STATUS, FDB_LIMIT - len(q_statuses))
        macs: dict[int, set[str]] = defaultdict(set)
        learned_macs(q_ports, q_statuses, Q_FDB_PORT, Q_FDB_STATUS, bridge, macs)
        learned_macs(ports, statuses, BRIDGE_FDB_PORT, BRIDGE_FDB_STATUS, bridge, macs)
        vlans = await membership(client, bridge)

    return Found(
        (actual,), PROVENANCE,
        components=tuple(DiscoveredComponent("port", name) for name in sorted(names.values())),
        skipped=len(ethernet) - len(names),
        ports=tuple(
            PortReading(name, speeds.get(interface), tuple(sorted(vlans[interface])), tuple(sorted(macs[interface])))
            for interface, name in names.items()
        ),
    )


async def read_v3(target: Target, identity: str | None) -> Found:
    if target.user is None:
        raise ReaderFailure("credential_unavailable")
    return await read(target, identity, partial(usm.connect, user=target.user))
