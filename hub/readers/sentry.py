"""Read the bound unit's outlets from the first supported Server Technology MIB."""

from dataclasses import dataclass

from hub.inventory.write import DiscoveredComponent
from hub.models import StrictModel
from hub.readers import ber, snmp
from hub.readers.ber import OID
from hub.readers.device import Found, ReaderFailure, Target, device_text

# Assignments and source digests are recorded in fixtures/snmp/README.md.
st4UnitProductSN = (1, 3, 6, 1, 4, 1, 1718, 4, 1, 2, 2, 1, 4)
st4OutletID = (1, 3, 6, 1, 4, 1, 1718, 4, 1, 8, 2, 1, 2)
st4OutletState = (1, 3, 6, 1, 4, 1, 1718, 4, 1, 8, 3, 1, 1)
towerProductSN = (1, 3, 6, 1, 4, 1, 1718, 3, 2, 1, 1, 6)
outletID = (1, 3, 6, 1, 4, 1, 1718, 3, 2, 3, 1, 2)
outletStatus = (1, 3, 6, 1, 4, 1, 1718, 3, 2, 3, 1, 5)
UNIT_LIMIT = 6
OUTLET_LIMIT = 512


class SentryOptions(StrictModel):
    pass


@dataclass(frozen=True)
class Mib:
    name: str
    serials: OID
    ids: OID
    states: OID
    bank: str
    unit_indices: range
    bank_indices: range
    outlet_indices: range
    off: int


SENTRY4 = Mib(
    "Sentry4-MIB", st4UnitProductSN, st4OutletID, st4OutletState, "Cord",
    range(1, 7), range(1, 5), range(1, 129), 2,
)
SENTRY3 = Mib(
    "Sentry3-MIB", towerProductSN, outletID, outletStatus, "Infeed",
    range(5), range(5), range(65), 0,
)


def text(row: snmp.Binding, community: str | None) -> str | None:
    if row.tag != ber.OCTETS:
        raise ReaderFailure("invalid_reply")
    if any(byte < 0x20 or byte > 0x7E for byte in row.value):
        return None
    # A peer can echo the community inside a device identifier.
    if community is not None and community.encode("ascii") in row.value:
        return None
    return device_text(row.value.decode("ascii"))


def outlet_index(row: snmp.Binding, prefix: OID, mib: Mib) -> tuple[int, int]:
    parts = row.oid[len(prefix):]
    if len(parts) != 2 or parts[0] not in mib.bank_indices or parts[1] not in mib.outlet_indices:
        raise ReaderFailure("invalid_reply")
    return parts[0], parts[1]


async def read(target: Target, identity: str | None) -> Found:
    async with snmp.connect(target) as client:
        mib = SENTRY4
        serials = await client.walk(mib.serials, UNIT_LIMIT)
        if not serials:
            mib = SENTRY3
            serials = await client.walk(mib.serials, UNIT_LIMIT)
        if not serials:
            raise ReaderFailure("unsupported")
        units: dict[str, int] = {}
        for row in serials:
            index = row.oid[len(mib.serials):]
            if len(index) != 1 or index[0] not in mib.unit_indices:
                raise ReaderFailure("invalid_reply")
            serial = text(row, target.community)
            if serial is not None:
                if serial in units:
                    raise ReaderFailure("invalid_reply")
                units[serial] = index[0]
        if identity is None:
            if not units:
                raise ReaderFailure("invalid_reply")
            return Found(tuple(units), mib.name)
        if identity not in units:
            raise ReaderFailure("identity_mismatch")

        ids_prefix = (*mib.ids, units[identity])
        state_prefix = (*mib.states, units[identity])
        ids = await client.walk(ids_prefix, OUTLET_LIMIT)
        states = await client.walk(state_prefix, OUTLET_LIMIT)
        by_index: dict[tuple[int, int], bool | None] = {}
        for row in states:
            if row.tag != ber.INTEGER:
                raise ReaderFailure("invalid_reply")
            value = ber.signed_integer(row.value)
            by_index[outlet_index(row, state_prefix, mib)] = {1: True, mib.off: False}.get(value)

        components: list[DiscoveredComponent] = []
        values: dict[str, bool | None] = {}
        for row in ids:
            index = outlet_index(row, ids_prefix, mib)
            key = text(row, target.community)
            if key is None:
                continue
            if key in values:
                raise ReaderFailure("invalid_reply")
            bank, _ = index
            components.append(DiscoveredComponent("outlet", key, str(bank), f"{mib.bank} {bank}"))
            values[key] = by_index.get(index)
        return Found(
            tuple(units), mib.name, components=tuple(components), outlet_states=tuple(values.items()),
            skipped=len(ids) - len(components),
        )
