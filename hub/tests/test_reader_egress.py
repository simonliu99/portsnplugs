"""Where a reader may connect: address literals only, never a loopback, link-local, multicast,
unspecified or broadcast address, and only the configured address and port."""

import asyncio
import ipaddress

import pytest

from hub.readers.egress import TargetRefused, parse_target, production_policy
from hub.tests.readers import (
    READERS,
    ReaderCase,
    body,
    create,
    enable,
    query,
    write,
)
from hub.tests.sim.nut import NutSimulator

REFUSED = [
    "localhost", "ups.example.net", "127.0.0.1", "127.8.9.10", "::1", "169.254.10.20", "fe80::1",
    "224.0.0.1", "ff02::1", "0.0.0.0", "::", "255.255.255.255", "::ffff:127.0.0.1", "::ffff:169.254.10.20",
    "::ffff:224.0.0.1", "::ffff:0.0.0.0", "::ffff:255.255.255.255", "fe80::1%eth0",
]
ALLOWED = ["192.0.2.10", "198.51.100.7", "203.0.113.200", "2001:db8::10", "::ffff:192.0.2.10"]


@pytest.mark.parametrize("host", REFUSED)
def test_production_policy(readers: ReaderCase, host: str) -> None:
    try:
        address = parse_target(host)
    except TargetRefused:
        address = None
    assert address is None or not production_policy(address), host
    for allowed in ALLOWED:
        assert production_policy(ipaddress.ip_address(allowed)), allowed

    simulator = readers.nut()
    with readers.app(egress=production_policy) as client:
        security = readers.signed_in(client)
        response = client.post(READERS, headers=security, json=body(simulator, host=host))
        assert (response.status_code, response.json()["detail"]) == (422, "target_refused"), host
        assert query(readers.database, "SELECT * FROM reader_sources") == []
        if address is None:
            return
        # A source stored by a hub with another policy is refused at discover and enable.
        source = create(client, security, simulator, host="192.0.2.10")
        write(readers.database, "UPDATE reader_sources SET host = ? WHERE id = ?", str(address), source["id"])
        refused = enable(client, security, source["id"], 1, expected=422)
        assert refused["detail"] == "target_refused"
        discovered = client.post(f"{READERS}/{source['id']}/discover", headers=security)
        assert (discovered.status_code, discovered.json()["detail"]) == (422, "target_refused")
    assert query(readers.database, "SELECT * FROM source_bindings") == []
    assert simulator.peer_count() == 0


def adjacent_pair(readers: ReaderCase) -> tuple[NutSimulator, NutSimulator]:
    """Two simulators on adjacent ports, so a read sent one port off reaches the second."""
    for _ in range(20):
        first = readers.nut()
        try:
            second = readers.nut_at(first.port + 1)
        except RuntimeError:
            continue
        return first, second
    pytest.fail("Could not bind two adjacent loopback ports")


def test_only_the_configured_peer(readers: ReaderCase) -> None:
    configured, other = adjacent_pair(readers)
    refresh = readers.refresh()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, configured)
        enable(client, security, source["id"], 1)
        readers.clock.advance(30)

        async def tick() -> None:
            refresh.tick()
            await refresh.drain()

        asyncio.run(tick())
    assert other.peer_count() == 0, "a read reached an address other than the configured one"
    assert configured.peer_count() == 2
    assert {peer[0] for peer in configured.peers} == {"127.0.0.1"}
