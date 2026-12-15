import asyncio
import random
from collections.abc import Callable
from unittest.mock import Mock

import pytest

from hub.readers import ber, snmp
from hub.readers.device import ReaderFailure, Target, failure_code
from hub.readers.sentry import SentryOptions
from hub.tests.sim.snmp import COMMUNITY, Simulator, Walk, field, integer, response

PREFIX = (1, 3, 6, 1, 4, 1, 1718, 4)
VALUE = (*PREFIX, 1)


def target(sim: Simulator) -> Target:
    return Target("127.0.0.1", sim.port, SentryOptions(), COMMUNITY)


def test_send_refuses_non_read_pdus() -> None:
    peer = Mock()
    peer.send.side_effect = len
    client = snmp.Client(peer, COMMUNITY.encode())
    for tag in (0xA3, 0xA1):
        packet = field(0x30, integer(1) + field(4, COMMUNITY.encode()) + field(tag, b""))
        with pytest.raises(ValueError, match="Only SNMP read requests"):
            client._send(packet)
    peer.send.assert_not_called()
    with pytest.raises(ValueError, match="Only SNMP read requests"):
        ber.tlv(0xA3, b"")


def test_silent_agent_times_out(snmp_server: Callable[..., Simulator], monkeypatch: pytest.MonkeyPatch) -> None:
    sim = snmp_server({VALUE: 4}, mode="silent")
    monkeypatch.setattr(snmp, "WAIT_SECONDS", 0.1)

    async def run() -> None:
        async with snmp.connect(target(sim)) as client:
            with pytest.raises(ReaderFailure) as caught:
                await client.walk(PREFIX, 10)
            assert caught.value.code == "timeout"

    async def guard() -> None:
        task = asyncio.create_task(run())
        done, _ = await asyncio.wait({task}, timeout=5)
        if not done:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert done, "SNMP requests did not reach their retry deadline"
        task.result()

    asyncio.run(guard())
    assert len(sim.requests) == 2
    assert len({request.identity for request in sim.requests}) == 1


@pytest.mark.parametrize(("mode", "expected"), [
    ("oversized", "too_large"), ("truncated", "invalid_reply"),
    ("wrong-request-id", "timeout"), ("wrong-community", "timeout"), ("non-increasing", "invalid_reply"),
    ("error-status", "refused"), ("forged", None),
])
def test_bounds_and_malformed(
    snmp_server: Callable[..., Simulator], monkeypatch: pytest.MonkeyPatch, mode: str, expected: str | None,
) -> None:
    sim = snmp_server({VALUE: 4}, mode=mode)
    monkeypatch.setattr(snmp, "WAIT_SECONDS", 0.3)

    async def run() -> None:
        async with asyncio.timeout(8), snmp.connect(target(sim)) as client:
            if expected is None:
                rows = await client.walk(PREFIX, 10)
                assert [(row.oid, row.value) for row in rows] == [(VALUE, b"\x04")]
            else:
                with pytest.raises((ber.DecodeError, ReaderFailure)) as caught:
                    await client.walk(PREFIX, 10)
                assert failure_code(caught.value) == expected

    asyncio.run(run())
    assert sim.requests


def test_get_and_multi_request_walk(snmp_server: Callable[..., Simulator]) -> None:
    walk: Walk = {(*PREFIX, index): index for index in range(97)}
    sim = snmp_server(walk)

    async def run() -> None:
        async with asyncio.timeout(8), snmp.connect(target(sim)) as client:
            row, = await client.get((VALUE,))
            assert (row.oid, row.value) == (VALUE, b"\x01")
            rows = await client.walk(PREFIX, 97)
            assert [(row.oid, ber.signed_integer(row.value)) for row in rows] == list(walk.items())

    asyncio.run(run())
    assert [record.tag for record in sim.requests] == [0xA0, *([0xA5] * 4)]


def test_decoder_fails_closed() -> None:
    valid = response(42, COMMUNITY.encode(), [(VALUE, "SYNTHETIC"), ((*PREFIX, 2), 1)])
    decoded = snmp.decode_response(valid)
    assert decoded.request_id == 42 and len(decoded.bindings) == 2
    for length in range(len(valid)):
        with pytest.raises(ber.DecodeError):
            snmp.decode_response(valid[:length])
    rng = random.Random(42)
    for attempt in range(20_000):
        if attempt % 2:
            packet = rng.randbytes(rng.randrange(128))
        else:
            changed = bytearray(valid)
            changed[rng.randrange(len(changed))] = rng.randrange(256)
            packet = bytes(changed)
        try:
            snmp.decode_response(packet)
        except ber.DecodeError:
            continue
