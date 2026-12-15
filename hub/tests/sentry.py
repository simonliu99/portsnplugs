"""Shared synthetic Sentry source and wire fixtures."""

import asyncio
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.tests.readers import READERS, ReaderCase
from hub.tests.sim.snmp import COMMUNITY, Simulator, Walk


@pytest.fixture(scope="module")
def snmp_records() -> Iterator[list[Simulator]]:
    simulators: list[Simulator] = []
    yield simulators
    tags = [request.tag for simulator in simulators for request in simulator.requests]
    assert tags, "The SNMP command guard has no wire evidence"
    assert set(tags) <= {0xA0, 0xA5}


@pytest.fixture
def snmp_server(snmp_records: list[Simulator]) -> Iterator[Callable[..., Simulator]]:
    started: list[Simulator] = []

    def start(walk: Walk, *, mode: str = "ok", community: str = COMMUNITY, host: str = "127.0.0.1") -> Simulator:
        sim = Simulator(walk, mode=mode, community=community).start(host)
        snmp_records.append(sim)
        started.append(sim)
        return sim

    yield start
    for sim in started:
        sim.close()


def add_pdu(
    client: TestClient, security: dict[str, str], sim: Simulator, **fields: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "adapter": "snmp-sentry", "host": "127.0.0.1", "port": sim.port,
        "credential": {"community": sim.community.decode()}, **fields,
    }
    if not {"name", "asset_id"} & body.keys():
        body["name"] = "Synthetic PDU"
    reply = client.post(READERS, headers=security, json=body)
    assert reply.status_code == 201, reply.text
    result: dict[str, Any] = reply.json()
    return result


def poll(readers: ReaderCase) -> None:
    async def run() -> None:
        async with asyncio.timeout(20):
            refresh = readers.refresh()
            refresh.tick()
            await refresh.drain()

    asyncio.run(run())


def outlets(client: TestClient, asset: str) -> dict[str, dict[str, Any]]:
    pdu, = [item for item in client.get("/api/v1/power").json()["pdus"] if item["asset"]["id"] == asset]
    return {outlet["label"]: outlet for bank in pdu["banks"] for outlet in bank["outlets"]}


def remove_outlet(sim: Simulator) -> None:
    sim.walk = {oid: value for oid, value in sim.walk.items() if oid[-3:] != (1, 1, 2)}
