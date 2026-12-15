"""Configuration and wire helpers for the synthetic BMC tests."""

from base64 import b64encode
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.readers import bmc
from hub.readers.device import Target
from hub.tests.readers import READERS
from hub.tests.sim.redfish import PASSWORD, USERNAME, UUID, Certificate, Peer

AUTHORIZATION = "Basic " + b64encode(f"{USERNAME}:{PASSWORD}".encode("ascii")).decode("ascii")
IDENTITY = f"redfish:{UUID}"
PAIR = {"username": USERNAME, "password": PASSWORD}


@pytest.fixture
def leaves(tmp_path: Path) -> tuple[Certificate, Certificate]:
    return Certificate.make(tmp_path / "leaf-a"), Certificate.make(tmp_path / "leaf-b")


@pytest.fixture
def peer_at(leaves: tuple[Certificate, Certificate]) -> Iterator[Callable[..., Peer]]:
    running = []

    def start(**options: Any) -> Peer:
        peer = Peer(leaves[0], authorization=AUTHORIZATION, **options)
        running.append(peer)
        return peer

    yield start
    for peer in running:
        peer.close()


def target(peer: Peer) -> Target:
    credential = bmc.BmcCredential.model_validate({"redfish": PAIR})
    return Target(
        peer.host, peer.port, bmc.BmcOptions(protocol="redfish", redfish_sha256=peer.leaf.fingerprint),
        credentials=credential,
    )


def draft(peer: Peer, **changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "adapter": "bmc", "host": peer.host, "port": peer.port,
        "options": {"protocol": "redfish", "redfish_sha256": peer.leaf.fingerprint},
        "credential": {"redfish": PAIR}, **changes,
    }
    if not {"name", "asset_id"} & body.keys():
        body["name"] = "Synthetic BMC"
    return body


def create(client: TestClient, security: dict[str, str], peer: Peer, **changes: Any) -> dict[str, Any]:
    response = client.post(READERS, headers=security, json=draft(peer, **changes))
    assert response.status_code == 201, response.text
    result: dict[str, Any] = response.json()
    return result
