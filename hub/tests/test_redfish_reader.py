import ast
import asyncio
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any, TypeVar

import h11
import pytest

from hub.readers import bmc, redfish
from hub.readers.device import ReaderFailure
from hub.tests.bmc import AUTHORIZATION, IDENTITY, leaves, peer_at, target
from hub.tests.sim.redfish import COLLECTION, MEMBER, ROOT, UUID, Certificate, Peer, Reply

__all__ = ["leaves", "peer_at"]
T = TypeVar("T")


def run(call: Coroutine[Any, Any, T]) -> T:
    async def bounded() -> T:
        async with asyncio.timeout(10):
            return await call

    return asyncio.run(bounded())


def test_redfish_pins_the_socket_that_sends_basic(
    peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
) -> None:
    working = peer_at()
    found = run(bmc.read(target(working), IDENTITY))
    assert found.identities == (IDENTITY,)
    first, second, third, fourth = working.trace(4)
    assert all(exchange.fingerprint == leaves[0].fingerprint for exchange in working.trace())
    assert first.request is not None and "authorization" not in first.request.headers
    assert all(
        exchange.request and exchange.request.headers.get("authorization") == AUTHORIZATION
        for exchange in (second, third, fourth)
    )

    for number in (1, 2, 3, 4):
        changed = peer_at()
        changed.certificate_at[number] = leaves[1]
        failure = None
        try:
            run(bmc.read(target(changed), IDENTITY))
        except ReaderFailure as exc:
            failure = exc.code
        trace = changed.trace(number)
        wrong, = [item for item in trace if item.fingerprint == leaves[1].fingerprint]
        assert wrong.application_bytes == 0, "HTTP reached a peer with the wrong leaf"
        assert failure == "certificate_mismatch"
        assert changed.connections == number


@pytest.mark.parametrize(("method", "path", "pinned", "failure"), [
    (b"GET", b"/redfish/v1/", False, "certificate_unconfirmed"),
    (b"POST", b"/redfish/v1/", True, "refused"),
    (b"GET", b"/redfish/v1/Systems/synthetic/Actions/Reset", True, "refused"),
])
def test_redfish_send_requires_verified_pin(
    peer_at: Callable[..., Peer], method: bytes, path: bytes, pinned: bool, failure: str,
) -> None:
    peer = peer_at()

    async def send() -> None:
        pin = peer.leaf.fingerprint if pinned else None
        async with redfish._tls(target(peer), pin) as connection:
            request = h11.Request(method=method, target=path, headers=[(b"host", b"device.example.test")])
            await redfish._send_get(connection, h11.Connection(h11.CLIENT), request)

    observed = None
    try:
        run(send())
    except ReaderFailure as exc:
        observed = exc.code
    assert peer.trace(1)[0].application_bytes == 0, "HTTP reached the peer despite the send guard"
    assert observed == failure


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_redfish_send_allows_only_same_peer_read_requests(peer_at: Callable[..., Peer], host: str) -> None:
    peer = peer_at(host=host)
    assert run(bmc.read(target(peer), IDENTITY)).identities == (IDENTITY,)
    requests = [exchange.request for exchange in peer.trace(4)]
    host_field = f"[::1]:{peer.port}" if host == "::1" else f"{host}:{peer.port}"
    assert [(req.method, req.path) for req in requests if req is not None] == [
        ("GET", ROOT), ("GET", ROOT), ("GET", COLLECTION), ("GET", MEMBER),
    ]
    assert all(req and req.headers.get("host") == host_field for req in requests)
    other = peer_at()
    link = f"https://{other.host}:{other.port}{MEMBER}"
    for reply in (Reply(302, headers=(("Location", link),)), Reply.json({
        "@odata.id": COLLECTION, "@odata.type": "#ComputerSystemCollection.ComputerSystemCollection",
        "Name": "Systems", "Members": [{"@odata.id": link}],
    })):
        peer.replies[COLLECTION] = reply
        failure = None
        try:
            run(bmc.read(target(peer), IDENTITY))
        except ReaderFailure as exc:
            failure = exc.code
        assert other.connections == 0, "The read followed a link to another listener"
        assert failure == "refused"


def test_redfish_application_writes_use_guarded_entry() -> None:
    writers: list[tuple[str, str]] = []
    for module in (redfish, bmc):
        assert module.__file__ is not None
        tree = ast.parse(Path(module.__file__).read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                writers.extend(
                    (module.__name__, function.name)
                    for node in ast.walk(function)
                    if isinstance(node, ast.Attribute) and node.attr == "write"
                )
    assert writers == [("hub.readers.redfish", "_send_get")]


def test_redfish_identity_and_system_shape(peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    original = run(bmc.discover(target(peer), None))
    assert original.identities == (IDENTITY,)
    assert original.sample and original.sample.model_dump() == {"kind": "bmc", "power": "on", "health": "ok"}
    peer.uuid = "not-a-uuid"
    with pytest.raises(ReaderFailure, match="^invalid_reply$"):
        run(bmc.discover(target(peer), None))
    peer.uuid = UUID
    peer.replies[COLLECTION] = Reply.json({
        "@odata.id": COLLECTION, "@odata.type": "#ComputerSystemCollection.ComputerSystemCollection",
        "Name": "Systems", "Members": [{"@odata.id": MEMBER}, {"@odata.id": COLLECTION + "/other"}],
    })
    with pytest.raises(ReaderFailure, match="^unsupported$"):
        run(bmc.discover(target(peer), None))
    del peer.replies[COLLECTION]
    for reply, failure in (
        (Reply(200, b" " * (256 * 1024 + 1)), "too_large"),
        (Reply(200, b"{}", (("Content-Length", "100"),)), "invalid_reply"),
        (Reply(200, b"{}", (("Content-Encoding", "gzip"),)), "invalid_reply"),
    ):
        peer.replies[MEMBER] = reply
        with pytest.raises(ReaderFailure, match=f"^{failure}$"):
            run(bmc.discover(target(peer), None))


def test_redfish_basic_refusal_stops_after_the_root(peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    peer.authorization = "Basic unexpected"
    with pytest.raises(ReaderFailure, match="^auth_failed$"):
        run(bmc.discover(target(peer), None))
    requests = [exchange.request for exchange in peer.trace(2)]
    assert [req.path for req in requests if req] == [ROOT, ROOT]
    assert peer.connections == 2
