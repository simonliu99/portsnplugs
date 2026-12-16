import ast
import asyncio
import random
import runpy
import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from hub.readers import ipmi
from hub.readers.device import Found, ReaderFailure
from hub.readers.fixture import BmcSample
from hub.tests.sim import ipmi as simulator
from hub.tests.sim.ipmi_trace import assert_read_exchange

_PAIR = ipmi.IpmiCredential(username="fixture-reader", password="synthetic-ipmi-17")


@pytest.mark.parametrize(
    ("name", "phase", "offset", "value"),
    [
        ("command", ipmi._Phase.CAPABILITIES, 5, 0x39),
        ("activate legacy session", ipmi._Phase.CAPABILITIES, 5, 0x3A),
        ("address", ipmi._Phase.CAPABILITIES, 0, 0x22),
        ("lun", ipmi._Phase.CAPABILITIES, 4, 1),
        ("body", ipmi._Phase.CAPABILITIES, 6, 0x0E),
        ("length", ipmi._Phase.CAPABILITIES, -1, 0),
        ("phase", ipmi._Phase.OPEN, -2, 0),
        ("suite", ipmi._Phase.OPEN, 12, 1),
        ("maximum", ipmi._Phase.OPEN, 1, 4),
        ("console session", ipmi._Phase.OPEN, 4, 0),
        ("tag", ipmi._Phase.OPEN, 0, 0),
        ("full role", ipmi._Phase.RAKP1, 24, 0x32),
        ("managed session", ipmi._Phase.RAKP1, 4, 0),
        ("effective role", ipmi._Phase.PRIVILEGE, 6, 4),
        ("chassis body", ipmi._Phase.CHASSIS, -1, 0),
        ("close another session", ipmi._Phase.CLOSE, 6, 0),
    ],
    ids=lambda item: item if isinstance(item, str) else None,
)
def test_ipmi_guard_refuses_before_socket_write(
    monkeypatch: pytest.MonkeyPatch, name: str, phase: ipmi._Phase, offset: int, value: int,
) -> None:
    async def check() -> None:
        loop = asyncio.get_running_loop()
        writes: list[bytes] = []

        async def fail_if_sent(_sock: socket.socket, data: bytes) -> None:
            writes.append(data)
            pytest.fail("Rejected candidate reached the socket")

        monkeypatch.setattr(loop, "sock_sendall", fail_if_sent)
        session = ipmi._Session(cast(socket.socket, object()), _PAIR, loop.time() + 10)
        session.console, session.managed, session.tag = b"\x11" * 4, b"\x22" * 4, 16
        session.phase = phase
        session.authenticated = session.user_verified = True
        if phase in ipmi._HANDSHAKES:
            allowed = session._handshake_request(phase)
        else:
            allowed = session._command_request(phase)
        if offset == -2:
            session.phase = ipmi._Phase.RAKP1
            candidate = allowed
        elif offset == -1:
            candidate = allowed[:-1] + b"\x00" + allowed[-1:]
        else:
            assert allowed[offset] != value, name
            changed = bytearray(allowed)
            changed[offset] = value
            if phase in ipmi._COMMANDS:
                changed[2] = -sum(changed[:2]) % 256
                changed[-1] = -sum(changed[3:-1]) % 256
            candidate = bytes(changed)
        with pytest.raises(ReaderFailure, match="^refused$"):
            await session._send(phase, candidate)
        assert writes == []

    asyncio.run(check())


def test_ipmi_guard_positive_control(monkeypatch: pytest.MonkeyPatch) -> None:
    async def check() -> None:
        loop = asyncio.get_running_loop()
        writes: list[bytes] = []

        async def record_send(_sock: socket.socket, data: bytes) -> None:
            writes.append(data)

        monkeypatch.setattr(loop, "sock_sendall", record_send)
        session = ipmi._Session(cast(socket.socket, object()), _PAIR, loop.time() + 10)
        query = bytes.fromhex("20 18 c8 20 00 38 8e 02 18")
        await session._send(ipmi._Phase.CAPABILITIES, query)
        assert writes == [bytes.fromhex("06 00 ff 07 00 00 00 00 00 00 00 00 00 09") + query]
        with pytest.raises(ReaderFailure, match="^refused$"):
            await session._send(ipmi._Phase.CAPABILITIES, query)
        assert len(writes) == 1

    asyncio.run(check())


def _assert_socket_write_scope(sources: dict[str, str]) -> None:
    writes: list[tuple[str, str, str]] = []

    class Visitor(ast.NodeVisitor):
        function = "<module>"

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            enclosing, self.function = self.function, node.name
            self.generic_visit(node)
            self.function = enclosing

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            enclosing, self.function = self.function, node.name
            self.generic_visit(node)
            self.function = enclosing

        def visit_Call(self, node: ast.Call) -> None:
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "send", "sendall", "sendfile", "sendmsg", "sendto",
                "sock_sendall", "sock_sendfile", "sock_sendto", "write", "writelines",
            }:
                writes.append((module, self.function, node.func.attr))
            self.generic_visit(node)

    for module, source in sources.items():
        Visitor().visit(ast.parse(source))
    assert writes == [("ipmi", "_send", "sock_sendall")], "socket write scope"


def test_ipmi_socket_write_scope() -> None:
    assert ipmi.__file__ is not None
    directory = Path(ipmi.__file__).parent
    sources = {name: (directory / f"{name}.py").read_text() for name in ("ipmi", "bmc")}
    _assert_socket_write_scope(sources)
    inert = sources | {"bmc": sources["bmc"] + "\n\ndef extra(peer):\n    peer.send(b'')\n"}
    with pytest.raises(AssertionError, match="socket write scope"):
        _assert_socket_write_scope(inert)


@pytest.fixture
def peer() -> Iterator[simulator.Peer]:
    peer = simulator.Peer()
    try:
        yield peer
    finally:
        peer.close()


_EXCHANGE = ["capabilities", "open", "rakp1", "rakp3", "privilege", "chassis", "close"]


async def _read(peer: simulator.Peer, required: str | None = simulator.IDENTITY) -> Found:
    async with asyncio.timeout(10) as budget:
        deadline = budget.when()
        assert deadline is not None
        return await ipmi.read(
            peer.host, peer.port, ipmi.IpmiCredential(**peer.pair), required,
            deadline=deadline, identity_only=required is None,
        )


def test_ipmi_send_accepts_only_fixed_read_exchange(peer: simulator.Peer) -> None:
    result = asyncio.run(_read(peer))
    assert result.identities == (simulator.IDENTITY,)
    assert result.provenance == "IPMI 2.0"
    assert peer.trace(len(_EXCHANGE)) == _EXCHANGE


@pytest.mark.parametrize(("fault", "failure", "count"), [
    ("zero_suite", "unsupported", 2), ("sha1", "unsupported", 2),
    ("integrity_only", "invalid_reply", 6),
])
def test_ipmi_refuses_weaker_negotiation_and_wrong_peer(
    peer: simulator.Peer, fault: str, failure: str, count: int,
) -> None:
    peer.fault = "foreign"
    assert asyncio.run(_read(peer)).identities == (simulator.IDENTITY,)
    assert peer.trace(7) == _EXCHANGE
    peer.fault = fault
    with pytest.raises(ReaderFailure, match=f"^{failure}$"):
        asyncio.run(_read(peer))
    expected = _EXCHANGE[:count] if count == 2 else _EXCHANGE[:5] + ["close"]
    assert peer.trace(7 + count)[7:] == expected


@pytest.mark.parametrize(("fault", "failure", "expected"), [
    ("maximum", "refused", _EXCHANGE[:2]),
    ("zero_session", "invalid_reply", _EXCHANGE[:2]),
    ("reserved", "invalid_reply", _EXCHANGE[:2]),
    ("operating_role", "refused", _EXCHANGE[:5] + ["close"]),
])
def test_ipmi_requests_and_requires_user(
    peer: simulator.Peer, fault: str, failure: str, expected: list[str],
) -> None:
    peer.fault = fault
    with pytest.raises(ReaderFailure, match=f"^{failure}$"):
        asyncio.run(_read(peer))
    assert peer.trace(len(expected)) == expected


def test_legacy_ipmi_never_starts_a_session(peer: simulator.Peer) -> None:
    peer.fault = "legacy"
    with pytest.raises(ReaderFailure, match="^unsupported$"):
        asyncio.run(_read(peer))
    assert peer.trace() == _EXCHANGE[:1]


def _check_sample(sample: BmcSample | None, power: str, health: str) -> None:
    assert sample is not None and sample.power == power, "current chassis power"
    assert sample.health == health, "current chassis health"


@pytest.mark.parametrize(("data", "power", "health"), [
    ("01 00 00", "on", "ok"), ("00 1f 00 00", "off", "ok"),
    ("02 00 00", "off", "critical"), ("08 00 04", "off", "critical"),
    ("10 00 00", "off", "critical"), ("01 00 04", "on", "warning"),
    ("01 00 08", "on", "warning"), ("04 00 01", "off", "ok"),
])
def test_ipmi_guid_and_chassis_status(peer: simulator.Peer, data: str, power: str, health: str) -> None:
    discovered = asyncio.run(_read(peer, None))
    assert discovered.identities == (simulator.IDENTITY,) and discovered.sample is None
    assert peer.trace(6) == _EXCHANGE[:5] + ["close"]
    peer.chassis = bytes.fromhex(data)
    result = asyncio.run(_read(peer))
    assert isinstance(result.sample, BmcSample)
    _check_sample(result.sample, power, health)
    assert peer.trace(13)[6:] == _EXCHANGE


@pytest.mark.parametrize(("fault", "required", "failure", "stopped"), [
    ("other_guid", simulator.IDENTITY, "identity_mismatch", "rakp1"),
    ("zero_guid", None, "invalid_reply", "rakp1"),
    ("zero_guid", simulator.IDENTITY, "identity_mismatch", "rakp1"),
    ("auth_refusal", None, "auth_failed", "rakp1"),
    ("chassis_refusal", simulator.IDENTITY, "refused", "close"),
])
def test_ipmi_refused_exchange_cannot_supply_a_sample(
    peer: simulator.Peer, fault: str, required: str | None, failure: str, stopped: str,
) -> None:
    peer.fault = fault
    if fault == "other_guid":
        peer.guid = simulator.OTHER_GUID
    with pytest.raises(ReaderFailure, match=f"^{failure}$"):
        asyncio.run(_read(peer, required))
    expected = _EXCHANGE[:_EXCHANGE.index(stopped) + 1]
    assert peer.trace(len(expected)) == expected


def test_ipmi_rejects_rakp2_authenticator(peer: simulator.Peer) -> None:
    peer.fault = "rakp2_mac"
    with pytest.raises(ReaderFailure, match="^auth_failed$"):
        asyncio.run(_read(peer, None))
    assert peer.trace(3) == _EXCHANGE[:3]
    peer.fault = ""
    assert asyncio.run(_read(peer)).identities == (simulator.IDENTITY,)
    assert peer.trace(10)[3:] == _EXCHANGE


def test_ipmi_rejects_rakp4_authenticator(peer: simulator.Peer) -> None:
    peer.fault = "rakp4_mac"
    with pytest.raises(ReaderFailure, match="^auth_failed$"):
        asyncio.run(_read(peer, None))
    assert peer.trace(4) == _EXCHANGE[:4]
    peer.fault = ""
    assert asyncio.run(_read(peer)).identities == (simulator.IDENTITY,)
    assert peer.trace(11)[4:] == _EXCHANGE


@pytest.mark.parametrize("cancel", [False, True])
def test_ipmi_socket_closes_on_timeout_and_cancellation(
    peer: simulator.Peer, monkeypatch: pytest.MonkeyPatch, cancel: bool,
) -> None:
    sockets: list[socket.socket] = []
    initialize = ipmi._Session.__init__

    def remember(self: ipmi._Session, sock: socket.socket, pair: ipmi.IpmiCredential, deadline: float) -> None:
        sockets.append(sock)
        initialize(self, sock, pair, deadline)

    async def check() -> None:
        peer.hold = "privilege"
        budget = asyncio.timeout(None)

        async def call() -> None:
            async with budget:
                await _read(peer)

        task = asyncio.create_task(call())
        await asyncio.to_thread(peer.trace, 5)
        assert sockets[0].fileno() >= 0
        if cancel:
            task.cancel()
        else:
            budget.reschedule(asyncio.get_running_loop().time())
        with pytest.raises(asyncio.CancelledError if cancel else TimeoutError):
            await task
        _assert_cleanup(sockets[0].fileno() == -1, task.done())
        assert peer.trace() == _EXCHANGE[:5]
        peer.hold = ""
        assert (await _read(peer)).identities == (simulator.IDENTITY,)
        assert peer.trace(12)[5:] == _EXCHANGE

    monkeypatch.setattr(ipmi._Session, "__init__", remember)
    asyncio.run(check())


def _assert_cleanup(closed: bool, slot_released: bool) -> None:
    assert closed and slot_released, "closed socket and released read slot"


@pytest.mark.parametrize(("fault", "failure"), [
    ("oversize", "too_large"), ("padding", "invalid_reply"),
    ("packet_mac", "auth_failed"), ("sequence", "invalid_reply"),
])
def test_ipmi_decoder_rejects_bad_frames(peer: simulator.Peer, fault: str, failure: str) -> None:
    peer.fault = fault
    with pytest.raises(ReaderFailure, match=f"^{failure}$"):
        asyncio.run(_read(peer))


@pytest.mark.parametrize(("fault", "expected"), [
    ("open_tag", _EXCHANGE[:2]),
    ("open_console", _EXCHANGE[:2]),
    ("reply_session", _EXCHANGE[:5] + ["close"]),
    ("reply_command", _EXCHANGE[:5] + ["close"]),
])
def test_ipmi_decoder_rejects_uncorrelated_replies(
    peer: simulator.Peer, fault: str, expected: list[str],
) -> None:
    peer.fault = fault
    with pytest.raises(ReaderFailure, match="^invalid_reply$"):
        asyncio.run(_read(peer))
    assert peer.trace(len(expected)) == expected

    peer.fault = ""
    assert asyncio.run(_read(peer)).identities == (simulator.IDENTITY,)
    assert peer.trace(len(expected) + len(_EXCHANGE)) == expected + _EXCHANGE


def test_ipmi_decoder_authenticates_before_decrypting(monkeypatch: pytest.MonkeyPatch) -> None:
    key = b"x" * 16
    packet = ipmi._seal(b"synthetic response", b"\x01" * 4, 1, key, key)
    assert ipmi._unseal(packet, b"\x01" * 4, key, key)[1] == b"synthetic response"
    rng = random.Random(443)
    for candidate in [packet[:count] for count in range(len(packet))] + [
        rng.randbytes(rng.randint(0, 512)) for _ in range(128)
    ]:
        with pytest.raises(ReaderFailure):
            ipmi._unseal(candidate, b"\x01" * 4, key, key)

    def forbidden(*_args: object) -> None:
        pytest.fail("Decryptor was constructed before checking the packet tag")

    monkeypatch.setattr(ipmi, "Cipher", forbidden)
    with pytest.raises(ReaderFailure, match="^auth_failed$"):
        ipmi._unseal(packet[:-1] + bytes((packet[-1] ^ 1,)), b"\x01" * 4, key, key)


def test_ipmi_bounds_refuse_expired_send_and_over_budget_receive(monkeypatch: pytest.MonkeyPatch) -> None:
    async def check() -> None:
        loop = asyncio.get_running_loop()

        async def forbidden(*_args: object) -> None:
            pytest.fail("An exhausted budget reached the socket")

        monkeypatch.setattr(loop, "sock_sendall", forbidden)
        monkeypatch.setattr(loop, "sock_recv", forbidden)
        session = ipmi._Session(cast(socket.socket, object()), _PAIR, loop.time())
        with pytest.raises(TimeoutError):
            await session._send(ipmi._Phase.CAPABILITIES, session._command_request(ipmi._Phase.CAPABILITIES))
        session.received = 64
        with pytest.raises(ReaderFailure, match="^too_large$"):
            await session._receive()

    asyncio.run(check())


def _check_accounting(sizes: list[int]) -> None:
    assert all(size <= 512 for size in sizes), "datagram byte count"
    assert len(sizes) <= 64, "datagram message count"


def test_ipmi_defensive_checkers() -> None:
    _check_accounting([512] * 64)
    with pytest.raises(AssertionError, match="byte count"):
        _check_accounting([513])
    with pytest.raises(AssertionError, match="message count"):
        _check_accounting([1] * 65)

    state = {"closed": False, "released": False}

    def transport(cleanup: Callable[[], None] | None) -> None:
        if cleanup is not None:
            cleanup()
        _assert_cleanup(state["closed"], state["released"])

    def cleanup() -> None:
        state.update(closed=True, released=True)

    transport(cleanup)
    state.update(closed=False, released=False)
    with pytest.raises(AssertionError, match="closed socket and released read slot"):
        transport(None)
    _check_sample(BmcSample(kind="bmc", power="off", health="ok"), "off", "ok")
    with pytest.raises(AssertionError, match="current chassis power"):
        _check_sample(BmcSample(kind="bmc", power="on", health="ok"), "off", "ok")
    _assert_failed_sample(0xC1, None)
    with pytest.raises(AssertionError, match="failed command produced a sample"):
        _assert_failed_sample(0xC1, BmcSample(kind="bmc", power="on", health="ok"))


def _assert_failed_sample(completion: int, sample: BmcSample | None) -> None:
    if completion:
        assert sample is None, "failed command produced a sample"


def test_ipmi_credentials_are_not_logged(
    peer: simulator.Peer, caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    result = asyncio.run(_read(peer))
    peer.fault = "auth_refusal"
    with pytest.raises(ReaderFailure) as refused:
        asyncio.run(_read(peer))
    for name, text in (("reader result", str(result)), ("reader error", str(refused.value)), ("logs", caplog.text)):
        _check_error_record(name, text, tuple(peer.pair.values()))
    with pytest.raises(AssertionError, match="reader error"):
        _check_error_record("reader error", peer.pair["password"], tuple(peer.pair.values()))


def _check_error_record(name: str, value: str, markers: tuple[str, ...]) -> None:
    if any(marker in value for marker in markers):
        raise AssertionError(f"Credential found in {name}")


@pytest.mark.parametrize(("alteration", "message"), [
    ("extra", "request envelopes"), ("unprotected", "application envelope protection"),
    ("missing-close", "decoded read-only commands"), ("wrong-close", "Close Session managed ID"),
])
def test_ipmi_recorder_detects_trace_regressions(alteration: str, message: str) -> None:
    events: list[dict[str, Any]] = [
        {"direction": "request", "kind": "legacy", "auth_type": 0},
        {"event": "command", "netfn": 6, "command": 0x38, "data_length": 2, "completion": 0},
        {"direction": "response", "kind": "legacy", "auth_type": 0},
        {"direction": "request", "kind": 0x10, "maximum": 2, "algorithms": [3, 4, 1], "console": 9},
        {"direction": "response", "kind": 0x11, "maximum": 2, "algorithms": [3, 4, 1], "console": 9, "managed": 11},
        {"direction": "request", "kind": 0x12, "role": 0x12, "managed": 11},
        {"direction": "response", "kind": 0x13, "status": 0, "console": 9},
        {"direction": "request", "kind": 0x14, "managed": 11},
        {"direction": "response", "kind": 0x15, "status": 0, "console": 9},
    ]
    for netfn, command, data_length in [(6, 0x3B, 1), (0, 1, 0), (6, 0x3C, 4)]:
        events.extend((
            {"direction": "request", "kind": 0, "encrypted": True, "authenticated": True, "session": 11},
            {"event": "command", "netfn": netfn, "command": command, "data_length": data_length,
             "effective": 2, "requested": 2, "closed": 11, "completion": 0, "session": 11},
        ))
    assert_read_exchange(events)
    if alteration == "extra":
        events.append(events[-2].copy())
    elif alteration == "unprotected":
        events[-2]["encrypted"] = False
    elif alteration == "missing-close":
        events.pop()
    else:
        events[-1]["closed"] = 12
    with pytest.raises(AssertionError, match=message):
        assert_read_exchange(events)


def test_packaged_bmc_defensive_result_checkers() -> None:
    driver = runpy.run_path(str(Path(__file__).resolve().parents[2] / "deploy/tests/readers-driver.py"))
    check_fresh = driver["assert_fresh_bmc"]
    sample = {
        "observation": {"quality": "fresh", "identity": "verified", "provenance": "IPMI 2.0"},
        "power": {"value": "on"}, "health": {"value": "ok"},
    }
    check_fresh(sample, "IPMI 2.0", "on")
    with pytest.raises(AssertionError, match="missing fresh IPMI 2.0 sample"):
        check_fresh({"discovered": True, "enabled": True}, "IPMI 2.0", "on")
    check_viewer = driver["assert_bmc_viewer_fields"]
    check_viewer({"node": {"bmc": sample, "asset": {}}}, ("synthetic-pair",))
    with pytest.raises(AssertionError, match="reader field exposed in viewer response"):
        check_viewer({"node": {"bmc": sample, "asset": {}, "credential": "fixture"}}, ("synthetic-pair",))
