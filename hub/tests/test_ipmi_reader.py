import ast
import asyncio
import socket
from pathlib import Path
from typing import cast

import pytest

from hub.readers import ipmi
from hub.readers.device import ReaderFailure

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
                "send", "sendall", "sendmsg", "sendto", "sock_sendall", "sock_sendto", "write",
            }:
                writes.append((module, self.function, node.func.attr))
            self.generic_visit(node)

    for module, source in sources.items():
        Visitor().visit(ast.parse(source))
    assert writes == [("ipmi", "_send", "sock_sendall")], "socket write scope"


def test_ipmi_socket_write_scope() -> None:
    directory = Path(ipmi.__file__).parent
    sources = {name: (directory / f"{name}.py").read_text() for name in ("ipmi", "bmc")}
    _assert_socket_write_scope(sources)
    inert = sources | {"bmc": sources["bmc"] + "\n\ndef extra(peer):\n    peer.send(b'')\n"}
    with pytest.raises(AssertionError, match="socket write scope"):
        _assert_socket_write_scope(inert)
