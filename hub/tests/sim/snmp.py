"""A standard-library SNMP test agent. Its wire codec is independent of the reader."""

import argparse
import json
import socket
from bisect import bisect_right
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from threading import Condition, Event, Thread
from typing import TypeAlias


@dataclass(frozen=True)
class Gauge:
    value: int


class Missing(Enum):
    INSTANCE = 0x81


OID: TypeAlias = tuple[int, ...]
Value: TypeAlias = str | int | bytes | Gauge
Walk: TypeAlias = dict[OID, Value]
ReplyRows: TypeAlias = list[tuple[OID, Value | Missing | None]]
Peer: TypeAlias = tuple[str, int] | tuple[str, int, int, int]
COMMUNITY = "SYNTH-RO-COMMUNITY-42"
FIXTURES = Path("fixtures/snmp")


def load_walk(path: Path) -> Walk:
    result: Walk = {}
    for line in path.read_text().splitlines():
        oid, value = line.split(" = ", 1)
        kind, raw = value.split(": ", 1)
        match kind:
            case "INTEGER":
                item: Value = int(raw)
            case "GAUGE":
                item = Gauge(int(raw))
            case "OCTET":
                item = bytes.fromhex(raw)
            case "STRING":
                item = str(json.loads(raw))
            case _:
                raise ValueError(f"Unknown walk type {kind}")
        result[tuple(map(int, oid.lstrip(".").split(".")))] = item
    return result


def field(tag: int, value: bytes) -> bytes:
    size = len(value)
    if size < 128:
        return bytes([tag, size]) + value
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 128 + len(length)]) + length + value


def integer(value: int) -> bytes:
    bits = value.bit_length() if value >= 0 else (~value).bit_length()
    return field(2, value.to_bytes((bits + 8) // 8, "big", signed=True))


def object_id(oid: OID) -> bytes:
    def octets(value: int) -> bytes:
        if value < 128:
            return bytes([value])
        return octets(value >> 7)[:-1] + bytes([((value >> 7) & 127) | 128, value & 127])

    return field(6, b"".join(octets(arc) for arc in (oid[0] * 40 + oid[1], *oid[2:])))


def unpack(record: bytes) -> tuple[int, bytes, bytes]:
    tag, size = record[:2]
    start = 2
    if size & 128:
        start += size & 127
        size = int.from_bytes(record[2:start], "big")
    if start + size > len(record):
        raise ValueError("Short simulator request")
    return tag, record[start:start + size], record[start + size:]


def read_oid(raw: bytes) -> OID:
    result, part = [], 0
    for octet in raw:
        part = part * 128 + octet % 128
        if octet < 128:
            result.append(part)
            part = 0
    join, *tail = result
    root = min(join // 40, 2)
    return root, join - root * 40, *tail


@dataclass(frozen=True)
class Request:
    tag: int
    community: bytes
    identity: int
    names: tuple[OID, ...]
    repetitions: int
    peer: Peer


def parse(packet: bytes, peer: Peer) -> Request:
    _, message, _ = unpack(packet)
    _, version, message = unpack(message)
    assert int.from_bytes(version, "big") == 1
    _, community, message = unpack(message)
    tag, pdu, _ = unpack(message)
    _, ident, pdu = unpack(pdu)
    _, _, pdu = unpack(pdu)
    _, repetitions, pdu = unpack(pdu)
    _, bindings, _ = unpack(pdu)
    names: list[OID] = []
    while bindings:
        _, binding, bindings = unpack(bindings)
        _, name, _ = unpack(binding)
        names.append(read_oid(name))
    return Request(tag, community, int.from_bytes(ident, signed=True), tuple(names), int.from_bytes(repetitions), peer)


def response(
    request_id: int, community: bytes, rows: ReplyRows, *, status: int = 0,
) -> bytes:
    bindings = []
    for name, value in rows:
        match value:
            case int():
                encoded = integer(value)
            case str():
                encoded = field(4, value.encode("latin-1"))
            case bytes():
                encoded = field(4, value)
            case Gauge(number):
                encoded = field(0x42, number.to_bytes((number.bit_length() + 8) // 8, "big"))
            case Missing.INSTANCE:
                encoded = field(Missing.INSTANCE.value, b"")
            case None:
                encoded = field(0x82, b"")
        bindings.append(field(0x30, object_id(name) + encoded))
    pdu = integer(request_id) + integer(status) + integer(0) + field(0x30, b"".join(bindings))
    return field(0x30, integer(1) + field(4, community) + field(0xA2, pdu))


class Simulator:
    def __init__(
        self, walk: Walk, *, community: str = COMMUNITY, mode: str = "ok",
        reply: Callable[[Request, ReplyRows], ReplyRows | None] | None = None,
    ) -> None:
        self.walk = walk
        self.community = community.encode("ascii")
        self.mode = mode
        self._fixed_names: list[OID] | None = None
        self.reply = reply
        self.requests: list[Request] = []
        self._all_requests: list[Request] = []  # Append-only; tests clear only requests.
        self.changed = Condition()
        self.hold = Event()
        self.stop = Event()
        self.error: BaseException | None = None

    @property
    def all_requests(self) -> tuple[Request, ...]:
        with self.changed:
            return tuple(self._all_requests)

    def use_fixed_walk(self, walk: Walk) -> None:
        """Install a large table whose keys stay fixed during the test."""
        self.walk = walk
        self._fixed_names = sorted(walk)

    def start(self, host: str = "127.0.0.1", port: int = 0) -> "Simulator":
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.socket = socket.socket(family, socket.SOCK_DGRAM)
        self.socket.bind((host, port))
        self.socket.settimeout(0.1)
        self.port = int(self.socket.getsockname()[1])
        self.thread = Thread(target=self.serve, daemon=True)
        self.thread.start()
        return self

    def wait_for(self, count: int) -> None:
        with self.changed:
            assert self.changed.wait_for(lambda: len(self.requests) >= count or self.error is not None, 10)
            if self.error:
                raise self.error

    def close(self) -> None:
        self.stop.set()
        self.thread.join(timeout=10)
        self.socket.close()
        assert not self.thread.is_alive()
        if self.error:
            raise self.error

    def serve(self) -> None:
        pending: list[Request] = []
        try:
            while not self.stop.is_set():
                if not self.hold.is_set():
                    for request in pending:
                        self.answer(request)
                    pending.clear()
                try:
                    data, peer = self.socket.recvfrom(65535)
                except TimeoutError:
                    continue
                request = parse(data, peer)
                with self.changed:
                    self.requests.append(request)
                    self._all_requests.append(request)
                    self.changed.notify_all()
                pending.append(request)
        except BaseException as exc:
            with self.changed:
                self.error = exc
                self.changed.notify_all()

    def answer(self, request: Request) -> None:
        mode, walk = self.mode, self.walk
        if mode == "silent" or request.community != self.community:
            return
        names = sorted(walk) if self._fixed_names is None else self._fixed_names
        rows: ReplyRows = []
        for start in request.names:
            if request.tag == 0xA0:
                rows.append((start, walk.get(start, Missing.INSTANCE)))
                continue
            offset = bisect_right(names, start)
            count = request.repetitions if request.tag == 0xA5 else 1
            for name in names[offset:offset + count]:
                rows.append((name, walk[name]))
            if len(names) - offset < count:
                end = rows[-1][0] if rows else start
                rows.append((end, None))
        if mode == "non-increasing":
            rows = [(request.names[0], 1)]
        if mode == "oversized":
            rows = [(request.names[0], 1)] * 101
        if mode == "wrong-identity":
            rows = [(name, "SYNTH-WRONG" if isinstance(value, str) else value) for name, value in rows]
        if mode == "missing-outlets":
            rows = [(name, value) for name, value in rows if value != "AA2"]
        status = 5 if mode == "error-status" else 0
        if self.reply is not None:
            modified = self.reply(request, rows)
            if modified is None:
                status, rows = 5, []
            else:
                rows = modified
        payload = response(
            request.identity + int(mode == "wrong-request-id"),
            b"wrong-community" if mode == "wrong-community" else request.community,
            rows, status=status,
        )
        if mode == "forged":
            with closing(socket.socket(self.socket.family, socket.SOCK_DGRAM)) as other:
                other.sendto(response(request.identity, request.community, [], status=5), request.peer)
        self.socket.sendto(payload[:-1] if mode == "truncated" else payload, request.peer)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--walk", required=True, type=Path)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", default=1161, type=int)
    args = parser.parse_args()
    server = Simulator(load_walk(args.walk)).start(args.listen, args.port)
    try:
        server.thread.join()
    finally:
        server.close()


if __name__ == "__main__":
    main()
