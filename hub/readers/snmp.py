"""SNMP v2c Get and GetBulk over one connected UDP socket per device read."""

import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from secrets import randbelow

from hub.readers import ber
from hub.readers.ber import OID, Cursor, DecodeError
from hub.readers.device import ReaderFailure, Target, device_text

PORT = 161
DATAGRAM_LIMIT = 65_507
BINDING_LIMIT = 100
REQUEST_LIMIT = 4096
REPETITIONS = 25
WAIT_SECONDS = 2
DISCARD_LIMIT = 16
END_OF_MIB = 0x82


@dataclass(frozen=True)
class Binding:
    oid: OID
    tag: int
    value: bytes = field(repr=False)


@dataclass(frozen=True)
class Response:
    request_id: int
    community: bytes = field(repr=False)
    status: int
    bindings: tuple[Binding, ...]


def device_identifier(row: Binding, community: str | None) -> str | None:
    if row.tag != ber.OCTETS:
        raise ReaderFailure("invalid_reply")
    if any(byte < 0x20 or byte > 0x7E for byte in row.value):
        return None
    # A peer can echo the community inside a device identifier.
    if community is not None and community.encode("ascii") in row.value:
        return None
    return device_text(row.value.decode("ascii"))


def _message(packet: bytes) -> tuple[Cursor, bytes]:
    outer = Cursor(packet)
    message = outer.nested(ber.SEQUENCE)
    outer.finish()
    if message.integer() != 1:
        raise DecodeError("Unexpected SNMP version")
    return message, message.read(ber.OCTETS)


def decode_response(packet: bytes) -> Response:
    message, community = _message(packet)
    pdu = message.nested(ber.RESPONSE)
    message.finish()
    request_id, status, bindings = decode_pdu(pdu)
    return Response(request_id, community, status, bindings)


def decode_pdu(pdu: Cursor) -> tuple[int, int, tuple[Binding, ...]]:
    request_id, status, index = pdu.integer(), pdu.integer(), pdu.integer()
    bindings = pdu.nested(ber.SEQUENCE)
    pdu.finish()
    if not 0 <= status <= 18 or index < 0 or (status == 0 and index != 0):
        raise DecodeError("Invalid SNMP error fields")
    rows: list[Binding] = []
    while bindings:
        if len(rows) == BINDING_LIMIT:
            raise ReaderFailure("too_large")
        row = bindings.nested(ber.SEQUENCE)
        name = ber.decode_oid(row.read(ber.OBJECT_ID))
        tag, value = row.field()
        row.finish()
        if tag not in (ber.INTEGER, ber.OCTETS, ber.NULL, ber.OBJECT_ID, *range(0x40, 0x47), 0x80, 0x81, END_OF_MIB):
            raise DecodeError("Unexpected SNMP value type")
        if tag in (ber.NULL, 0x80, 0x81, END_OF_MIB) and value:
            raise DecodeError("Unexpected SNMP exception content")
        rows.append(Binding(name, tag, value))
    return request_id, status, tuple(rows)


def request_pdu(tag: int, request_id: int, names: tuple[OID, ...]) -> bytes:
    bindings = b"".join(ber.tlv(ber.SEQUENCE, ber.oid(name) + ber.tlv(ber.NULL, b"")) for name in names)
    pdu = (
        ber.integer(request_id) + ber.integer(0) + ber.integer(REPETITIONS if tag == ber.BULK else 0)
        + ber.tlv(ber.SEQUENCE, bindings)
    )
    return ber.tlv(tag, pdu)


def _request(tag: int, request_id: int, community: bytes, names: tuple[OID, ...]) -> bytes:
    body = ber.integer(1) + ber.tlv(ber.OCTETS, community) + request_pdu(tag, request_id, names)
    return ber.tlv(ber.SEQUENCE, body)


class Client:
    def __init__(self, peer: socket.socket, community: bytes) -> None:
        self._peer = peer
        self._community = community
        self._requests = 0

    def _send(self, datagram: bytes) -> None:
        message, _ = _message(datagram)
        tag, _ = message.field()
        message.finish()
        if tag not in ber.READ_PDUS:
            raise ValueError("Only SNMP read requests may be sent")
        self._transmit(datagram)

    def _transmit(self, datagram: bytes) -> None:
        if self._requests >= REQUEST_LIMIT or len(datagram) > DATAGRAM_LIMIT:
            raise ReaderFailure("too_large")
        self._requests += 1
        if self._peer.send(datagram) != len(datagram):
            raise OSError("Incomplete SNMP datagram send")

    async def _exchange(self, tag: int, names: tuple[OID, ...]) -> tuple[Binding, ...]:
        request_id = randbelow(2**31)
        datagram = _request(tag, request_id, self._community, names)
        loop = asyncio.get_running_loop()
        discarded = 0
        for _ in range(2):
            self._send(datagram)
            try:
                async with asyncio.timeout(WAIT_SECONDS):
                    while True:
                        packet = await loop.sock_recv(self._peer, DATAGRAM_LIMIT + 1)
                        if len(packet) > DATAGRAM_LIMIT:
                            raise ReaderFailure("too_large")
                        reply = decode_response(packet)
                        if reply.request_id == request_id and reply.community == self._community:
                            if reply.status:
                                raise ReaderFailure("refused")
                            return reply.bindings
                        discarded += 1
                        if discarded >= DISCARD_LIMIT:
                            raise DecodeError("Too many unmatched SNMP replies")
            except TimeoutError:
                continue
        raise ReaderFailure("timeout")

    async def get(self, names: tuple[OID, ...]) -> tuple[Binding, ...]:
        rows = await self._exchange(ber.GET, names)
        if tuple(row.oid for row in rows) != names:
            raise DecodeError("Unexpected SNMP Get names")
        return rows

    async def walk(self, prefix: OID, limit: int) -> tuple[Binding, ...]:
        cursor = prefix
        rows: list[Binding] = []
        while True:
            batch = await self._exchange(ber.BULK, (cursor,))
            if not batch:
                raise DecodeError("Empty SNMP walk reply")
            for row in batch:
                if row.tag == END_OF_MIB:
                    if row.oid != cursor:
                        raise DecodeError("Unexpected SNMP end of view")
                    return tuple(rows)
                if row.tag in (0x80, 0x81) or row.oid <= cursor:
                    raise DecodeError("Invalid SNMP walk successor")
                if row.oid[:len(prefix)] != prefix:
                    return tuple(rows)
                if len(rows) == limit:
                    raise ReaderFailure("too_large")
                rows.append(row)
                cursor = row.oid


@asynccontextmanager
async def open_socket(target: Target) -> AsyncIterator[socket.socket]:
    address = ipaddress.ip_address(target.host)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_DGRAM) as peer:
        peer.setblocking(False)
        await asyncio.get_running_loop().sock_connect(peer, (str(address), target.port))
        yield peer


@asynccontextmanager
async def connect(target: Target) -> AsyncIterator[Client]:
    if target.community is None:
        raise ReaderFailure("auth_failed")
    async with open_socket(target) as peer:
        yield Client(peer, target.community.encode("ascii"))
