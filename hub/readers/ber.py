"""Bounded BER primitives for the SNMP v2c reader."""

from typing import TypeAlias

OID: TypeAlias = tuple[int, ...]
GET = 0xA0
BULK = 0xA5
RESPONSE = 0xA2
READ_PDUS = frozenset((GET, BULK))
SEQUENCE = 0x30
INTEGER = 0x02
OCTETS = 0x04
NULL = 0x05
OBJECT_ID = 0x06


class DecodeError(ValueError):
    pass


def tlv(tag: int, body: bytes) -> bytes:
    if 0xA0 <= tag <= 0xBF and tag not in READ_PDUS:
        raise ValueError("Only SNMP read requests may be encoded")
    length = len(body)
    if length < 128:
        encoded = bytes((length,))
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8)
        encoded = bytes((128 | len(raw),)) + raw
    return bytes((tag,)) + encoded + body


def integer(value: int) -> bytes:
    raw = value.to_bytes(4, signed=True)
    while len(raw) > 1 and int.from_bytes(raw[1:], signed=True) == value:
        raw = raw[1:]
    return tlv(INTEGER, raw)


def oid(value: OID) -> bytes:
    body = bytearray()
    for arc in (40 * value[0] + value[1], *value[2:]):
        digits = [arc & 127]
        while arc >= 128:
            arc >>= 7
            digits.append(128 | (arc & 127))
        body.extend(reversed(digits))
    return tlv(OBJECT_ID, bytes(body))


class Cursor:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def __bool__(self) -> bool:
        return self.offset < len(self.data)

    def field(self, expected: int | None = None) -> tuple[int, bytes]:
        start = self.offset
        if len(self.data) - start < 2:
            raise DecodeError("Missing BER header")
        tag, length = self.data[start:start + 2]
        start += 2
        if tag & 31 == 31 or (expected is not None and tag != expected):
            raise DecodeError("Unexpected BER tag")
        if length >= 128:
            octets = length & 127
            if not 1 <= octets <= 2 or start + octets > len(self.data):
                raise DecodeError("Invalid BER length")
            length = int.from_bytes(self.data[start:start + octets])
            start += octets
        end = start + length
        if end > len(self.data):
            raise DecodeError("Truncated BER value")
        self.offset = end
        return tag, self.data[start:end]

    def read(self, tag: int) -> bytes:
        return self.field(tag)[1]

    def nested(self, tag: int) -> "Cursor":
        return Cursor(self.read(tag))

    def integer(self) -> int:
        return signed_integer(self.read(INTEGER))

    def finish(self) -> None:
        if self:
            raise DecodeError("Unexpected BER data")


def signed_integer(raw: bytes) -> int:
    if not 1 <= len(raw) <= 4:
        raise DecodeError("Invalid SNMP integer")
    return int.from_bytes(raw, signed=True)


def decode_oid(raw: bytes) -> OID:
    arcs: list[int] = []
    arc = 0
    octets = 0
    for byte in raw:
        arc = (arc << 7) | (byte & 127)
        octets += 1
        if octets > 5 or arc > (2**32 - 1 + (80 if not arcs else 0)):
            raise DecodeError("SNMP OID arc too large")
        if not byte & 128:
            arcs.append(arc)
            if len(arcs) >= 128:
                raise DecodeError("SNMP OID too long")
            arc = octets = 0
    if not arcs or octets:
        raise DecodeError("Incomplete SNMP OID")
    first = min(arcs[0] // 40, 2)
    return first, arcs[0] - 40 * first, *arcs[1:]
