"""SNMPv3 authPriv reads (HMAC-SHA-1-96, AES-128-CFB) for a commissioned engine. RFC 3414 and RFC 3826."""

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from hashlib import sha1
from hmac import compare_digest, digest
from secrets import randbelow, randbits
from time import monotonic

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from hub.readers import ber, snmp
from hub.readers.ber import OID, Cursor, DecodeError
from hub.readers.device import ReaderFailure, Target

WINDOW_SECONDS = 150
MAX_BOOTS = MAX_SECONDS = 2**31 - 1
REPORT = 0xA8
USM_STATS = (1, 3, 6, 1, 6, 3, 15, 1, 1)
NOT_IN_TIME_WINDOW = (*USM_STATS, 2, 0)
COUNTER32 = 0x41
AUTH, PRIV, REPORTABLE = 1, 2, 4


@dataclass(frozen=True)
class User:
    engine_id: bytes = field(repr=False)
    name: bytes = field(repr=False)
    auth: bytes = field(repr=False)
    priv: bytes = field(repr=False)


@dataclass
class EngineTime:
    boots: int
    latest: int
    received: float

    def now(self, clock: float) -> int:
        return min(self.latest + int(clock - self.received), MAX_SECONDS)


ENGINES: dict[bytes, EngineTime] = {}
_salt = randbits(64)


def next_salt() -> bytes:
    global _salt
    _salt = (_salt + 1) % 2**64
    return _salt.to_bytes(8)


def localize(passphrase: bytes, engine_id: bytes) -> bytes:
    key = sha1((passphrase * (2**20 // len(passphrase) + 1))[:2**20]).digest()
    return sha1(key + engine_id + key).digest()


def accept_time(engine_id: bytes, boots: int, seconds: int, clock: float) -> None:
    """Record the time of a signed reply already matched to a request, or refuse one that went backwards."""
    known = ENGINES.get(engine_id)
    if not 0 <= boots < MAX_BOOTS or seconds < 0:
        raise ReaderFailure("engine_time")
    if known is None or (boots, seconds) > (known.boots, known.latest):
        ENGINES[engine_id] = EngineTime(boots, seconds, clock)
    elif boots < known.boots or known.now(clock) - seconds > WINDOW_SECONDS:
        raise ReaderFailure("engine_time")


def _cipher(user: User, boots: int, seconds: int, salt: bytes) -> Cipher[CFB]:
    return Cipher(algorithms.AES128(user.priv), CFB(boots.to_bytes(4) + seconds.to_bytes(4) + salt))


def seal(user: User, message_id: int, pdu: bytes, boots: int, seconds: int) -> bytes:
    salt = next_salt()
    scoped = ber.tlv(ber.SEQUENCE, ber.tlv(ber.OCTETS, user.engine_id) + ber.tlv(ber.OCTETS, b"") + pdu)
    encryptor = _cipher(user, boots, seconds, salt).encryptor()
    body = ber.tlv(ber.OCTETS, encryptor.update(scoped) + encryptor.finalize())
    header = ber.tlv(ber.SEQUENCE, (
        ber.integer(message_id) + ber.integer(snmp.DATAGRAM_LIMIT)
        + ber.tlv(ber.OCTETS, bytes((AUTH | PRIV | REPORTABLE,))) + ber.integer(3)
    ))

    def message(mac: bytes) -> bytes:
        security = ber.tlv(ber.SEQUENCE, (
            ber.tlv(ber.OCTETS, user.engine_id) + ber.integer(boots) + ber.integer(seconds)
            + ber.tlv(ber.OCTETS, user.name) + ber.tlv(ber.OCTETS, mac) + ber.tlv(ber.OCTETS, salt)
        ))
        return ber.tlv(ber.SEQUENCE, ber.integer(3) + header + ber.tlv(ber.OCTETS, security) + body)

    return message(digest(user.auth, message(bytes(12)), "sha1")[:12])


@dataclass(frozen=True)
class Signed:
    """A reply whose signature verified. Its time is not trusted until its content is matched too."""

    boots: int
    seconds: int
    private: bool
    tag: int
    pdu: bytes = field(repr=False)


def open_reply(user: User, packet: bytes, sent: set[int]) -> Signed:
    """Raise DecodeError for anything to discard. This changes no state."""
    outer = Cursor(packet)
    message = outer.nested(ber.SEQUENCE)
    outer.finish()
    if message.integer() != 3:
        raise DecodeError("Unexpected SNMP version")
    header = message.nested(ber.SEQUENCE)
    message_id, _, flags, model = header.integer(), header.integer(), header.read(ber.OCTETS), header.integer()
    header.finish()
    raw = Cursor(message.read(ber.OCTETS))
    security = raw.nested(ber.SEQUENCE)
    raw.finish()
    body_tag, body = message.field()
    message.finish()
    engine_id, boots, seconds = security.read(ber.OCTETS), security.integer(), security.integer()
    name, mac, salt = security.read(ber.OCTETS), security.read(ber.OCTETS), security.read(ber.OCTETS)
    security.finish()
    if message_id not in sent or model != 3 or len(flags) != 1 or not flags[0] & AUTH:
        raise DecodeError("Unmatched or unsigned SNMP message")
    if engine_id != user.engine_id or name != user.name or len(mac) != 12 or packet.count(mac) != 1:
        raise DecodeError("Unmatched SNMP engine or user")
    if not compare_digest(digest(user.auth, packet.replace(mac, bytes(12)), "sha1")[:12], mac):
        raise DecodeError("Invalid SNMP signature")
    private = bool(flags[0] & PRIV)
    if body_tag != (ber.OCTETS if private else ber.SEQUENCE) or boots < 0 or seconds < 0:
        raise DecodeError("Unexpected SNMP body")
    if private:
        if len(salt) != 8:
            raise DecodeError("Invalid SNMP salt")
        decryptor = _cipher(user, boots, seconds, salt).decryptor()
        plain = Cursor(decryptor.update(body) + decryptor.finalize())
        body = plain.read(ber.SEQUENCE)
        plain.finish()
    scoped = Cursor(body)
    if scoped.read(ber.OCTETS) != engine_id or scoped.read(ber.OCTETS):
        raise DecodeError("Unexpected SNMP context")
    tag, pdu = scoped.field()
    scoped.finish()
    if tag != (ber.RESPONSE if private else REPORT):
        raise DecodeError("Unexpected SNMP message type")
    return Signed(boots, seconds, private, tag, pdu)


def is_time_report(reply: Signed, request_id: int) -> bool:
    """An agent that has not decrypted the request reports request ID 0 (RFC 3412 section 7.1)."""
    if reply.private:
        return False
    try:
        got, status, rows = snmp.decode_pdu(Cursor(reply.pdu))
    except ReaderFailure:
        return False
    return got in (0, request_id) and not status and len(rows) == 1 and is_time_counter(rows[0])


def is_time_counter(row: snmp.Binding) -> bool:
    return (
        row.oid == NOT_IN_TIME_WINDOW and row.tag == COUNTER32
        and 1 <= len(row.value) <= 5 and 0 <= int.from_bytes(row.value, signed=True) < 2**32
    )


class Client(snmp.Client):
    """The v2c client's GET, walk, limits and row checks over sealed messages."""

    def __init__(self, peer: socket.socket, user: User) -> None:
        super().__init__(peer, b"")
        self._user = user

    def _send_pdu(self, pdu: bytes, message_id: int) -> None:
        if pdu[0] not in ber.READ_PDUS:
            raise ValueError("Only SNMP read requests may be sent")
        known = ENGINES.get(self._user.engine_id)
        boots, seconds = (known.boots, known.now(monotonic())) if known else (0, 0)
        self._transmit(seal(self._user, message_id, pdu, boots, seconds))

    async def _exchange(self, tag: int, names: tuple[OID, ...]) -> tuple[snmp.Binding, ...]:
        request_id = randbelow(2**31)
        pdu = snmp.request_pdu(tag, request_id, names)
        sent: set[int] = set()
        discarded = waits = 0
        timed = False
        while waits < 2:
            while (message_id := randbelow(2**31)) in sent:
                pass
            sent.add(message_id)
            self._send_pdu(pdu, message_id)
            waits += 1
            try:
                async with asyncio.timeout(snmp.WAIT_SECONDS):
                    while True:
                        try:
                            reply = await self._receive(sent)
                            if not timed and is_time_report(reply, request_id):
                                self._accept_time(reply)
                                timed = True
                                waits -= 1
                                break
                            if not reply.private or Cursor(reply.pdu).integer() != request_id:
                                raise DecodeError("Unmatched SNMP reply")
                        except DecodeError:
                            discarded += 1
                            if discarded >= snmp.DISCARD_LIMIT:
                                raise
                            continue
                        _, status, rows = snmp.decode_pdu(Cursor(reply.pdu))
                        self._accept_time(reply)
                        if status:
                            raise ReaderFailure("refused")
                        return rows
            except TimeoutError:
                continue
        raise ReaderFailure("timeout")

    def _accept_time(self, reply: Signed) -> None:
        accept_time(self._user.engine_id, reply.boots, reply.seconds, monotonic())

    async def _receive(self, sent: set[int]) -> Signed:
        packet = await asyncio.get_running_loop().sock_recv(self._peer, snmp.DATAGRAM_LIMIT + 1)
        if len(packet) > snmp.DATAGRAM_LIMIT:
            raise DecodeError("Oversized SNMP datagram")
        return open_reply(self._user, packet, sent)


@asynccontextmanager
async def connect(target: Target, user: User) -> AsyncIterator[Client]:
    async with snmp.open_socket(target) as peer:
        yield Client(peer, user)
