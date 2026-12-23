"""A synthetic SNMPv3 authPriv peer. Its keys, signatures and message codec are independent of the reader."""

import socket
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field
from hashlib import sha1
from hmac import digest
from itertools import count
from threading import Event, Thread

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from hub.tests.sim import snmp
from hub.tests.sim.snmp import OID, Missing, ReplyRows, Walk, integer, object_id, unpack

GET, BULK, RESPONSE, REPORT = 0xA0, 0xA5, 0xA2, 0xA8
SIGNED, PRIVATE, REPORTABLE = 1, 2, 4
STATS = (1, 3, 6, 1, 6, 3, 15, 1, 1)
TIME_WINDOWS, USER_NAMES, ENGINE_IDS, DIGESTS, DECRYPTION = ((*STATS, number, 0) for number in (2, 3, 4, 5, 6))


def stretch(passphrase: str, engine: bytes) -> bytes:
    state, repeated = sha1(), passphrase.encode() * 64
    left = 1_048_576
    while left:
        chunk = repeated[:left]
        state.update(chunk)
        left -= len(chunk)
    return sha1(state.digest() + engine + state.digest()).digest()


@dataclass(frozen=True)
class Account:
    engine: bytes
    name: bytes
    authentication: str
    privacy: str
    auth_key: bytes = field(init=False)
    priv_key: bytes = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "auth_key", stretch(self.authentication, self.engine))
        object.__setattr__(self, "priv_key", stretch(self.privacy, self.engine)[:16])

    def crypt(self, boots: int, seconds: int, salt: bytes, data: bytes, *, decrypt: bool = False) -> bytes:
        vector = boots.to_bytes(4, "big") + seconds.to_bytes(4, "big") + salt
        cipher = Cipher(algorithms.AES128(self.priv_key), CFB(vector))
        context = cipher.decryptor() if decrypt else cipher.encryptor()
        return context.update(data) + context.finalize()


@dataclass(frozen=True)
class Request:
    message_id: int
    flags: int
    boots: int
    seconds: int
    salt: bytes
    tag: int
    identity: int
    names: tuple[OID, ...]
    repetitions: int


class Refused(Exception):
    def __init__(self, counter: OID, message_id: int) -> None:
        super().__init__(counter)
        self.counter = counter
        self.message_id = message_id


def number(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True)


def open_request(account: Account, packet: bytes) -> Request:
    _, message, rest = unpack(packet)
    assert not rest
    _, version, message = unpack(message)
    assert version == b"\x03"
    _, header, message = unpack(message)
    _, message_id, header = unpack(header)
    _, _, header = unpack(header)
    _, flags, header = unpack(header)
    _, model, _ = unpack(header)
    assert model == b"\x03" and flags[0] & (SIGNED | PRIVATE) == SIGNED | PRIVATE, "request below authPriv"
    _, security, body = unpack(message)
    _, security, _ = unpack(security)
    _, engine, security = unpack(security)
    _, boots, security = unpack(security)
    _, seconds, security = unpack(security)
    _, name, security = unpack(security)
    _, mac, security = unpack(security)
    _, salt, _ = unpack(security)
    identity = number(message_id)
    if engine != account.engine:
        raise Refused(ENGINE_IDS, identity)
    if name != account.name:
        raise Refused(USER_NAMES, identity)
    assert len(mac) == 12 and len(salt) == 8
    start = packet.index(b"\x04\x0c" + mac) + 2
    unsigned = packet[:start] + bytes(12) + packet[start + 12:]
    if digest(account.auth_key, unsigned, "sha1")[:12] != mac:
        raise Refused(DIGESTS, identity)
    _, sealed, rest = unpack(body)
    assert not rest
    plain = account.crypt(number(boots), number(seconds), salt, sealed, decrypt=True)
    context_fields = snmp.field(4, account.engine) + snmp.field(4, b"")
    if plain[:1] != b"\x30" or context_fields not in plain[:len(context_fields) + 5]:
        raise Refused(DECRYPTION, identity)
    _, scoped, rest = unpack(plain)
    assert not rest
    assert scoped.startswith(context_fields)
    pdu = scoped[len(context_fields):]
    inner = snmp.parse(snmp.field(0x30, integer(1) + snmp.field(4, b"") + pdu), ("synthetic", 0))
    return Request(identity, flags[0], number(boots), number(seconds), salt,
                   inner.tag, inner.identity, inner.names, inner.repetitions)


def response_pdu(request_id: int, rows: ReplyRows, *, status: int = 0) -> bytes:
    _, message, _ = unpack(snmp.response(request_id, b"", rows, status=status))
    _, _, message = unpack(message)
    _, _, pdu = unpack(message)
    return pdu


def report_pdu(request_id: int, counters: Iterable[OID], *, value: bytes = b"\x01") -> bytes:
    rows = b"".join(
        snmp.field(0x30, object_id(name) + snmp.field(0x41, value)) for name in counters
    )
    return snmp.field(REPORT, integer(request_id) + integer(0) + integer(0) + snmp.field(0x30, rows))


_salts = count(1)


def reply(
    account: Account, message_id: int, pdu: bytes, *, level: int = SIGNED | PRIVATE,
    boots: int = 3, seconds: int = 50, context: bytes = b"",
) -> bytes:
    salt = next(_salts).to_bytes(8, "big") if level & PRIVATE else b""
    body = snmp.field(0x30, snmp.field(4, account.engine) + snmp.field(4, context) + pdu)
    if level & PRIVATE:
        body = snmp.field(4, account.crypt(boots, seconds, salt, body))
    header = snmp.field(0x30, integer(message_id) + integer(65507) + snmp.field(4, bytes([level])) + integer(3))

    def message(mac: bytes) -> bytes:
        security = snmp.field(0x30, (
            snmp.field(4, account.engine) + integer(boots) + integer(seconds)
            + snmp.field(4, account.name) + snmp.field(4, mac) + snmp.field(4, salt)
        ))
        return snmp.field(0x30, integer(3) + header + snmp.field(4, security) + body)

    if not level & SIGNED:
        return message(b"")
    return message(digest(account.auth_key, message(bytes(12)), "sha1")[:12])


class Agent:
    """Answers a walk like an RFC 3414 agent and records each request that it accepted or refused."""

    def __init__(self, account: Account, walk: Walk, *, boots: int = 3, seconds: int = 1000) -> None:
        self.account = account
        self.walk = walk
        self.names = sorted(walk)
        self.boots = boots
        self.seconds = seconds
        self.requests: list[Request] = []
        self.reports: list[OID] = []

    def answer(self, packet: bytes) -> list[bytes]:
        try:
            request = open_request(self.account, packet)
        except Refused as refusal:
            return [self.report(refusal.message_id, refusal.counter, 0)]
        self.requests.append(request)
        if request.boots != self.boots or abs(request.seconds - self.seconds) > 150:
            return [self.report(request.message_id, TIME_WINDOWS, SIGNED)]
        pdu = response_pdu(request.identity, self.rows(request))
        return [reply(self.account, request.message_id, pdu, boots=self.boots, seconds=self.seconds)]

    def report(self, message_id: int, counter: OID, level: int) -> bytes:
        self.reports.append(counter)
        return reply(self.account, message_id, report_pdu(0, (counter,)), level=level,
                     boots=self.boots, seconds=self.seconds)

    def rows(self, request: Request) -> ReplyRows:
        if request.tag == GET:
            return [(name, self.walk.get(name, Missing.INSTANCE)) for name in request.names]
        assert request.tag == BULK
        start, = request.names
        offset = bisect_right(self.names, start)
        rows: ReplyRows = [(name, self.walk[name]) for name in self.names[offset:offset + request.repetitions]]
        if len(rows) < request.repetitions:
            rows.append((rows[-1][0] if rows else start, None))
        return rows


class Server:
    """Serves one agent on a loopback UDP port and counts every datagram that reaches it."""

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self.received = 0
        self._stop = Event()
        self._error: BaseException | None = None
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.settimeout(0.1)
        self.port = int(self._socket.getsockname()[1])
        self._thread = Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    packet, peer = self._socket.recvfrom(65_535)
                except TimeoutError:
                    continue
                self.received += 1
                for datagram in self.agent.answer(packet):
                    self._socket.sendto(datagram, peer)
        except BaseException as error:
            self._error = error

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)
        self._socket.close()
        assert not self._thread.is_alive()
        if self._error:
            raise self._error
