"""Read chassis status over one direct IPMI 2.0 suite-17 User session."""

import asyncio
import re
import secrets
import socket
from contextlib import suppress
from enum import IntEnum
from hmac import compare_digest, digest
from ipaddress import IPv6Address
from struct import pack, unpack_from
from typing import Annotated

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pydantic import Field, StringConstraints

from hub.inventory.write import EditInput
from hub.models import BmcHealth
from hub.readers.device import Found, ReaderFailure
from hub.readers.egress import parse_target
from hub.readers.fixture import BmcSample

PORT = 623
_MAX_DATAGRAM = 512
_MAX_RECEIVED = 64
_RMCP = b"\x06\x00\xff\x07"
_LEGACY = _RMCP + bytes(9)
_SUITE = (
    b"\x00\x00\x00\x08\x03\x00\x00\x00"
    b"\x01\x00\x00\x08\x04\x00\x00\x00"
    b"\x02\x00\x00\x08\x01\x00\x00\x00"
)
_USER = 0x02
_ROLE = 0x12
_APP = 0x06
_CHASSIS = 0x00
_CONSOLE = _BMC = 0x20
_IDENTITY = re.compile(r"ipmi:([0-9a-f]{32})")
_PLACEHOLDERS = {bytes(16), b"\xff" * 16}


class IpmiCredential(EditInput):
    username: Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,16}$")] = Field(repr=False)
    password: Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,20}$")] = Field(repr=False)


class _Phase(IntEnum):
    CAPABILITIES = 0
    OPEN = 1
    RAKP1 = 2
    RAKP3 = 3
    PRIVILEGE = 4
    CHASSIS = 5
    CLOSE = 6


_HANDSHAKES = {_Phase.OPEN: 0x10, _Phase.RAKP1: 0x12, _Phase.RAKP3: 0x14}
_COMMANDS = {
    _Phase.CAPABILITIES: (_APP, 0x38),
    _Phase.PRIVILEGE: (_APP, 0x3B),
    _Phase.CHASSIS: (_CHASSIS, 0x01),
    _Phase.CLOSE: (_APP, 0x3C),
}


def is_identity(value: str) -> bool:
    match = _IDENTITY.fullmatch(value)
    return match is not None and bytes.fromhex(match[1]) not in _PLACEHOLDERS


def _checksum(data: bytes) -> int:
    return -sum(data) & 0xFF


def _mac(key: bytes, data: bytes) -> bytes:
    return digest(key, data, "sha256")


def _request(netfn: int, command: int, sequence: int, data: bytes) -> bytes:
    head = bytes((_BMC, netfn << 2))
    body = bytes((_CONSOLE, sequence << 2, command)) + data
    return head + bytes((_checksum(head),)) + body + bytes((_checksum(body),))


def _reply(payload: bytes, netfn: int, command: int, sequence: int) -> bytes:
    if (
        len(payload) < 8
        or payload[:2] != bytes((_CONSOLE, (netfn | 1) << 2))
        or payload[3:6] != bytes((_BMC, sequence << 2, command))
        or _checksum(payload[:3]) or _checksum(payload[3:])
    ):
        raise ReaderFailure("invalid_reply")
    if payload[6] != 0:
        raise ReaderFailure("refused")
    return payload[7:-1]


def _plus(kind: int, session: bytes, sequence: int, data: bytes) -> bytes:
    return _RMCP + bytes((6, kind)) + session + pack("<IH", sequence, len(data)) + data


def _plus_end(packet: bytes, kind: int, session: bytes) -> tuple[int, int]:
    if (
        not 16 <= len(packet) <= _MAX_DATAGRAM
        or packet[:6] != _RMCP + bytes((6, kind))
        or packet[6:10] != session
    ):
        raise ReaderFailure("invalid_reply")
    sequence, size = unpack_from("<IH", packet, 10)
    return sequence, 16 + size


def _seal(payload: bytes, session: bytes, sequence: int, k1: bytes, k2: bytes) -> bytes:
    iv = secrets.token_bytes(16)
    padding = (-len(payload) - 1) % 16
    padded = payload + bytes(range(1, padding + 1)) + bytes((padding,))
    cipher = Cipher(algorithms.AES128(k2), modes.CBC(iv)).encryptor()
    packet = _plus(0xC0, session, sequence, iv + cipher.update(padded) + cipher.finalize())
    padding = (-(len(packet) - len(_RMCP)) - 2) % 4
    packet += b"\xff" * padding + bytes((padding, 7))
    return packet + _mac(k1, packet[len(_RMCP):])[:16]


def _unseal(packet: bytes, session: bytes, k1: bytes, k2: bytes) -> tuple[int, bytes]:
    sequence, end = _plus_end(packet, 0xC0, session)
    padding = (-(end - len(_RMCP)) - 2) % 4
    if (
        not sequence or end < 48 or end % 16 or len(packet) != end + padding + 18
        or packet[end:-16] != b"\xff" * padding + bytes((padding, 7))
    ):
        raise ReaderFailure("invalid_reply")
    if not compare_digest(_mac(k1, packet[len(_RMCP):-16])[:16], packet[-16:]):
        raise ReaderFailure("auth_failed")
    cipher = Cipher(algorithms.AES128(k2), modes.CBC(packet[16:32])).decryptor()
    plaintext = cipher.update(packet[32:end]) + cipher.finalize()
    padding = plaintext[-1]
    if padding > 15 or plaintext[-padding - 1:-1] != bytes(range(1, padding + 1)):
        raise ReaderFailure("invalid_reply")
    return sequence, plaintext[:-padding - 1]


def _sample(data: bytes) -> BmcSample:
    if len(data) not in (3, 4):
        raise ReaderFailure("invalid_reply")
    flags, _, chassis = data[:3]
    health: BmcHealth = "ok"
    if flags & 0x1A:
        health = "critical"
    elif chassis & 0x0C:
        health = "warning"
    return BmcSample(kind="bmc", power="on" if flags & 1 else "off", health=health)


class _Session:
    def __init__(self, sock: socket.socket, credential: IpmiCredential, deadline: float) -> None:
        self.sock = sock
        self.loop = asyncio.get_running_loop()
        self.deadline = deadline
        username = credential.username.encode("ascii")
        self.user = bytes((len(username),)) + username
        self.key = credential.password.encode("ascii")
        self.console = pack("<I", secrets.randbelow(0xFFFFFFFF) + 1)
        self.managed = bytes(4)
        self.nonce = secrets.token_bytes(16)
        self.tag = secrets.randbelow(256)
        self.proof = b""
        self.k1 = self.k2 = b""
        self.phase = _Phase.CAPABILITIES
        self.sent: set[_Phase] = set()
        self.received = 0
        self.inbound_sequence = 0
        self.authenticated = self.user_verified = False

    def _message_tag(self, phase: _Phase) -> int:
        return (self.tag + phase) & 0xFF

    def _handshake_request(self, phase: _Phase) -> bytes:
        tag = self._message_tag(phase)
        if phase == _Phase.OPEN:
            return bytes((tag, _USER, 0, 0)) + self.console + _SUITE
        head = bytes((tag, 0, 0, 0)) + self.managed
        if phase == _Phase.RAKP1:
            return head + self.nonce + bytes((_ROLE, 0, 0)) + self.user
        return head + self.proof

    def _command_request(self, phase: _Phase) -> bytes:
        netfn, command = _COMMANDS[phase]
        if phase == _Phase.CAPABILITIES:
            data = bytes((0x8E, _USER))
        elif phase == _Phase.PRIVILEGE:
            data = bytes((_USER,))
        elif phase == _Phase.CLOSE:
            data = self.managed
        else:
            data = b""
        return _request(netfn, command, phase.value, data)

    async def _send(self, phase: _Phase, payload: bytes) -> None:
        """The one socket write validates the exact bytes it frames."""
        if type(payload) is not bytes or phase is not self.phase or phase in self.sent:
            raise ReaderFailure("refused")
        if self.loop.time() >= self.deadline:
            raise TimeoutError
        if phase in _HANDSHAKES:
            if (
                payload != self._handshake_request(phase)
                or (phase != _Phase.OPEN and self.managed == bytes(4))
                or (phase == _Phase.RAKP3 and len(self.proof) != 32)
            ):
                raise ReaderFailure("refused")
            packet = _plus(_HANDSHAKES[phase], bytes(4), 0, payload)
        else:
            if payload != self._command_request(phase):
                raise ReaderFailure("refused")
            if phase == _Phase.CAPABILITIES:
                packet = _LEGACY + bytes((len(payload),)) + payload
            else:
                if (
                    not self.authenticated or self.managed == bytes(4)
                    or (phase == _Phase.CHASSIS and not self.user_verified)
                ):
                    raise ReaderFailure("refused")
                sequence = 1 + len(self.sent.intersection((_Phase.PRIVILEGE, _Phase.CHASSIS)))
                packet = _seal(payload, self.managed, sequence, self.k1, self.k2)
        self.sent.add(phase)
        await self.loop.sock_sendall(self.sock, packet)

    async def _receive(self) -> bytes:
        if self.received >= _MAX_RECEIVED:
            raise ReaderFailure("too_large")
        packet = await self.loop.sock_recv(self.sock, _MAX_DATAGRAM + 1)
        self.received += 1
        if len(packet) > _MAX_DATAGRAM:
            raise ReaderFailure("too_large")
        return packet

    async def _command(self, phase: _Phase) -> bytes:
        await self._send(phase, self._command_request(phase))
        packet = await self._receive()
        if phase == _Phase.CAPABILITIES:
            if len(packet) < 14 or packet[:13] != _LEGACY or packet[13] != len(packet) - 14:
                raise ReaderFailure("invalid_reply")
            payload = packet[14:]
        else:
            sequence, payload = _unseal(packet, self.console, self.k1, self.k2)
            if self.inbound_sequence and sequence != self.inbound_sequence + 1:
                raise ReaderFailure("invalid_reply")
            self.inbound_sequence = sequence
        return _reply(payload, *_COMMANDS[phase], phase.value)

    async def _handshake(self, phase: _Phase, size: int) -> bytes:
        await self._send(phase, self._handshake_request(phase))
        packet = await self._receive()
        sequence, end = _plus_end(packet, _HANDSHAKES[phase] + 1, bytes(4))
        data = packet[16:]
        if (
            sequence != 0 or end != len(packet) or len(data) < 8
            or data[0] != self._message_tag(phase) or data[3] or data[4:8] != self.console
            or (phase != _Phase.OPEN and data[2]) or (phase == _Phase.OPEN and data[2] & 0xF0)
        ):
            raise ReaderFailure("invalid_reply")
        if data[1]:
            if len(data) != 8:
                raise ReaderFailure("invalid_reply")
            if phase == _Phase.OPEN and data[1] in (0x04, 0x05, 0x06, 0x07, 0x10, 0x11):
                raise ReaderFailure("unsupported")
            if phase != _Phase.OPEN and data[1] in (0x0D, 0x0F):
                raise ReaderFailure("auth_failed")
            raise ReaderFailure("refused")
        if len(data) != size:
            raise ReaderFailure("invalid_reply")
        return data

    async def _authenticate(self, required: str | None) -> str:
        capabilities = await self._command(_Phase.CAPABILITIES)
        if len(capabilities) != 8:
            raise ReaderFailure("invalid_reply")
        if not (capabilities[1] & 0x80 and capabilities[3] & 0x02) or capabilities[2] & 0x20:
            raise ReaderFailure("unsupported")

        self.phase = _Phase.OPEN
        opened = await self._handshake(_Phase.OPEN, 36)
        if opened[2] != _USER:
            raise ReaderFailure("refused")
        self.managed = opened[8:12]
        if self.managed == bytes(4):
            raise ReaderFailure("invalid_reply")
        for offset in (12, 20, 28):
            expected = _SUITE[offset - 12:offset - 4]
            record = opened[offset:offset + 8]
            if record[:4] != expected[:4] or record[4] & 0xC0 or record[5:] != bytes(3):
                raise ReaderFailure("invalid_reply")
        if opened[12:] != _SUITE:
            raise ReaderFailure("unsupported")

        self.phase = _Phase.RAKP1
        challenge = await self._handshake(_Phase.RAKP1, 72)
        managed_nonce, guid = challenge[8:24], challenge[24:40]
        role_and_user = bytes((_ROLE,)) + self.user
        transcript = self.console + self.managed + self.nonce + managed_nonce + guid + role_and_user
        if not compare_digest(_mac(self.key, transcript), challenge[40:]):
            raise ReaderFailure("auth_failed")
        identity = "ipmi:" + guid.hex()
        if guid in _PLACEHOLDERS or (required is not None and identity != required):
            raise ReaderFailure("invalid_reply" if required is None else "identity_mismatch")

        self.proof = _mac(self.key, managed_nonce + self.console + role_and_user)
        sik = _mac(self.key, self.nonce + managed_nonce + role_and_user)
        self.phase = _Phase.RAKP3
        confirmation = await self._handshake(_Phase.RAKP3, 24)
        if not compare_digest(_mac(sik, self.nonce + self.managed + guid)[:16], confirmation[8:]):
            raise ReaderFailure("auth_failed")
        self.k1 = _mac(sik, b"\x01" * 20)
        self.k2 = _mac(sik, b"\x02" * 20)[:16]
        self.authenticated = True
        return identity

    async def read(self, required: str | None, *, identity_only: bool) -> Found:
        try:
            identity = await self._authenticate(required)
            self.phase = _Phase.PRIVILEGE
            privilege = await self._command(_Phase.PRIVILEGE)
            if len(privilege) != 1:
                raise ReaderFailure("invalid_reply")
            if privilege != bytes((_USER,)):
                raise ReaderFailure("refused")
            self.user_verified = True
            sample = None
            if not identity_only:
                self.phase = _Phase.CHASSIS
                sample = _sample(await self._command(_Phase.CHASSIS))
            return Found((identity,), "IPMI 2.0", sample)
        finally:
            task = asyncio.current_task()
            if self.authenticated and self.loop.time() < self.deadline and not (task and task.cancelling()):
                self.phase = _Phase.CLOSE
                with suppress(OSError, TimeoutError):
                    await self._send(_Phase.CLOSE, self._command_request(_Phase.CLOSE))


async def read(
    host: str, port: int, credential: IpmiCredential, required: str | None, *,
    deadline: float, identity_only: bool = False,
) -> Found:
    if required is not None and not is_identity(required):
        raise ReaderFailure("identity_mismatch")
    address = parse_target(host)
    family = socket.AF_INET6 if isinstance(address, IPv6Address) else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, (str(address), port))
        return await _Session(sock, credential, deadline).read(required, identity_only=identity_only)
