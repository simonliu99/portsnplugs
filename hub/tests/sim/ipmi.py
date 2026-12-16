"""Scripted loopback BMC for wire refusal and scheduler cases."""

import hmac
import secrets
import socket
from dataclasses import dataclass, field
from select import select
from struct import pack, unpack_from
from threading import Condition, Thread

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PAIR = {"username": "fixture-ipmi-ro", "password": "fixture-ipmi-secret"}
GUID = bytes.fromhex("2827aa4d05624773b21faa66000417ed")
IDENTITY = "ipmi:" + GUID.hex()
OTHER_GUID = bytes.fromhex("cb6b005ecfd54fcc95a636ccb088770a")
_SUITE = bytes.fromhex("0000000803000000 0100000804000000 0200000801000000")
_RMCP = bytes.fromhex("0600ff07")


def _sign(key: bytes, message: bytes) -> bytes:
    return hmac.digest(key, message, "sha256")


def _packet(kind: int, payload: bytes, session: bytes = bytes(4), number: int = 0) -> bytes:
    return pack("<4sBB4sIH", _RMCP, 6, kind, session, number, len(payload)) + payload


def _checksummed(payload: bytes) -> bytes:
    return payload + bytes((-sum(payload) % 256,))


def _answer(request: bytes, data: bytes, completion: int = 0, *, command_override: int | None = None) -> bytes:
    address, netfn, _, sender, sequence, command = request[:6]
    if command_override is not None:
        command = command_override
    return _checksummed(bytes((sender, netfn + 4))) + _checksummed(
        bytes((address, sequence, command, completion)) + data,
    )


@dataclass
class _Exchange:
    console: bytes
    managed: bytes = field(default_factory=lambda: (secrets.randbelow(65535) + 1).to_bytes(4, "little"))
    nonce: bytes = field(default_factory=lambda: secrets.token_bytes(16))
    client_nonce: bytes = b""
    role_and_name: bytes = b""
    k1: bytes = b""
    k2: bytes = b""
    sequence: int = 0

    def decrypt(self, packet: bytes, size: int) -> bytes:
        end = size + 16
        assert packet[6:10] == self.managed
        assert hmac.compare_digest(_sign(self.k1, packet[4:-16])[:16], packet[-16:])
        assert packet[end:-16] == b"\xff\xff\x02\x07"
        decryptor = Cipher(algorithms.AES(self.k2), modes.CBC(packet[16:32])).decryptor()
        plain = decryptor.update(packet[32:end]) + decryptor.finalize()
        end = len(plain) - plain[-1] - 1
        assert plain[end:-1] == bytes(range(1, plain[-1] + 1))
        return plain[:end]

    def encrypt(self, result: bytes, fault: str) -> bytes:
        self.sequence += 1
        number = self.sequence + (2 if fault == "sequence" else 0)
        size = 15 - len(result) % 16
        padding = bytes(range(1, size + 1))
        if fault == "padding":
            padding = bytes(size)
        iv = secrets.token_bytes(16)
        encryptor = Cipher(algorithms.AES(self.k2), modes.CBC(iv)).encryptor()
        protected = iv + encryptor.update(result + padding + bytes((size,))) + encryptor.finalize()
        kind = 0x40 if fault == "integrity_only" else 0xC0
        console = self.console
        if fault == "reply_session":
            console = bytes((console[0] ^ 1,)) + console[1:]
        reply = _packet(kind, protected, console, number) + b"\xff\xff\x02\x07"
        signature = _sign(self.k1, reply[4:])[:16]
        if fault == "packet_mac":
            signature = bytes((signature[0] ^ 1,)) + signature[1:]
        return reply + signature


class Peer:
    def __init__(
        self, *, host: str = "127.0.0.1", pair: dict[str, str] | None = None, guid: bytes = GUID,
    ) -> None:
        self.host = host
        self.pair = pair or PAIR
        self.guid = guid
        self.chassis = bytes.fromhex("01 00 00")
        self.fault = ""
        self.hold = ""
        self.received: list[str] = []
        self._condition = Condition()
        self._error: BaseException | None = None
        self._clients: dict[tuple[str, int], _Exchange] = {}
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._socket = socket.socket(family, socket.SOCK_DGRAM)
        self._socket.bind((host, 0))
        self.port: int = self._socket.getsockname()[1]
        self._extra = socket.socket(family, socket.SOCK_DGRAM)
        self._extra.bind((host, 0))
        self._stop, self._wakeup = socket.socketpair()
        self._thread = Thread(target=self._serve, name="synthetic-ipmi")
        self._thread.start()

    def trace(self, count: int = 0) -> list[str]:
        with self._condition:
            assert self._condition.wait_for(
                lambda: len(self.received) >= count or self._error is not None, timeout=15,
            ), "Missing IPMI command event"
            assert self._error is None
            return list(self.received)

    def close(self) -> None:
        self._stop.send(b"\x01")
        self._thread.join(20)
        for sock in (self._stop, self._wakeup, self._extra, self._socket):
            sock.close()
        assert not self._thread.is_alive()
        assert self._error is None

    def _record(self, phase: str) -> bool:
        with self._condition:
            self.received.append(phase)
            self._condition.notify_all()
        return phase == self.hold

    def _serve(self) -> None:
        try:
            while True:
                ready, _, _ = select((self._socket, self._wakeup), (), ())
                if self._wakeup in ready:
                    return
                packet, address = self._socket.recvfrom(1024)
                reply = self._exchange(packet, address)
                if reply is not None:
                    if self.fault == "foreign":
                        self._extra.sendto(b"other UDP source", address)
                    self._socket.sendto(reply, address)
        except BaseException as error:
            with self._condition:
                self._error = error
                self._condition.notify_all()

    def _exchange(self, packet: bytes, address: tuple[str, int]) -> bytes | None:
        if packet[4] == 0:
            message = packet[14:]
            assert message[5:-1] == b"\x38\x8e\x02"
            if self._record("capabilities"):
                return None
            if self.fault == "oversize":
                return bytes(513)
            capabilities = bytes.fromhex("01 80 04 02 00 00 00 00")
            if self.fault == "legacy":
                capabilities = bytes.fromhex("01 04 04 00 00 00 00 00")
            reply = _answer(message, capabilities)
            return _RMCP + bytes(9) + bytes((len(reply),)) + reply

        kind = packet[5]
        size, = unpack_from("<H", packet, 14)
        payload = packet[16:16 + size]
        if kind == 0x10:
            assert payload[1:4] == bytes((2, 0, 0)) and payload[8:] == _SUITE
            if self._record("open"):
                return None
            session = _Exchange(payload[4:8])
            self._clients[address] = session
            return self._open_reply(payload[0], session)

        session = self._clients[address]
        if kind == 0x12:
            assert payload[4:8] == session.managed and payload[24:27] == b"\x12\x00\x00"
            if self._record("rakp1"):
                return None
            return self._challenge(payload, session)
        if kind == 0x14:
            assert payload[4:8] == session.managed
            if self._record("rakp3"):
                return None
            return self._confirm(payload, session)
        assert kind == 0xC0, "The reader sent an application message without suite-17 protection"
        return self._command(session, packet, size)

    def _open_reply(self, tag: int, session: _Exchange) -> bytes:
        maximum = {"maximum": 4, "reserved": 0x82}.get(self.fault, 2)
        managed = bytes(4) if self.fault == "zero_session" else session.managed
        suite = _SUITE
        if self.fault == "zero_suite":
            suite = bytes.fromhex("0000000800000000 0100000800000000 0200000800000000")
        if self.fault == "sha1":
            return _packet(0x11, bytes((tag, 4, 0, 0)) + session.console)
        console = session.console
        if self.fault == "open_tag":
            tag = (tag + 1) & 0xFF
        if self.fault == "open_console":
            console = bytes((console[0] ^ 1,)) + console[1:]
        return _packet(0x11, bytes((tag, 0, maximum, 0)) + console + managed + suite)

    def _challenge(self, payload: bytes, session: _Exchange) -> bytes:
        session.client_nonce = payload[8:24]
        guid = bytes(16) if self.fault == "zero_guid" else self.guid
        session.role_and_name = bytes((payload[24],)) + payload[27:]
        if self.fault == "auth_refusal" or payload[28:] != self.pair["username"].encode():
            return _packet(0x13, bytes((payload[0], 0x0D, 0, 0)) + session.console)
        authenticator = _sign(
            self.pair["password"].encode(),
            session.console + session.managed + session.client_nonce + session.nonce + guid + session.role_and_name,
        )
        if self.fault == "rakp2_mac":
            authenticator = bytes((authenticator[0] ^ 1,)) + authenticator[1:]
        return _packet(0x13, payload[:1] + bytes(3) + session.console + session.nonce + guid + authenticator)

    def _confirm(self, payload: bytes, session: _Exchange) -> bytes:
        key = self.pair["password"].encode()
        expected = _sign(key, session.nonce + session.console + session.role_and_name)
        assert hmac.compare_digest(payload[8:], expected), "The synthetic peer rejected the console proof"
        sik = _sign(key, session.client_nonce + session.nonce + session.role_and_name)
        session.k1, session.k2 = _sign(sik, b"\x01" * 20), _sign(sik, b"\x02" * 20)[:16]
        authenticator = _sign(sik, session.client_nonce + session.managed + self.guid)[:16]
        if self.fault == "rakp4_mac":
            authenticator = bytes((authenticator[0] ^ 1,)) + authenticator[1:]
        return _packet(0x15, payload[:1] + bytes(3) + session.console + authenticator)

    def _command(self, session: _Exchange, packet: bytes, size: int) -> bytes | None:
        message = session.decrypt(packet, size)
        command, data = (message[1] >> 2, message[5]), message[6:-1]
        completion = 0
        fault = ""
        if command == (6, 0x3B):
            assert data == b"\x02"
            if self._record("privilege"):
                return None
            response = b"\x04" if self.fault == "operating_role" else b"\x02"
            if self.fault in {"packet_mac", "integrity_only", "padding", "reply_session", "reply_command"}:
                fault = self.fault
        elif command == (0, 1):
            assert not data
            if self._record("chassis"):
                return None
            response = self.chassis
            if self.fault == "chassis_refusal":
                response, completion = b"", 0xC1
            fault = self.fault if self.fault == "sequence" else ""
        else:
            assert command == (6, 0x3C) and data == session.managed
            self._record("close")
            response = b""
        command_override = 0x3A if fault == "reply_command" else None
        return session.encrypt(_answer(message, response, completion, command_override=command_override), fault)
