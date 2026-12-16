"""Synthetic HTTPS peer that records the application bytes received on every TLS connection."""

import base64
import json
import os
import socket
import ssl
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from tempfile import TemporaryDirectory
from threading import Condition, Event, Thread

from hub.serve import openssl_pair

UUID = "b3f1e8d7-19b8-4ac6-b690-760d742d68a3"
OTHER_UUID = "0f453c89-9e31-4f42-ab2a-3ad725e749d7"
USERNAME = "synth-rf-monitor"
PASSWORD = "synth-rf-reader-key"
ROOT = "/redfish/v1/"
COLLECTION = ROOT + "Systems"
MEMBER = COLLECTION + "/synthetic"


@dataclass(frozen=True)
class Certificate:
    context: ssl.SSLContext
    fingerprint: str

    @classmethod
    def make(cls, directory: Path) -> "Certificate":
        directory.mkdir()
        openssl_pair(directory, "DNS:synthetic-bmc.example.test")
        cert = directory / "cert.pem"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, directory / "key.pem")
        return cls(context, sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest())


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    headers: dict[str, str] = field(repr=False)


@dataclass(frozen=True)
class Exchange:
    fingerprint: str
    request: Request | None
    application_bytes: int


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes = b""
    headers: tuple[tuple[str, str], ...] = ()

    @classmethod
    def json(cls, body: object) -> "Reply":
        return cls(200, json.dumps(body).encode("utf-8"))


class _Server(ThreadingTCPServer):
    daemon_threads = False

    def __init__(self, host: str, port: int, peer: "Peer") -> None:
        self.peer = peer
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, port), _Handler)

    def process_request(self, request: socket.socket | tuple[bytes, socket.socket], address: tuple[str, int]) -> None:
        assert isinstance(request, socket.socket)
        # Pick the certificate at accept time so reconnect traces have deterministic ordering.
        leaf = self.peer.next_leaf()
        try:
            request.settimeout(3)
            stream = leaf.context.wrap_socket(request, server_side=True)
        except OSError:
            request.close()
            return
        self.peer.register(stream, leaf)
        super().process_request(stream, address)


class _Handler(BaseRequestHandler):
    server: _Server
    request: ssl.SSLSocket

    def handle(self) -> None:
        peer = self.server.peer
        raw = bytearray()
        parsed = None
        try:
            while b"\r\n\r\n" not in raw:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                raw.extend(chunk)
                if len(raw) > 16384:
                    return
            start, *lines = raw.decode("ascii").split("\r\n")
            method, path, _ = start.split(" ")
            headers = dict((key.lower(), value.lstrip()) for key, value in (
                line.split(":", 1) for line in lines if line
            ))
            parsed = Request(method, path, headers)
            reply = peer.answer(parsed)
            if reply is None:
                peer.release.wait(10)
                return
            head = [f"HTTP/1.1 {reply.status} Synthetic", "Connection: close"]
            if not any(name.lower() == "content-length" for name, _ in reply.headers):
                head.append(f"Content-Length: {len(reply.body)}")
            head.extend(f"{name}: {value}" for name, value in reply.headers)
            self.request.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + reply.body)
            with suppress(OSError):
                self.request.unwrap()
        except (OSError, ValueError):
            return
        finally:
            peer.record(self.request, parsed, len(raw))


class Peer:
    def __init__(
        self, leaf: Certificate, *, authorization: str, host: str = "127.0.0.1", port: int = 0,
    ) -> None:
        self.leaf = leaf
        self.authorization = authorization
        self.host = host
        self.root_challenges = True
        self.connections = 0
        self.certificate_at: dict[int, Certificate] = {}
        self.replies: dict[str, Reply | None] = {}
        self.uuid: object = UUID
        self.power = "On"
        self.health = "OK"
        self.on_connect: Callable[[], None] | None = None
        self.hook: Callable[[Request], None] | None = None
        self.on_exchange: Callable[[Exchange], None] | None = None
        self.release = Event()
        self._condition = Condition()
        self._active: dict[ssl.SSLSocket, Certificate] = {}
        self._trace: list[Exchange] = []
        self._server = _Server(host, port, self)
        self.port: int = self._server.server_address[1]
        self._thread = Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1})
        self._thread.start()

    def next_leaf(self) -> Certificate:
        self.connections += 1
        if self.on_connect is not None:
            self.on_connect()
        return self.certificate_at.get(self.connections, self.leaf)

    def register(self, stream: ssl.SSLSocket, leaf: Certificate) -> None:
        with self._condition:
            self._active[stream] = leaf

    def record(self, stream: ssl.SSLSocket, request: Request | None, application_bytes: int) -> None:
        with self._condition:
            leaf = self._active.pop(stream)
            exchange = Exchange(leaf.fingerprint, request, application_bytes)
            self._trace.append(exchange)
            self._condition.notify_all()
        if self.on_exchange is not None:
            self.on_exchange(exchange)

    def trace(self, count: int = 0) -> list[Exchange]:
        with self._condition:
            assert self._condition.wait_for(lambda: len(self._trace) >= count, timeout=10), "Missing Redfish exchange"
            return list(self._trace)

    def close(self) -> None:
        self._server.shutdown()
        self.release.set()
        self._server.server_close()
        self._thread.join(timeout=5)
        assert not self._thread.is_alive()

    def answer(self, request: Request) -> Reply | None:
        if self.hook is not None:
            self.hook(request)
        if request.method != "GET" or request.path not in {ROOT, COLLECTION, MEMBER}:
            return Reply(405)
        if request.path in self.replies:
            return self.replies[request.path]
        authorized = request.headers.get("authorization") == self.authorization
        if not authorized and (request.path != ROOT or self.root_challenges):
            return Reply(401, headers=(("WWW-Authenticate", 'Basic realm="synthetic"'),))
        if request.path == ROOT:
            return Reply.json({
                "@odata.id": ROOT, "@odata.type": "#ServiceRoot.v1_0_0.ServiceRoot",
                "Id": "Root", "Name": "Synthetic Redfish", "Systems": {"@odata.id": COLLECTION},
            })
        if request.path == COLLECTION:
            return Reply.json({
                "@odata.id": COLLECTION, "@odata.type": "#ComputerSystemCollection.ComputerSystemCollection",
                "Name": "Systems", "Members": [{"@odata.id": MEMBER}], "Members@odata.count": 1,
            })
        return self.system()

    def system(self) -> Reply:
        return Reply.json({
            "@odata.id": MEMBER, "@odata.type": "#ComputerSystem.v1_0_0.ComputerSystem",
            "Id": "synthetic", "Name": "Synthetic system", "UUID": self.uuid,
            "SystemType": "Physical", "PowerState": self.power, "Status": {"Health": self.health},
        })


def serve() -> None:
    pair = base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()

    def report(exchange: Exchange) -> None:
        request = exchange.request
        print(json.dumps({
            "method": request.method if request else None,
            "target": request.path if request and request.path in {ROOT, COLLECTION, MEMBER} else None,
            "authenticated": bool(request and request.headers.get("authorization") == f"Basic {pair}"),
            "application_bytes": exchange.application_bytes,
        }), flush=True)

    with TemporaryDirectory() as work:
        peer = Peer(Certificate.make(Path(work) / "cert"), authorization=f"Basic {pair}", host="0.0.0.0", port=8444)
        peer.uuid = os.getenv("PORTSNPLUGS_SYNTHETIC_REDFISH_UUID", UUID)
        peer.on_exchange = report
        try:
            Event().wait()
        finally:
            peer.close()


if __name__ == "__main__":
    serve()
