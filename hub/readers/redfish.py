"""Read one ComputerSystem over a pinned, direct Redfish HTTPS connection."""

import asyncio
import base64
import json
import re
import socket
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
from ipaddress import IPv6Address, ip_address
from typing import Annotated
from uuid import UUID

import h11
from pydantic import Field, StringConstraints

from hub.inventory.write import EditInput
from hub.models import BmcHealth, BmcPower
from hub.readers.device import Found, ReaderFailure, Target
from hub.readers.fixture import BmcSample

PORT = 443
_ROOT = "/redfish/v1/"
_SYSTEMS = "/redfish/v1/Systems"
_COLLECTIONS = {_SYSTEMS, _SYSTEMS + "/"}
_MEMBER = re.compile(rb"/redfish/v1/Systems/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_AUTH_PART = re.compile(rb'(?:[^",]|"(?:[^"\\]|\\.)*")+')
_BASIC = re.compile(rb"\s*basic(?:[ \t]+realm[ \t]*=|\s*$)", re.IGNORECASE)
_HEADER_LIMIT = 16 * 1024
_BODY_LIMIT = 256 * 1024
_POWER: dict[str, BmcPower] = {
    "On": "on", "Off": "off", "PoweringOn": "powering_on", "PoweringOff": "powering_off",
    "Paused": "paused", "Sleeping": "sleeping", "Hibernating": "hibernating",
}
_HEALTH: dict[str, BmcHealth] = {"OK": "ok", "Warning": "warning", "Critical": "critical"}


class RedfishCredential(EditInput):
    username: Annotated[str, StringConstraints(pattern=r"^[\x21-\x39\x3b-\x7e]{1,128}$")] = Field(repr=False)
    password: Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,128}$")] = Field(repr=False)


class TcpAbsent(Exception):
    """The initial Auto TCP connection was refused or its connect budget elapsed."""


class RootAbsent(Exception):
    """The pinned peer reported that the anonymous Redfish root is absent."""


@dataclass(frozen=True)
class _Connection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    fingerprint: str
    pin_verified: bool


@dataclass(frozen=True)
class _Response:
    status: int
    headers: tuple[tuple[bytes, bytes], ...] = field(repr=False)
    body: bytes = field(repr=False)


def _identity(value: object) -> str | None:
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        return None
    identifier = UUID(value)
    if identifier.int in {0, (1 << 128) - 1}:
        return None
    return "redfish:" + str(identifier)


def is_identity(value: str) -> bool:
    return value.startswith("redfish:") and _identity(value.removeprefix("redfish:")) == value


async def _connect(
    target: Target, context: ssl.SSLContext, connect_seconds: float | None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    address = ip_address(target.host)
    family = socket.AF_INET6 if isinstance(address, IPv6Address) else socket.AF_INET
    if connect_seconds is None:
        return await asyncio.open_connection(
            str(address), target.port, family=family, flags=socket.AI_NUMERICHOST,
            ssl=context, server_hostname="", limit=_HEADER_LIMIT,
        )
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        try:
            async with asyncio.timeout(connect_seconds):
                await asyncio.get_running_loop().sock_connect(sock, (str(address), target.port))
        except (ConnectionRefusedError, TimeoutError):
            raise TcpAbsent from None
        return await asyncio.open_connection(sock=sock, ssl=context, server_hostname="", limit=_HEADER_LIMIT)
    except BaseException:
        sock.close()
        raise


@asynccontextmanager
async def _tls(
    target: Target, pin: str | None, *, connect_seconds: float | None = None,
) -> AsyncIterator[_Connection]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Authenticate the peer by the leaf digest below.
    try:
        reader, writer = await _connect(target, context, connect_seconds)
    except ssl.SSLError:
        raise ReaderFailure("invalid_reply") from None
    try:
        tls = writer.get_extra_info("ssl_object")
        certificate = tls.getpeercert(binary_form=True) if tls is not None else None
        fingerprint = sha256(certificate).hexdigest() if certificate else None
        if fingerprint is None or (pin is not None and not compare_digest(fingerprint, pin)):
            raise ReaderFailure("certificate_mismatch")
        yield _Connection(reader, writer, fingerprint, pin_verified=pin is not None)
    finally:
        writer.transport.abort()


async def preview(target: Target, *, connect_seconds: float | None = None) -> Found:
    async with _tls(target, None, connect_seconds=connect_seconds) as peer:
        return Found((), "Redfish", presented_certificate_sha256=peer.fingerprint)


def _safe_get(target: bytes) -> bool:
    if target in {b"/redfish/v1/", b"/redfish/v1/Systems", b"/redfish/v1/Systems/"}:
        return True
    return _MEMBER.fullmatch(target) is not None and target.rsplit(b"/", 1)[1].lower() != b"actions"


async def _send_get(peer: _Connection, http: h11.Connection, request: h11.Request) -> None:
    if not peer.pin_verified:
        raise ReaderFailure("certificate_unconfirmed")
    if (
        request.method != b"GET" or not _safe_get(request.target)
        or any(name in {b"content-length", b"transfer-encoding"} for name, _ in request.headers)
    ):
        raise ReaderFailure("refused")
    headers = http.send(request)
    end = http.send(h11.EndOfMessage())
    assert headers is not None and end is not None
    peer.writer.write(headers + end)
    await peer.writer.drain()


async def _response(reader: asyncio.StreamReader, http: h11.Connection) -> _Response:
    try:
        header = await reader.readuntil(b"\r\n\r\n")
    except asyncio.LimitOverrunError:
        raise ReaderFailure("too_large") from None
    if len(header) > _HEADER_LIMIT:
        raise ReaderFailure("too_large")
    http.receive_data(header)
    response = http.next_event()
    if not isinstance(response, h11.Response):
        raise ReaderFailure("invalid_reply")
    if response.status_code != 200:
        return _Response(response.status_code, tuple(response.headers), b"")
    if any(name == b"content-encoding" and value.lower() != b"identity" for name, value in response.headers):
        raise ReaderFailure("invalid_reply")

    body = bytearray()
    while True:
        event = http.next_event()
        if event is h11.NEED_DATA:
            http.receive_data(await reader.read(_HEADER_LIMIT))
        elif isinstance(event, h11.Data):
            if len(body) + len(event.data) > _BODY_LIMIT:
                raise ReaderFailure("too_large")
            body.extend(event.data)
        elif isinstance(event, h11.EndOfMessage) and not http.trailing_data[0]:
            return _Response(response.status_code, tuple(response.headers), bytes(body))
        else:
            raise ReaderFailure("invalid_reply")


async def _get(
    target: Target, pin: str, path: str, credential: RedfishCredential | None = None, *,
    connect_seconds: float | None = None,
) -> _Response:
    async with _tls(target, pin, connect_seconds=connect_seconds) as peer:
        host = f"[{target.host}]" if ":" in target.host else target.host
        headers = [
            (b"host", f"{host}:{target.port}".encode("ascii")),
            (b"accept", b"application/json"),
            (b"accept-encoding", b"identity"),
            (b"connection", b"close"),
        ]
        if credential is not None:
            pair = f"{credential.username}:{credential.password}".encode("ascii")
            headers.append((b"authorization", b"Basic " + base64.b64encode(pair)))
        http = h11.Connection(h11.CLIENT, max_incomplete_event_size=_HEADER_LIMIT)
        try:
            await _send_get(peer, http, h11.Request(method=b"GET", target=path.encode("ascii"), headers=headers))
            return await _response(peer.reader, http)
        except (h11.ProtocolError, asyncio.IncompleteReadError):
            raise ReaderFailure("invalid_reply") from None


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ReaderFailure("invalid_reply")
    return value


def _resource(response: _Response, path: str, kind: str) -> dict[str, object]:
    if response.status in {401, 403}:
        raise ReaderFailure("auth_failed")
    if response.status != 200:
        raise ReaderFailure("refused")
    try:
        data = _object(json.loads(response.body.decode("utf-8")))
    except (ValueError, RecursionError):
        raise ReaderFailure("invalid_reply") from None
    resource_id = data.get("@odata.id")
    resource_type = data.get("@odata.type")
    if (
        not isinstance(resource_id, str) or resource_id.rstrip("/") != path.rstrip("/")
        or not isinstance(resource_type, str)
        or re.fullmatch(rf"#{kind}(?:\.v[0-9]+_[0-9]+_[0-9]+)?\.{kind}", resource_type) is None
        or not isinstance(data.get("Name"), str)
        or (kind != "ComputerSystemCollection" and not isinstance(data.get("Id"), str))
    ):
        raise ReaderFailure("invalid_reply")
    return data


def _has_basic_challenge(response: _Response) -> bool:
    return any(
        _BASIC.match(part)
        for name, value in response.headers if name == b"www-authenticate"
        for part in _AUTH_PART.findall(value)
    )


def _member(collection: dict[str, object]) -> str:
    members = collection.get("Members")
    count = collection.get("Members@odata.count", len(members) if isinstance(members, list) else None)
    if not isinstance(members, list) or type(count) is not int:
        raise ReaderFailure("invalid_reply")
    if "Members@odata.nextLink" in collection or "@odata.nextLink" in collection:
        raise ReaderFailure("unsupported")
    if count != len(members):
        raise ReaderFailure("invalid_reply")
    if len(members) != 1:
        raise ReaderFailure("unsupported")
    link = _object(members[0]).get("@odata.id")
    if not isinstance(link, str) or not link.isascii() or _MEMBER.fullmatch(link.encode("ascii")) is None:
        raise ReaderFailure("refused")
    return link


def _optional_string(value: object) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ReaderFailure("invalid_reply")
    return value


async def read(
    target: Target, pin: str, credential: RedfishCredential | None, required: str | None, *,
    connect_seconds: float | None = None,
) -> Found:
    root = await _get(target, pin, _ROOT, connect_seconds=connect_seconds)
    if connect_seconds is not None and root.status in {404, 410} and not any(
        name in {b"www-authenticate", b"proxy-authenticate"} for name, _ in root.headers
    ):
        raise RootAbsent
    if root.status == 401 and _has_basic_challenge(root):
        if credential is None:
            raise ReaderFailure("credential_missing")
        root = await _get(target, pin, _ROOT, credential)
    service = _resource(root, _ROOT, "ServiceRoot")
    if credential is None:
        raise ReaderFailure("credential_missing")
    systems = service.get("Systems")
    if systems is None:
        raise ReaderFailure("unsupported")
    collection_path = _object(systems).get("@odata.id")
    if not isinstance(collection_path, str) or collection_path not in _COLLECTIONS:
        raise ReaderFailure("refused")
    collection = _resource(
        await _get(target, pin, collection_path, credential), collection_path, "ComputerSystemCollection",
    )
    path = _member(collection)
    system = _resource(await _get(target, pin, path, credential), path, "ComputerSystem")
    system_type = _optional_string(system.get("SystemType"))
    if system_type is not None and system_type != "Physical":
        raise ReaderFailure("unsupported")
    state = _optional_string(system.get("PowerState"))
    raw_status = system.get("Status")
    status = {} if raw_status is None else _object(raw_status)
    rollup = _optional_string(status.get("HealthRollup"))
    health = _optional_string(status.get("Health")) if rollup is None else rollup

    identifier = _identity(system.get("UUID"))
    if required is not None and identifier != required:
        raise ReaderFailure("identity_mismatch")
    if identifier is None:
        raise ReaderFailure("invalid_reply")
    sample = BmcSample(kind="bmc", power=_POWER.get(state or ""), health=_HEALTH.get(health or ""))
    return Found((identifier,), "Redfish", sample=sample)
