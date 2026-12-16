"""Read one UPS from a NUT server with two fixed lines: `LIST VAR <ups>` and `LOGOUT`."""

import asyncio
import re
import socket
from contextlib import suppress
from typing import Annotated, Literal

from pydantic import StringConstraints

from hub.models import StrictModel
from hub.readers.device import Found, ReaderFailure, Target, device_text
from hub.readers.fixture import UpsSample

PORT = 3493
LINE_LIMIT = 1024
LINES_LIMIT = 2048
BYTES_LIMIT = 256 * 1024
PROVENANCE = "NUT upsd"
UpsName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}$")]
# The only requests this reader can send. No function takes a verb from its caller.
_COMMANDS: dict[Literal["list", "logout"], str] = {"list": "LIST VAR {ups}", "logout": "LOGOUT"}
_AUTH_ERRORS = {"ACCESS-DENIED", "USERNAME-REQUIRED", "PASSWORD-REQUIRED"}
_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
_NUMBER = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,6})?")
_STATES: tuple[tuple[str, Literal["online", "on_battery", "offline"]], ...] = (
    ("OFF", "offline"), ("OB", "on_battery"), ("OL", "online"),
)


class NutOptions(StrictModel):
    ups_name: UpsName


def command(name: Literal["list", "logout"], options: NutOptions) -> bytes:
    return (_COMMANDS[name].format(ups=options.ups_name) + "\n").encode("ascii")


class _Lines:
    def __init__(self, reader: asyncio.StreamReader) -> None:
        self.reader = reader
        self.buffer = bytearray()
        self.lines = 0
        self.received = 0

    async def next(self) -> str:
        while True:
            end = self.buffer.find(b"\n")
            if end >= 0:
                line = bytes(self.buffer[:end])
                del self.buffer[:end + 1]
                self.lines += 1
                if len(line) > LINE_LIMIT or self.lines > LINES_LIMIT:
                    raise ReaderFailure("too_large")
                return line.decode("utf-8")
            if len(self.buffer) > LINE_LIMIT:
                raise ReaderFailure("too_large")
            chunk = await self.reader.read(4096)
            if not chunk:
                raise ConnectionError("NUT server closed the connection")
            self.received += len(chunk)
            if self.received > BYTES_LIMIT:
                raise ReaderFailure("too_large")
            self.buffer += chunk


def unquote(text: str) -> str:
    if not text.startswith('"'):
        raise ValueError("NUT value is not quoted")
    value: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 == len(text):
                break
            value.append(text[index + 1])
            index += 2
        elif char == '"':
            if index != len(text) - 1:
                raise ValueError("Text after a NUT value")
            return "".join(value)
        else:
            value.append(char)
            index += 1
    raise ValueError("Unterminated NUT value")


async def list_variables(lines: _Lines, ups: str) -> dict[str, str]:
    first = await lines.next()
    if first.startswith("ERR "):
        raise ReaderFailure("auth_failed" if first[4:].strip() in _AUTH_ERRORS else "refused")
    if first != f"BEGIN LIST VAR {ups}":
        raise ValueError("Unexpected NUT reply")
    prefix, end = f"VAR {ups} ", f"END LIST VAR {ups}"
    values: dict[str, str] = {}
    while (line := await lines.next()) != end:
        if not line.startswith(prefix):
            raise ValueError("Unexpected NUT list line")
        name, _, quoted = line[len(prefix):].partition(" ")
        if _NAME.fullmatch(name) is None or name in values:
            raise ValueError("Invalid NUT variable name")
        values[name] = unquote(quoted)
    return values


def number(values: dict[str, str], name: str) -> float | None:
    text = values.get(name)
    if text is None:
        return None
    if _NUMBER.fullmatch(text.strip()) is None:
        raise ValueError("NUT value is not a number")
    return float(text)


def found(values: dict[str, str], identity: str | None) -> Found:
    # The field is chosen by presence, then validated: an invalid `ups.serial` gives no identity.
    field = "ups.serial" if "ups.serial" in values else "device.serial"
    serial = device_text(values.get(field, ""))
    identities = (serial,) if serial is not None else ()
    if identity is None:
        return Found(identities, PROVENANCE)
    if identity not in identities:
        raise ReaderFailure("identity_mismatch")
    tokens = values.get("ups.status", "").split()
    state = next((mapped for token, mapped in _STATES if token in tokens), None)
    runtime = number(values, "battery.runtime")
    sample = UpsSample(
        kind="ups", state=state, charge_percent=number(values, "battery.charge"),
        load_percent=number(values, "ups.load"), runtime_seconds=int(runtime) if runtime is not None else None,
    )
    return Found(identities, PROVENANCE, sample)


async def read(target: Target, identity: str | None) -> Found:
    options = target.options
    if not isinstance(options, NutOptions):
        raise TypeError("NUT reader needs NUT options")
    reader, writer = await asyncio.open_connection(target.host, target.port, flags=socket.AI_NUMERICHOST)
    try:
        writer.write(command("list", options))
        await writer.drain()
        values = await list_variables(_Lines(reader), options.ups_name)
        writer.write(command("logout", options))
        await writer.drain()
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()
    except BaseException:
        writer.transport.abort()
        raise
    return found(values, identity)
