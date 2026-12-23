from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel

from hub.inventory.write import DiscoveredComponent
from hub.readers.fixture import AdminState, Sample

if TYPE_CHECKING:
    from hub.readers.usm import User

FailureCode = Literal[
    "timeout", "unavailable", "invalid_reply", "identity_mismatch", "clock_uncertain",
    "too_large", "auth_failed", "refused", "unsupported", "reader_error",
    "certificate_unconfirmed", "certificate_mismatch", "credential_missing",
    "engine_time", "credential_unavailable",
]
DEVICE_TEXT_LIMIT = 64


class ReaderFailure(Exception):
    def __init__(self, code: FailureCode) -> None:
        super().__init__(code)
        self.code: FailureCode = code


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    options: BaseModel = field(repr=False)
    community: str | None = field(default=None, repr=False)
    credentials: BaseModel | None = field(default=None, repr=False)
    user: "User | None" = field(default=None, repr=False)
    timeout_seconds: float = 10
    deadline: float | None = None


@dataclass(frozen=True)
class PortReading:
    key: str
    speed_mbps: int | None
    vlans: tuple[int, ...]
    macs: tuple[str, ...]
    admin_state: AdminState | None = None


@dataclass(frozen=True)
class Found:
    identities: tuple[str, ...]
    provenance: str
    sample: Sample | None = None
    components: tuple[DiscoveredComponent, ...] = ()
    outlet_states: tuple[tuple[str, bool | None], ...] = ()
    skipped: int = 0
    presented_certificate_sha256: str | None = None
    ports: tuple[PortReading, ...] = ()


# A reader sends only its own fixed requests. With an identity it returns that device's values,
# and it raises identity_mismatch when the device does not report the identity.
Reader = Callable[[Target, str | None], Awaitable[Found]]


def device_text(value: str) -> str | None:
    text = value.strip()
    if 1 <= len(text) <= DEVICE_TEXT_LIMIT and all(0x20 <= ord(char) <= 0x7E for char in text):
        return text
    return None


def failure_code(error: BaseException) -> FailureCode:
    if isinstance(error, ReaderFailure):
        return error.code
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, OSError):
        return "unavailable"
    if isinstance(error, ValueError):
        return "invalid_reply"
    return "reader_error"
