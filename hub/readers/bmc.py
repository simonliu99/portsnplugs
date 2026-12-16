"""BMC configuration and the Redfish entry points used by Sources and the scheduler."""

import re
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator

from hub.inventory.write import EditInput
from hub.readers import redfish
from hub.readers.device import Found, ReaderFailure, Target
from hub.readers.redfish import RedfishCredential

_FINGERPRINT = re.compile(r"(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})")


class BmcOptions(EditInput):
    protocol: Literal["redfish"]
    redfish_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = None

    @field_validator("redfish_sha256", mode="before")
    @classmethod
    def normalize_fingerprint(cls, value: object) -> object:
        if isinstance(value, str) and _FINGERPRINT.fullmatch(value):
            return value.replace(":", "").lower()
        return value


class BmcCredential(EditInput):
    redfish: RedfishCredential = Field(repr=False)


async def read(target: Target, required: str | None) -> Found:
    if required is None or not redfish.is_identity(required):
        raise ReaderFailure("identity_mismatch")
    return await _read(target, required, discover=False)


async def discover(target: Target, bound: str | None) -> Found:
    if bound is not None and not redfish.is_identity(bound):
        raise ReaderFailure("identity_mismatch")
    return await _read(target, bound, discover=True)


async def _read(target: Target, required: str | None, *, discover: bool) -> Found:
    options = target.options
    assert isinstance(options, BmcOptions)
    if options.redfish_sha256 is None:
        if discover:
            return await redfish.preview(target)
        raise ReaderFailure("certificate_unconfirmed")
    credential = target.credentials
    if not isinstance(credential, BmcCredential):
        raise ReaderFailure("credential_missing")
    return await redfish.read(target, options.redfish_sha256, credential.redfish, required)
