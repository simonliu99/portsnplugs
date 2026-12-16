"""Dispatch BMC discovery and reads without switching a confirmed protocol."""

import asyncio
import re
from typing import Annotated, Any, Literal

from pydantic import ConfigDict, Field, StringConstraints, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema

from hub.inventory.write import EditInput
from hub.readers import ipmi, redfish
from hub.readers.device import FailureCode, Found, ReaderFailure, Target
from hub.readers.ipmi import IpmiCredential
from hub.readers.redfish import RedfishCredential

_FINGERPRINT = re.compile(r"(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})")
Protocol = Literal["redfish", "ipmi"]


class BmcOptions(EditInput):
    protocol: Literal["auto", "redfish", "ipmi"]
    ipmi_port: Annotated[int, Field(ge=1, le=65535)] = ipmi.PORT
    redfish_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = None

    @field_validator("redfish_sha256", mode="before")
    @classmethod
    def normalize_fingerprint(cls, value: object) -> object:
        if isinstance(value, str) and _FINGERPRINT.fullmatch(value):
            return value.replace(":", "").lower()
        return value


def _credential_schema(schema: dict[str, Any]) -> None:
    properties = schema.pop("properties")
    schema.pop("additionalProperties")
    for pair in properties.values():
        pair.pop("default", None)
    schema["anyOf"] = [
        {"required": [protocol], "properties": properties, "additionalProperties": False}
        for protocol in properties
    ]


class BmcCredential(EditInput):
    model_config = ConfigDict(json_schema_extra=_credential_schema)

    redfish: RedfishCredential | SkipJsonSchema[None] = Field(None, repr=False)
    ipmi: IpmiCredential | SkipJsonSchema[None] = Field(None, repr=False)

    @model_validator(mode="after")
    def configured_pairs(self) -> "BmcCredential":
        if self.redfish is None and self.ipmi is None:
            raise ValueError("Supply a BMC credential pair")
        if ((self.redfish is None and "redfish" in self.model_fields_set)
            or (self.ipmi is None and "ipmi" in self.model_fields_set)):
            raise ValueError("Each supplied protocol must have a credential pair")
        return self


def selected_protocol(options: BmcOptions, identity: str) -> Protocol:
    protocol: Protocol
    if redfish.is_identity(identity):
        protocol = "redfish"
    elif ipmi.is_identity(identity):
        protocol = "ipmi"
    else:
        raise ReaderFailure("identity_mismatch")
    if options.protocol not in {"auto", protocol}:
        raise ReaderFailure("identity_mismatch")
    return protocol


def enable_failure(target: Target, identity: str) -> FailureCode | None:
    options, credentials = target.options, target.credentials
    assert isinstance(options, BmcOptions)
    try:
        protocol = selected_protocol(options, identity)
    except ReaderFailure as error:
        return error.code
    if protocol == "redfish" and options.redfish_sha256 is None:
        return "certificate_unconfirmed"
    if not isinstance(credentials, BmcCredential):
        return "credential_missing"
    pair = credentials.redfish if protocol == "redfish" else credentials.ipmi
    if pair is None:
        return "credential_missing"
    return None


async def read(target: Target, required: str | None) -> Found:
    if required is None:
        raise ReaderFailure("identity_mismatch")
    return await _read(target, required, discover=False)


async def discover(target: Target, bound: str | None) -> Found:
    return await _read(target, bound, discover=True)


async def _read(target: Target, required: str | None, *, discover: bool) -> Found:
    options = target.options
    assert isinstance(options, BmcOptions)
    protocol = selected_protocol(options, required) if required is not None else options.protocol
    credentials = target.credentials
    pair = credentials.redfish if isinstance(credentials, BmcCredential) else None
    if protocol == "ipmi":
        return await _read_ipmi(target, options, required, discover=discover)
    if protocol == "auto":
        connect_seconds = min(2.0, target.timeout_seconds / 3)
        try:
            if options.redfish_sha256 is None:
                return await redfish.preview(target, connect_seconds=connect_seconds)
            return await redfish.read(
                target, options.redfish_sha256, pair, None, connect_seconds=connect_seconds,
            )
        except (redfish.TcpAbsent, redfish.RootAbsent):
            return await _read_ipmi(target, options, None, discover=True)
    if options.redfish_sha256 is None:
        if discover:
            return await redfish.preview(target)
        raise ReaderFailure("certificate_unconfirmed")
    if pair is None:
        raise ReaderFailure("credential_missing")
    return await redfish.read(target, options.redfish_sha256, pair, required)


async def _read_ipmi(target: Target, options: BmcOptions, required: str | None, *, discover: bool) -> Found:
    credentials = target.credentials
    if not isinstance(credentials, BmcCredential) or credentials.ipmi is None:
        raise ReaderFailure("credential_missing")
    deadline = target.deadline
    if deadline is None:
        deadline = asyncio.get_running_loop().time() + target.timeout_seconds
        async with asyncio.timeout_at(deadline):
            return await ipmi.read(
                target.host, options.ipmi_port, credentials.ipmi, required,
                deadline=deadline, identity_only=discover,
            )
    return await ipmi.read(
        target.host, options.ipmi_port, credentials.ipmi, required,
        deadline=deadline, identity_only=discover,
    )
