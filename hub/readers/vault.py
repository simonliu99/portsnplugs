"""SNMPv3 credentials encrypted with a key file kept outside the database and its backups.

Every stored SNMPv3 credential passes through `Vault`. It holds the username and the two keys localized to one
engine, never a passphrase, and opens only for the site, source and engine it was saved for.
"""

import json
import os
import re
import stat
from pathlib import Path
from secrets import token_bytes
from typing import Annotated, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import Field, StringConstraints, field_validator

from hub.inventory.write import EditInput
from hub.models import StrictModel
from hub.readers import usm

KEY_FILE = Path("/run/portsnplugs/snmpv3/key")
PURPOSE = "portsnplugs.snmpv3-credential/1"
NONCE_BYTES = 12
_ENGINE_INPUT = re.compile(r"(?:0x)?[0-9a-f]{2}(?::?[0-9a-f]{2}){4,31}")
KeyFault = Literal["missing", "unreadable", "unsafe", "malformed"]
Passphrase = Annotated[str, StringConstraints(pattern=r"^[\x20-\x7e]{8,64}$")]


class SnmpV3Options(EditInput):
    engine_id: Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{2}){5,32}$")]

    @field_validator("engine_id", mode="before")
    @classmethod
    def lowercase_hex(cls, value: object) -> object:
        if isinstance(value, str) and _ENGINE_INPUT.fullmatch(value.lower()):
            return value.lower().removeprefix("0x").replace(":", "")
        return value


class SnmpV3Credential(EditInput):
    username: Annotated[str, StringConstraints(pattern=r"^[\x20-\x7e]{1,32}$")] = Field(repr=False)
    authentication_passphrase: Passphrase = Field(repr=False)
    privacy_passphrase: Passphrase = Field(repr=False)


class _Sealed(StrictModel):
    version: Literal[1]
    nonce: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{24}$")]
    ciphertext: Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{2})+$")]


class _Plain(StrictModel):
    username: Annotated[str, StringConstraints(pattern=r"^[\x20-\x7e]{1,32}$")] = Field(repr=False)
    authentication_key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")] = Field(repr=False)
    privacy_key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")] = Field(repr=False)


class KeyUnavailable(Exception):
    pass


def read_key(path: Path) -> bytes | KeyFault:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            return "unsafe"
        raw = os.read(descriptor, 66)
    except OSError:
        return "unreadable"
    finally:
        os.close(descriptor)
    return bytes.fromhex(raw[:64].decode("ascii")) if re.fullmatch(rb"[0-9a-f]{64}\n?", raw) else "malformed"


class Vault:
    """Without a loaded key it refuses to save and opens nothing. It never raises for a stored value."""

    def __init__(self, path: Path = KEY_FILE) -> None:
        self.path = path
        self._cipher: AESGCM | None = None
        self._site_id = ""

    def load(self, site_id: str) -> KeyFault | None:
        """Read the key once, when a live site starts."""
        key = read_key(self.path)
        if isinstance(key, str):
            return key
        self._cipher, self._site_id = AESGCM(key), site_id
        return None

    def _context(self, source_id: str, engine_id: str) -> bytes:
        return json.dumps([PURPOSE, self._site_id, source_id, engine_id]).encode("ascii")

    def seal(self, source_id: str, engine_id: str, credential: SnmpV3Credential) -> str:
        if self._cipher is None:
            raise KeyUnavailable
        engine = bytes.fromhex(engine_id)
        plain = _Plain(
            username=credential.username,
            authentication_key=usm.localize(credential.authentication_passphrase.encode("ascii"), engine).hex(),
            privacy_key=usm.localize(credential.privacy_passphrase.encode("ascii"), engine)[:16].hex(),
        )
        nonce = token_bytes(NONCE_BYTES)
        ciphertext = self._cipher.encrypt(
            nonce, plain.model_dump_json().encode("ascii"), self._context(source_id, engine_id),
        )
        return _Sealed(version=1, nonce=nonce.hex(), ciphertext=ciphertext.hex()).model_dump_json()

    def open(self, source_id: str, engine_id: str, stored: bytes) -> usm.User | None:
        if self._cipher is None:
            return None
        try:
            sealed = _Sealed.model_validate_json(stored)
            raw = self._cipher.decrypt(
                bytes.fromhex(sealed.nonce), bytes.fromhex(sealed.ciphertext), self._context(source_id, engine_id),
            )
            plain = _Plain.model_validate_json(raw)
        except (InvalidTag, ValueError):
            return None
        return usm.User(
            bytes.fromhex(engine_id), plain.username.encode("ascii"),
            bytes.fromhex(plain.authentication_key), bytes.fromhex(plain.privacy_key),
        )
