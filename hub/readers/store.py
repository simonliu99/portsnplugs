"""Reader source configuration and the bindings it owns.

Every change to a source goes through this module. An edit leaves the source disabled, and
`change`, `enable` and `disable` advance the binding generation through `advance`, so a read
dispatched before a change can never store its result after it (`hub/readers/refresh.py`).
"""

import sqlite3
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv6Address, ip_address
from secrets import token_hex
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator

from hub.audit import write as audit
from hub.inventory import write
from hub.models import ID, Label
from hub.readers import bmc, nut, redfish, sentry, snmp, switch, vault
from hub.readers.device import Found, Reader, ReaderFailure, Target
from hub.readers.egress import Policy, TargetRefused, checked_target

Adapter = Literal["nut", "snmp-sentry", "snmp-switch", "snmp-switch-v3", "bmc"]
DeviceKind = Literal["switch", "pdu", "ups", "node"]
ADAPTER_KINDS: dict[str, DeviceKind] = {
    "nut": "ups", "snmp-sentry": "pdu", "snmp-switch": "switch", "snmp-switch-v3": "switch", "bmc": "node",
}
READERS: dict[str, Reader] = {
    "nut": nut.read, "snmp-sentry": sentry.read, "snmp-switch": switch.read,
    "snmp-switch-v3": switch.read_v3, "bmc": bmc.read,
}
SNMP_COMPONENT_KINDS: dict[str, Literal["outlet", "port"]] = {
    "snmp-sentry": "outlet", "snmp-switch": "port", "snmp-switch-v3": "port",
}
SOURCE_LIMIT = 64
PREFIX = "rs-"
DeviceText = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[\x20-\x7e]{1,64}$")]
Host = Annotated[str, StringConstraints(min_length=1, max_length=64)]
Port = Annotated[int, Field(ge=1, le=65535)]
Interval = Annotated[int, Field(ge=30, le=600)]
Timeout = Annotated[int, Field(ge=1, le=60)]
Freshness = Annotated[int, Field(ge=60, le=86400)]
Options = nut.NutOptions | sentry.SentryOptions | vault.SnmpV3Options | bmc.BmcOptions
_OPTIONS: dict[str, type[Options]] = {
    "nut": nut.NutOptions, "snmp-sentry": sentry.SentryOptions,
    "snmp-switch": sentry.SentryOptions, "snmp-switch-v3": vault.SnmpV3Options, "bmc": bmc.BmcOptions,
}
Community = Annotated[str, StringConstraints(pattern=r'^[\x21\x23-\x5b\x5d-\x7e]{1,64}$')]
_COLUMNS = """
    SELECT r.*, a.kind AS asset_kind, a.retired_at, b.id AS binding_id, b.object_id, b.generation,
        b.suspended, b.restore_inhibited
"""
_TABLES = """
    FROM reader_sources r JOIN assets a ON a.id = r.asset_id
    LEFT JOIN source_bindings b ON b.id = r.id
"""
_SOURCE = _COLUMNS + _TABLES
_VIEW = _COLUMNS + """
    , c.source_id IS NOT NULL AS credential_set,
      CASE WHEN r.adapter = 'bmc' AND json_valid(c.secret_json)
        THEN json_type(c.secret_json, '$.redfish') = 'object' END AS redfish_credential_set,
      CASE WHEN r.adapter = 'bmc' AND json_valid(c.secret_json)
        THEN json_type(c.secret_json, '$.ipmi') = 'object' END AS ipmi_credential_set
""" + _TABLES + " LEFT JOIN reader_credentials c ON c.source_id = r.id"


class Stale(write.MutationError):
    status = 412


class Credential(write.EditInput):
    community: Community = Field(repr=False)


def options_check(adapter: str, options: Options) -> None:
    if not isinstance(options, _OPTIONS[adapter]):
        raise ValueError("Options do not match the reader adapter")


ReaderCredential = Credential | vault.SnmpV3Credential | bmc.BmcCredential
_CREDENTIALS: dict[str, type[ReaderCredential]] = {
    "snmp-sentry": Credential, "snmp-switch": Credential, "snmp-switch-v3": vault.SnmpV3Credential,
    "bmc": bmc.BmcCredential,
}


def credential_check(adapter: str, credential: ReaderCredential | None) -> None:
    expected = _CREDENTIALS.get(adapter)
    if expected is None:
        raise ValueError("NUT does not use a credential")
    if credential is not None and not isinstance(credential, expected):
        raise ValueError("Credential does not match the reader adapter")


class SourceSettings(write.EditInput):
    host: Host
    port: Port = nut.PORT
    options: Options = sentry.SentryOptions()
    interval_seconds: Interval = 60
    timeout_seconds: Timeout = 10
    freshness_seconds: Freshness = 300

    @model_validator(mode="after")
    def freshness_covers_two_intervals(self) -> "SourceSettings":
        if self.freshness_seconds < 2 * self.interval_seconds:
            raise ValueError("Freshness must cover at least two intervals")
        return self


class SourceCreate(SourceSettings):
    adapter: Adapter
    name: Label | None = None
    asset_id: ID | None = None
    credential: ReaderCredential | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def one_asset(self) -> "SourceCreate":
        if (self.name is None) == (self.asset_id is None):
            raise ValueError("Supply exactly one of name and asset_id")
        options_check(self.adapter, self.options)
        if self.credential is not None:
            credential_check(self.adapter, self.credential)
        return self


class SourceUpdate(write.EditInput):
    host: Host | None = None
    port: Port | None = None
    options: Options | None = None
    interval_seconds: Interval | None = None
    timeout_seconds: Timeout | None = None
    freshness_seconds: Freshness | None = None
    credential: ReaderCredential | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def some_change(self) -> "SourceUpdate":
        fields = self.model_fields_set
        if not fields or any(getattr(self, name) is None for name in fields - {"credential"}):
            raise ValueError("Supply at least one setting")
        return self


class ReaderSourceView(BaseModel):
    id: str
    asset_id: str
    adapter: Adapter
    host: str
    port: int
    identity: str | None
    options: Options
    interval_seconds: int
    timeout_seconds: int
    freshness_seconds: int
    revision: int
    enabled: bool
    restore_inhibited: bool
    credential_set: bool
    credential_available: bool | None
    redfish_credential_set: bool
    ipmi_credential_set: bool


@dataclass(frozen=True)
class Context:
    conn: sqlite3.Connection
    actor: audit.Actor
    now: datetime
    site: sqlite3.Row
    site_assets: frozenset[str]
    policy: Policy
    keys: vault.Vault


@dataclass(frozen=True)
class Dispatch:
    """Everything one scheduled read uses, read in one transaction at one generation."""

    source_id: str
    asset_id: str
    adapter: str
    target: Target | None
    identity: str | None
    generation: int | None
    timeout_seconds: int
    interval_seconds: int
    credential_set: bool
    component_ids: Mapping[str, str] = field(repr=False)


@dataclass(frozen=True)
class Probe:
    """What an enable's check saw. Its write lands only if none of it changed meanwhile."""

    source_id: str
    asset_id: str
    adapter: str
    target: Target
    revision: int
    generation: int | None
    identity: str | None
    timeout_seconds: int


def eligible(row: sqlite3.Row) -> bool:
    return (
        row["binding_id"] is not None and not row["suspended"] and not row["restore_inhibited"]
        and row["retired_at"] is None
    )


def scheduled(conn: sqlite3.Connection) -> list[tuple[str, int, int]]:
    return [
        (row["id"], row["interval_seconds"], row["generation"]) for row in conn.execute(
            """
            SELECT r.id, r.interval_seconds, b.generation FROM reader_sources r
            JOIN source_bindings b ON b.id = r.id AND NOT b.suspended AND NOT b.restore_inhibited
            JOIN assets a ON a.id = r.asset_id AND a.retired_at IS NULL
            ORDER BY r.id
            """
        )
    ]


def options_of(row: sqlite3.Row) -> Options:
    return _OPTIONS[row["adapter"]].model_validate_json(row["options_json"])


def source_row(conn: sqlite3.Connection, source_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute(_SOURCE + " WHERE r.id = ?", (source_id,)).fetchone()
    if row is None:
        raise write.Missing("Reader source not found")
    return row


def uses_vault(conn: sqlite3.Connection) -> bool:
    query = "SELECT 1 FROM reader_sources WHERE adapter = 'snmp-switch-v3' LIMIT 1"
    return conn.execute(query).fetchone() is not None


def load_dispatch(
    conn: sqlite3.Connection, source_id: str, keys: vault.Vault, *, for_probe: bool = False,
) -> Dispatch | None:
    row = conn.execute(_SOURCE + " WHERE r.id = ?", (source_id,)).fetchone()
    if row is None or (not for_probe and not eligible(row)):
        return None
    options = options_of(row)
    community = credentials = user = secret = None
    component_ids: dict[str, str] = {}
    kind = SNMP_COMPONENT_KINDS.get(row["adapter"])
    if kind is not None or row["adapter"] == "bmc":
        secret = conn.execute(
            "SELECT CAST(secret_json AS BLOB) AS secret FROM reader_credentials WHERE source_id = ?", (source_id,),
        ).fetchone()
        if secret is not None:
            with suppress(ValidationError):
                if isinstance(options, vault.SnmpV3Options):
                    user = keys.open(source_id, options.engine_id, secret["secret"])
                elif row["adapter"] == "bmc":
                    credentials = bmc.BmcCredential.model_validate_json(secret["secret"])
                else:
                    community = Credential.model_validate_json(secret["secret"]).community
        if kind is not None and not for_probe:
            component_ids = {
                part["device_key"]: part["id"] for part in conn.execute(
                    """
                    SELECT id, device_key FROM components
                    WHERE asset_id = ? AND kind = ? AND retired_at IS NULL AND device_key IS NOT NULL
                    """,
                    (row["asset_id"], kind),
                )
            }
    target = None
    if secret is None or community is not None or credentials is not None or user is not None:
        target = Target(row["host"], row["port"], options, community, credentials, user, row["timeout_seconds"])
    return Dispatch(
        row["id"], row["asset_id"], row["adapter"], target,
        row["object_id"], row["generation"], row["timeout_seconds"], row["interval_seconds"],
        secret is not None, MappingProxyType(component_ids),
    )


def advance(conn: sqlite3.Connection, source_id: str, *, enable: bool) -> int | None:
    """The one generation step for change, enable and disable."""
    row = conn.execute(
        """
        UPDATE source_bindings SET generation = generation + 1, suspended = ?,
            restore_inhibited = CASE WHEN ? THEN 0 ELSE restore_inhibited END
        WHERE id = ? RETURNING generation
        """,
        (int(not enable), int(enable), source_id),
    ).fetchone()
    return int(row[0]) if row is not None else None


def checked_host(host: str, policy: Policy, *, adapter: str | None = None) -> str:
    try:
        canonical = checked_target(host, policy)
    except TargetRefused:
        raise write.MutationError("target_refused") from None
    if adapter == "bmc":
        address = ip_address(canonical)
        if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
    return canonical


def require_bmc_host(conn: sqlite3.Connection, host: str, source_id: str = "") -> None:
    if conn.execute(
        "SELECT 1 FROM reader_sources WHERE adapter = 'bmc' AND host = ? AND id <> ?", (host, source_id),
    ).fetchone() is not None:
        raise write.Conflict("bmc_host_in_use")


def require_engine(conn: sqlite3.Connection, options: Options, source_id: str = "") -> None:
    if isinstance(options, vault.SnmpV3Options) and conn.execute(
        """
        SELECT 1 FROM reader_sources
        WHERE adapter = 'snmp-switch-v3' AND json_extract(options_json, '$.engine_id') = ? AND id <> ?
        """,
        (options.engine_id, source_id),
    ).fetchone() is not None:
        raise write.Conflict("engine_in_use")


def require_asset(context: Context, asset_id: str, adapter: str) -> None:
    row = context.conn.execute(
        "SELECT kind FROM assets WHERE id = ? AND retired_at IS NULL", (asset_id,),
    ).fetchone()
    if row is None:
        raise write.Missing("Active asset not found")
    if asset_id in context.site_assets:
        raise write.Conflict("site_file_asset")
    if row["kind"] != ADAPTER_KINDS[adapter]:
        raise write.Conflict("asset_kind")


def credential_opens(conn: sqlite3.Connection, source_id: str, keys: vault.Vault) -> bool:
    dispatch = load_dispatch(conn, source_id, keys, for_probe=True)
    return dispatch is not None and dispatch.target is not None and dispatch.target.user is not None


def views(conn: sqlite3.Connection, keys: vault.Vault) -> list[ReaderSourceView]:
    return [
        ReaderSourceView(
            id=row["id"], asset_id=row["asset_id"], adapter=row["adapter"], host=row["host"], port=row["port"],
            identity=row["object_id"], options=options_of(row),
            interval_seconds=row["interval_seconds"], timeout_seconds=row["timeout_seconds"],
            freshness_seconds=row["freshness_seconds"], revision=row["revision"], enabled=eligible(row),
            restore_inhibited=bool(row["restore_inhibited"]), credential_set=bool(row["credential_set"]),
            credential_available=(
                credential_opens(conn, row["id"], keys) if row["adapter"] == "snmp-switch-v3" else None
            ),
            redfish_credential_set=bool(row["redfish_credential_set"]),
            ipmi_credential_set=bool(row["ipmi_credential_set"]),
        )
        for row in conn.execute(_VIEW + " ORDER BY r.id")
    ]


def bound_sources(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Reader sources with a binding, for the read views."""
    return conn.execute(
        """
        SELECT r.id, r.asset_id, r.adapter, r.freshness_seconds, b.object_id
        FROM reader_sources r JOIN source_bindings b ON b.id = r.id ORDER BY r.id
        """
    ).fetchall()


def clear_credential(conn: sqlite3.Connection, source_id: str) -> None:
    conn.execute("DELETE FROM reader_credentials WHERE source_id = ?", (source_id,))


def write_credential(
    context: Context, source_id: str, options: Options, credential: ReaderCredential | None,
) -> None:
    if credential is None:
        clear_credential(context.conn, source_id)
    else:
        if isinstance(credential, vault.SnmpV3Credential) != isinstance(options, vault.SnmpV3Options):
            raise ValueError("Credential does not match the reader options")
        if isinstance(credential, vault.SnmpV3Credential) and isinstance(options, vault.SnmpV3Options):
            try:
                stored = context.keys.seal(source_id, options.engine_id, credential)
            except vault.KeyUnavailable:
                raise write.Conflict("key_unavailable") from None
        else:
            stored = credential.model_dump_json(exclude_none=True)
        context.conn.execute(
            """
            INSERT INTO reader_credentials (source_id, secret_json) VALUES (?, ?)
            ON CONFLICT (source_id) DO UPDATE SET secret_json = excluded.secret_json
            """,
            (source_id, stored),
        )


def create(context: Context, draft: SourceCreate) -> tuple[str, str]:
    conn = context.conn
    host = checked_host(draft.host, context.policy, adapter=draft.adapter)
    if conn.execute("SELECT count(*) FROM reader_sources").fetchone()[0] >= SOURCE_LIMIT:
        raise write.Conflict("source_limit")
    if draft.adapter == "bmc":
        require_bmc_host(conn, host)
    require_engine(conn, draft.options)
    if draft.name is not None:
        edit = write.Edit(conn, context.actor, context.now, context.site["revision"] + 1)
        asset_id = write.create_asset(edit, write.AssetDraft(kind=ADAPTER_KINDS[draft.adapter], name=draft.name))
    else:
        assert draft.asset_id is not None
        asset_id = draft.asset_id
        require_asset(context, asset_id, draft.adapter)
        if conn.execute("SELECT 1 FROM reader_sources WHERE asset_id = ?", (asset_id,)).fetchone() is not None:
            raise write.Conflict("asset_has_source")
    source_id = PREFIX + token_hex(6)
    default = redfish.PORT if draft.adapter == "bmc" else snmp.PORT if draft.adapter in SNMP_COMPONENT_KINDS else None
    port = draft.port if default is None or "port" in draft.model_fields_set else default
    conn.execute(
        """
        INSERT INTO reader_sources (
            id, asset_id, adapter, host, port, options_json, interval_seconds, timeout_seconds, freshness_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_id, asset_id, draft.adapter, host, port, draft.options.model_dump_json(),
            draft.interval_seconds, draft.timeout_seconds, draft.freshness_seconds,
        ),
    )
    if draft.credential is not None:
        write_credential(context, source_id, draft.options, draft.credential)
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.create", source_id, asset_id, draft.adapter, credential_changed=draft.credential is not None,
    ))
    return source_id, asset_id


def change(context: Context, source_id: str, revision: int, draft: SourceUpdate) -> int:
    conn = context.conn
    row = source_row(conn, source_id)
    if row["revision"] != revision:
        raise Stale("Reader source changed")
    previous_options = options_of(row)
    current = {
        "host": row["host"], "port": row["port"], "options": previous_options,
        "interval_seconds": row["interval_seconds"], "timeout_seconds": row["timeout_seconds"],
        "freshness_seconds": row["freshness_seconds"],
    }
    credential_changed = "credential" in draft.model_fields_set
    if credential_changed:
        try:
            credential_check(row["adapter"], draft.credential)
        except ValueError as exc:
            raise write.MutationError(str(exc)) from None
    changes = {name: getattr(draft, name) for name in draft.model_fields_set - {"credential"}}
    try:
        settings = SourceSettings.model_validate({**current, **changes}, strict=False)
    except ValidationError:
        raise write.MutationError("Freshness must cover at least two intervals") from None
    try:
        options_check(row["adapter"], settings.options)
    except ValueError as exc:
        raise write.MutationError(str(exc)) from None
    if settings.options != previous_options and isinstance(settings.options, vault.SnmpV3Options):
        if draft.credential is None:
            raise write.MutationError("credential_required")
        require_engine(conn, settings.options, source_id)
    host = checked_host(settings.host, context.policy, adapter=row["adapter"])
    ipmi_port_changed = False
    if row["adapter"] == "bmc":
        require_bmc_host(conn, host, source_id)
        assert isinstance(settings.options, bmc.BmcOptions)
        assert isinstance(previous_options, bmc.BmcOptions)
        ipmi_port_changed = settings.options.ipmi_port != previous_options.ipmi_port
        if row["object_id"] is not None:
            try:
                bmc.selected_protocol(settings.options, row["object_id"])
            except ReaderFailure as error:
                raise write.Conflict(error.code) from None
    changed = tuple(sorted(name for name, value in changes.items() if current[name] != value))
    conn.execute(
        """
        UPDATE reader_sources SET host = ?, port = ?, options_json = ?, interval_seconds = ?,
            timeout_seconds = ?, freshness_seconds = ?, revision = revision + 1
        WHERE id = ?
        """,
        (
            host, settings.port, settings.options.model_dump_json(), settings.interval_seconds,
            settings.timeout_seconds, settings.freshness_seconds, source_id,
        ),
    )
    generation = advance(conn, source_id, enable=False)
    if credential_changed:
        write_credential(context, source_id, settings.options, draft.credential)
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.update", source_id, row["asset_id"], row["adapter"], changed=changed,
        target_changed=ipmi_port_changed or bool({"host", "port"} & set(changed)),
        credential_changed=credential_changed,
        generation=generation,
    ))
    return int(row["revision"]) + 1


def disable(context: Context, source_id: str) -> int:
    row = source_row(context.conn, source_id)
    if not eligible(row):
        raise write.Conflict("not_enabled")
    generation = advance(context.conn, source_id, enable=False)
    assert generation is not None
    audit.append(context.conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.disable", source_id, row["asset_id"], row["adapter"], generation=generation,
    ))
    return generation


def delete(context: Context, source_id: str) -> None:
    conn = context.conn
    row = source_row(conn, source_id)
    conn.execute("DELETE FROM observations WHERE source_id = ?", (source_id,))
    conn.execute("DELETE FROM source_bindings WHERE id = ?", (source_id,))
    clear_credential(conn, source_id)
    conn.execute("DELETE FROM reader_sources WHERE id = ?", (source_id,))
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.delete", source_id, row["asset_id"], row["adapter"],
    ))


def load_probe(
    context: Context, source_id: str, *, revision: int | None, identity: str | None, enable: bool,
) -> Probe:
    """The check step of discover and enable: everything decided before the device is read.

    The probe's identity is the one an enable requires, or for discover the bound one, if any.
    """
    row = source_row(context.conn, source_id)
    if revision is not None and row["revision"] != revision:
        raise Stale("Reader source changed")
    if eligible(row):
        raise write.Conflict("already_enabled")
    if row["retired_at"] is not None:
        raise write.Conflict("asset_unavailable")
    if row["asset_id"] in context.site_assets:
        raise write.Conflict("site_file_asset")
    checked_host(row["host"], context.policy)
    dispatch = load_dispatch(context.conn, source_id, context.keys, for_probe=True)
    assert dispatch is not None
    if dispatch.adapter in SNMP_COMPONENT_KINDS and not dispatch.credential_set:
        raise write.Conflict("credential_missing")
    if dispatch.target is None:
        raise write.Conflict("credential_unavailable")
    required = row["object_id"]
    if enable:
        bound = row["object_id"]
        if bound is None and identity is None:
            raise write.Conflict("identity_unconfirmed")
        if bound is not None and identity is not None and identity != bound:
            raise write.Conflict("identity_mismatch")
        required = bound if bound is not None else identity
        if dispatch.adapter == "bmc":
            assert required is not None
            failure = bmc.enable_failure(dispatch.target, required)
            if failure is not None:
                raise write.Conflict(failure)
    return Probe(
        source_id, row["asset_id"], row["adapter"], dispatch.target,
        row["revision"], row["generation"], required, row["timeout_seconds"],
    )


def enable(context: Context, probe: Probe, found: Found) -> tuple[int, write.Discovery]:
    """The write step of enable. It lands only what the check saw, or nothing."""
    conn = context.conn
    row = source_row(conn, probe.source_id)
    if row["revision"] != probe.revision or row["generation"] != probe.generation:
        raise Stale("Reader source changed")
    if eligible(row):
        raise write.Conflict("already_enabled")
    if row["retired_at"] is not None:
        raise write.Conflict("asset_unavailable")
    if row["asset_id"] in context.site_assets:
        raise write.Conflict("site_file_asset")
    identity = probe.identity
    if identity is None or identity not in found.identities:
        raise write.Conflict("identity_mismatch")
    adapters = [name for name, device in ADAPTER_KINDS.items() if device == ADAPTER_KINDS[row["adapter"]]]
    if conn.execute(
        f"""
        SELECT 1 FROM source_bindings b JOIN reader_sources r ON r.id = b.id
        WHERE r.adapter IN ({", ".join("?" * len(adapters))}) AND b.object_id = ? AND b.id <> ?
        """,
        (*adapters, identity, probe.source_id),
    ).fetchone() is not None:
        raise write.Conflict("identity_in_use")
    discovery = write.Discovery()
    kind = SNMP_COMPONENT_KINDS.get(probe.adapter)
    if kind is not None:
        edit = write.Edit(conn, context.actor, context.now, context.site["revision"] + 1)
        discovery = write.discover_components(edit, probe.asset_id, found.components, (kind,))
    pinned = row["binding_id"] is None
    if pinned:
        conn.execute(
            "INSERT INTO source_bindings (id, asset_id, object_id) VALUES (?, ?, ?)",
            (probe.source_id, row["asset_id"], identity),
        )
        generation = 1
    else:
        advanced = advance(conn, probe.source_id, enable=True)
        assert advanced is not None
        generation = advanced
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.enable", probe.source_id, row["asset_id"], row["adapter"], generation=generation,
        identity_pinned=pinned, created_components=discovery.created, adopted_components=discovery.adopted,
        missing=discovery.missing, inventory_revision=discovery.revision,
    ))
    return generation, discovery
