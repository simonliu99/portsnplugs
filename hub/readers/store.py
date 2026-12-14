"""Reader source configuration and the bindings it owns.

Every change to a source goes through this module. An edit leaves the source disabled, and
`change`, `enable` and `disable` advance the binding generation through `advance`, so a read
dispatched before a change can never store its result after it (`hub/readers/refresh.py`).
"""

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from secrets import token_hex
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator

from hub.audit import write as audit
from hub.inventory import write
from hub.models import ID, Label
from hub.readers import nut
from hub.readers.device import Found, Reader, Target
from hub.readers.egress import Policy, TargetRefused, checked_target

Adapter = Literal["nut", "snmp-sentry", "snmp-switch"]
DeviceKind = Literal["switch", "pdu", "ups"]
ADAPTER_KINDS: dict[str, DeviceKind] = {"nut": "ups", "snmp-sentry": "pdu", "snmp-switch": "switch"}
READERS: dict[str, Reader] = {"nut": nut.read}
SOURCE_LIMIT = 64
PREFIX = "rs-"
DeviceText = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[\x20-\x7e]{1,64}$")]
Host = Annotated[str, StringConstraints(min_length=1, max_length=64)]
Port = Annotated[int, Field(ge=1, le=65535)]
Interval = Annotated[int, Field(ge=30, le=600)]
Timeout = Annotated[int, Field(ge=1, le=60)]
Freshness = Annotated[int, Field(ge=60, le=86400)]
_SOURCE = """
    SELECT r.*, a.kind AS asset_kind, a.retired_at, b.id AS binding_id, b.object_id, b.generation,
        b.suspended, b.restore_inhibited
    FROM reader_sources r JOIN assets a ON a.id = r.asset_id
    LEFT JOIN source_bindings b ON b.id = r.id
"""


class Stale(write.MutationError):
    status = 412


class SourceSettings(write.EditInput):
    host: Host
    port: Port = nut.PORT
    options: nut.NutOptions
    interval_seconds: Interval = 60
    timeout_seconds: Timeout = 10
    freshness_seconds: Freshness = 300

    @model_validator(mode="after")
    def freshness_covers_two_intervals(self) -> "SourceSettings":
        if self.freshness_seconds < 2 * self.interval_seconds:
            raise ValueError("Freshness must cover at least two intervals")
        return self


class SourceCreate(SourceSettings):
    adapter: Literal["nut"]
    name: Label | None = None
    asset_id: ID | None = None

    @model_validator(mode="after")
    def one_asset(self) -> "SourceCreate":
        if (self.name is None) == (self.asset_id is None):
            raise ValueError("Supply exactly one of name and asset_id")
        return self


class SourceUpdate(write.EditInput):
    host: Host | None = None
    port: Port | None = None
    options: nut.NutOptions | None = None
    interval_seconds: Interval | None = None
    timeout_seconds: Timeout | None = None
    freshness_seconds: Freshness | None = None

    @model_validator(mode="after")
    def some_change(self) -> "SourceUpdate":
        if not self.model_fields_set or any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("Supply at least one setting")
        return self


class ReaderSourceView(BaseModel):
    id: str
    asset_id: str
    adapter: Adapter
    host: str
    port: int
    identity: str | None
    options: nut.NutOptions
    interval_seconds: int
    timeout_seconds: int
    freshness_seconds: int
    revision: int
    enabled: bool
    restore_inhibited: bool


@dataclass(frozen=True)
class Context:
    conn: sqlite3.Connection
    actor: audit.Actor
    now: datetime
    site: sqlite3.Row
    site_assets: frozenset[str]
    policy: Policy


@dataclass(frozen=True)
class Dispatch:
    """Everything one scheduled read uses, read in one transaction at one generation."""

    source_id: str
    asset_id: str
    adapter: str
    target: Target
    identity: str
    generation: int
    timeout_seconds: int
    interval_seconds: int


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


def target_of(row: sqlite3.Row) -> Target:
    return Target(row["host"], row["port"], nut.NutOptions.model_validate_json(row["options_json"]))


def source_row(conn: sqlite3.Connection, source_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = conn.execute(_SOURCE + " WHERE r.id = ?", (source_id,)).fetchone()
    if row is None:
        raise write.Missing("Reader source not found")
    return row


def load_dispatch(conn: sqlite3.Connection, source_id: str) -> Dispatch | None:
    row = conn.execute(_SOURCE + " WHERE r.id = ?", (source_id,)).fetchone()
    if row is None or not eligible(row):
        return None
    return Dispatch(
        row["id"], row["asset_id"], row["adapter"], target_of(row), row["object_id"], row["generation"],
        row["timeout_seconds"], row["interval_seconds"],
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


def checked_host(host: str, policy: Policy) -> str:
    try:
        return checked_target(host, policy)
    except TargetRefused:
        raise write.MutationError("target_refused") from None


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


def views(conn: sqlite3.Connection) -> list[ReaderSourceView]:
    return [
        ReaderSourceView(
            id=row["id"], asset_id=row["asset_id"], adapter=row["adapter"], host=row["host"], port=row["port"],
            identity=row["object_id"], options=nut.NutOptions.model_validate_json(row["options_json"]),
            interval_seconds=row["interval_seconds"], timeout_seconds=row["timeout_seconds"],
            freshness_seconds=row["freshness_seconds"], revision=row["revision"], enabled=eligible(row),
            restore_inhibited=bool(row["restore_inhibited"]),
        )
        for row in conn.execute(_SOURCE + " ORDER BY r.id")
    ]


def bound_sources(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Reader sources with a binding, for the read views."""
    return conn.execute(
        """
        SELECT r.id, r.asset_id, r.adapter, r.freshness_seconds, b.object_id
        FROM reader_sources r JOIN source_bindings b ON b.id = r.id ORDER BY r.id
        """
    ).fetchall()


def create(context: Context, draft: SourceCreate) -> tuple[str, str]:
    conn = context.conn
    host = checked_host(draft.host, context.policy)
    if conn.execute("SELECT count(*) FROM reader_sources").fetchone()[0] >= SOURCE_LIMIT:
        raise write.Conflict("source_limit")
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
    conn.execute(
        """
        INSERT INTO reader_sources (
            id, asset_id, adapter, host, port, options_json, interval_seconds, timeout_seconds, freshness_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_id, asset_id, draft.adapter, host, draft.port, draft.options.model_dump_json(),
            draft.interval_seconds, draft.timeout_seconds, draft.freshness_seconds,
        ),
    )
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.create", source_id, asset_id, draft.adapter,
    ))
    return source_id, asset_id


def change(context: Context, source_id: str, revision: int, draft: SourceUpdate) -> int:
    conn = context.conn
    row = source_row(conn, source_id)
    if row["revision"] != revision:
        raise Stale("Reader source changed")
    current = {
        "host": row["host"], "port": row["port"], "options": nut.NutOptions.model_validate_json(row["options_json"]),
        "interval_seconds": row["interval_seconds"], "timeout_seconds": row["timeout_seconds"],
        "freshness_seconds": row["freshness_seconds"],
    }
    changes = {name: getattr(draft, name) for name in draft.model_fields_set}
    try:
        settings = SourceSettings.model_validate({**current, **changes}, strict=False)
    except ValidationError:
        raise write.MutationError("Freshness must cover at least two intervals") from None
    host = checked_host(settings.host, context.policy)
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
    audit.append(conn, context.actor, context.now, audit.ReaderSourceEvent(
        "reader_source.update", source_id, row["asset_id"], row["adapter"], changed=changed,
        target_changed=bool({"host", "port"} & set(changed)), generation=generation,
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
    host = checked_host(row["host"], context.policy)
    required = row["object_id"]
    if enable:
        bound = row["object_id"]
        if bound is None and identity is None:
            raise write.Conflict("identity_unconfirmed")
        if bound is not None and identity is not None and identity != bound:
            raise write.Conflict("identity_mismatch")
        required = bound if bound is not None else identity
    return Probe(
        source_id, row["asset_id"], row["adapter"], Target(host, row["port"], target_of(row).options),
        row["revision"], row["generation"], required, row["timeout_seconds"],
    )


def enable(context: Context, probe: Probe, found: Found) -> int:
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
    if conn.execute(
        """
        SELECT 1 FROM source_bindings b JOIN reader_sources r ON r.id = b.id
        WHERE r.adapter = ? AND b.object_id = ? AND b.id <> ?
        """,
        (row["adapter"], identity, probe.source_id),
    ).fetchone() is not None:
        raise write.Conflict("identity_in_use")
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
        identity_pinned=pinned, missing=0,
    ))
    return generation
