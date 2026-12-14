import json
import os
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field, TypeAdapter, model_validator

from hub.audit import write as audit
from hub.db import MIGRATIONS, connect, require_site, transaction
from hub.demo import VolumeUnavailable
from hub.models import ID, Label, Mode, SourceKind, StrictModel, stamp
from hub.readers.fixture import PortSample, SwitchSample, encode_sample

SITE_LIMIT = 64 * 1024
SNAPSHOT_LIMIT = 1024 * 1024
SOURCE_ID: TypeAdapter[str] = TypeAdapter(ID)
OPERATOR: TypeAdapter[str] = TypeAdapter(Label)


class LiveEntry(StrictModel):
    id: ID
    adapter: Literal["switch-snapshot"]
    asset_id: ID
    identity: Label
    ports: tuple[ID, ...] = Field(min_length=1, max_length=1024)
    freshness_seconds: int = Field(ge=3600, le=2_592_000)
    future_tolerance_seconds: int = Field(ge=0, le=300)

    @property
    def object_id(self) -> str:
        return self.identity

    @model_validator(mode="after")
    def unique_ports(self) -> "LiveEntry":
        if len(set(self.ports)) != len(self.ports):
            raise ValueError("Duplicate source port")
        # The prefix belongs to reader sources, so the two kinds never share a binding.
        if self.id.startswith("rs-"):
            raise ValueError("Site file source IDs must not start with rs-")
        return self


class SiteFile(StrictModel):
    format: Literal["portsnplugs.live-site/1"]
    site_id: ID
    name: Label
    sources: tuple[LiveEntry, ...] = Field(max_length=64)

    @model_validator(mode="after")
    def unique_sources(self) -> "SiteFile":
        size = len(self.sources)
        if (
            len({entry.id for entry in self.sources}) != size
            or len({entry.asset_id for entry in self.sources}) != size
            or len({entry.identity for entry in self.sources}) != size
        ):
            raise ValueError("Duplicate source ID, asset or identity")
        return self


@dataclass(frozen=True)
class SiteSource:
    entry: LiveEntry
    digest: str


@dataclass(frozen=True)
class LiveSite:
    site_id: str
    name: str
    sources: dict[str, SiteSource]


@dataclass(frozen=True)
class LiveVolume:
    site: LiveSite

    @property
    def profile(self) -> str:
        return f"live:{self.site.site_id}"

    def verify(self, conn: sqlite3.Connection) -> sqlite3.Row:
        if conn.execute("PRAGMA user_version").fetchone()[0] != len(MIGRATIONS):
            raise VolumeUnavailable("Unsupported or uninitialized live schema")
        try:
            return require_site(conn, self.site.site_id, self.profile)
        except ValueError as exc:
            raise VolumeUnavailable(str(exc)) from exc


@dataclass(frozen=True)
class ReadSource:
    id: str
    asset_id: str
    object_id: str
    kind: SourceKind
    mode: Mode
    capability: Literal["fixture", "snapshot", "reader"]
    freshness_seconds: int
    digest: str | None = None
    ports: tuple[str, ...] | None = None


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def load_site(path: Path) -> LiveSite:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError("Site file must be a regular file without group or world write permission")
        raw = file.read(SITE_LIMIT + 1)
    if len(raw) > SITE_LIMIT:
        raise ValueError("Site file exceeds 64 KiB")
    try:
        parsed = json.loads(raw, object_pairs_hook=unique_keys)
        settings = SiteFile.model_validate_json(raw, strict=True)
    except (ValueError, RecursionError):
        raise ValueError("Invalid site file or unsupported adapter") from None
    sources = {}
    for entry, raw_entry in zip(settings.sources, parsed["sources"], strict=True):
        canonical = json.dumps(
            {"site_id": settings.site_id, "source": raw_entry},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode()
        sources[entry.id] = SiteSource(entry, sha256(canonical).hexdigest())
    return LiveSite(settings.site_id, settings.name, sources)


def asset(conn: sqlite3.Connection, asset_id: str | None) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT id, kind, retired_at FROM assets WHERE id = ?", (asset_id,)
    ).fetchone()
    return row


def active_switch(row: sqlite3.Row | None) -> bool:
    return row is not None and row["kind"] == "switch" and row["retired_at"] is None


def active_ports(conn: sqlite3.Connection, asset_id: str, ports: tuple[str, ...]) -> bool:
    available = {
        row["id"] for row in conn.execute(
            "SELECT id FROM components WHERE asset_id = ? AND kind = 'port' AND retired_at IS NULL",
            (asset_id,),
        )
    }
    return available.issuperset(ports)


def same_association(entry: LiveEntry | ReadSource, binding: sqlite3.Row) -> bool:
    return (binding["asset_id"], binding["object_id"]) == (entry.asset_id, entry.object_id)


def live_eligible(
    conn: sqlite3.Connection, entry: LiveEntry | ReadSource, digest: str, binding: sqlite3.Row | None,
) -> bool:
    return (
        binding is not None and not binding["suspended"] and not binding["restore_inhibited"]
        and same_association(entry, binding)
        and binding["manifest_digest"] == digest
        and active_switch(asset(conn, entry.asset_id))
        and entry.ports is not None and active_ports(conn, entry.asset_id, entry.ports)
    )


def reconcile(conn: sqlite3.Connection, site: LiveSite, actor: audit.Actor, now: datetime) -> set[str]:
    drifted = []
    for binding in conn.execute(
        "SELECT * FROM source_bindings WHERE manifest_digest IS NOT NULL AND suspended = 0 ORDER BY id"
    ):
        source = site.sources.get(binding["id"])
        if (
            source is None or binding["manifest_digest"] != source.digest
            or not same_association(source.entry, binding)
        ):
            drifted.append(binding)
    # The site file wins: a reader source whose asset the file now names is suspended.
    named = {source.entry.asset_id for source in site.sources.values()}
    drifted.extend(
        binding for binding in conn.execute(
            """
            SELECT b.* FROM source_bindings b JOIN reader_sources r ON r.id = b.id
            WHERE b.manifest_digest IS NULL AND b.suspended = 0 ORDER BY b.id
            """
        )
        if binding["asset_id"] in named
    )
    if drifted:
        conn.executemany(
            "UPDATE source_bindings SET suspended = 1, generation = generation + 1 WHERE id = ?",
            [(row["id"],) for row in drifted],
        )
        audit.append(conn, actor, now, audit.DriftEvent(
            tuple(row["id"] for row in drifted),
            tuple(sorted({row["asset_id"] for row in drifted if asset(conn, row["asset_id"]) is not None})),
        ))
    return {row["id"] for row in drifted}


@dataclass(frozen=True)
class Refused:
    code: audit.CommissionCode | audit.SnapshotCode


def binding_for(conn: sqlite3.Connection, source_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute("SELECT * FROM source_bindings WHERE id = ?", (source_id,)).fetchone()
    return row


def commission_code(
    conn: sqlite3.Connection, source: SiteSource | None, binding: sqlite3.Row | None,
    target: sqlite3.Row | None, drifted: bool,
) -> audit.CommissionCode | None:
    if source is None:
        return "unknown_source"
    if binding is not None and not same_association(source.entry, binding):
        return "association_changed"
    if not active_switch(target):
        return "asset_unavailable"
    if not active_ports(conn, source.entry.asset_id, source.entry.ports):
        return "port_unavailable"
    if drifted:
        return "drift_suspended"
    if (
        binding is not None and binding["manifest_digest"] == source.digest
        and not binding["suspended"] and not binding["restore_inhibited"]
    ):
        return "already_active"
    return None


def commission(database: Path, path: Path, source_id: str, operator: str, now: datetime) -> Refused | None:
    source_id = SOURCE_ID.validate_python(source_id)
    actor = audit.host_actor(OPERATOR.validate_python(operator))
    with closing(connect(database)) as conn, transaction(conn, write=True):
        site = load_site(path)
        LiveVolume(site).verify(conn)
        drifted = reconcile(conn, site, actor, now)
        source = site.sources.get(source_id)
        binding = binding_for(conn, source_id)
        asset_id = source.entry.asset_id if source else binding["asset_id"] if binding else None
        target = asset(conn, asset_id)
        code = commission_code(conn, source, binding, target, source_id in drifted)
        if code is not None:
            audit.append(conn, actor, now, audit.CommissionEvent(
                source_id, target["id"] if target else None, "refused", code,
            ))
            return Refused(code)
        assert source is not None
        if binding is None:
            conn.execute(
                "INSERT INTO source_bindings (id, asset_id, object_id, manifest_digest) VALUES (?, ?, ?, ?)",
                (source_id, source.entry.asset_id, source.entry.identity, source.digest),
            )
        else:
            conn.execute(
                """
                UPDATE source_bindings
                SET manifest_digest = ?, suspended = 0, restore_inhibited = 0, generation = generation + 1
                WHERE id = ?
                """,
                (source.digest, source_id),
            )
        commissioned = binding_for(conn, source_id)
        if commissioned is None or not live_eligible(conn, source.entry, source.digest, commissioned):
            raise sqlite3.IntegrityError("Commission produced an ineligible binding")
        audit.append(conn, actor, now, audit.CommissionEvent(
            source_id, source.entry.asset_id, "accepted", None, commissioned["generation"], source.digest,
        ))
    return None


class SnapshotFile(StrictModel):
    format: Literal["portsnplugs.switch-snapshot/1"]
    source_id: ID
    identity: Label
    captured_at: AwareDatetime | None
    provenance: Label
    ports: tuple[PortSample, ...] = Field(max_length=1024)

    @model_validator(mode="after")
    def bounded_ports(self) -> "SnapshotFile":
        if len({port.id for port in self.ports}) != len(self.ports):
            raise ValueError("Duplicate snapshot port")
        if any(len(port.vlans) > 4094 or len(port.macs) > 4096 for port in self.ports):
            raise ValueError("Too many VLAN or MAC entries")
        return self


def validate_snapshot(
    raw: bytes, entry: LiveEntry, previous: sqlite3.Row | None, now: datetime,
) -> SnapshotFile | audit.SnapshotCode:
    if len(raw) > SNAPSHOT_LIMIT:
        return "too_large"
    try:
        json.loads(raw, object_pairs_hook=unique_keys)
        snapshot = SnapshotFile.model_validate_json(raw, strict=True)
        if snapshot.captured_at is not None:
            snapshot = snapshot.model_copy(update={"captured_at": snapshot.captured_at.astimezone(UTC)})
    except (ValueError, RecursionError, OverflowError):
        return "invalid_snapshot"
    if snapshot.source_id != entry.id:
        return "source_mismatch"
    if snapshot.identity != entry.identity:
        return "identity_mismatch"
    if not set(entry.ports).issuperset(port.id for port in snapshot.ports):
        return "unmapped_port"
    if previous is not None and now < datetime.fromisoformat(previous["clock_high_water_at"]):
        return "clock_behind"
    if snapshot.captured_at is None:
        return snapshot if previous is None else "undated_replacement"
    if snapshot.captured_at > now + timedelta(seconds=entry.future_tolerance_seconds):
        return "future_capture"
    if (
        previous is not None and previous["sample_at"] is not None
        and snapshot.captured_at <= datetime.fromisoformat(previous["sample_at"])
    ):
        return "not_newer"
    return snapshot


def prepare_snapshot(
    conn: sqlite3.Connection, source: SiteSource | None, binding: sqlite3.Row | None,
    drifted: bool, raw: bytes, now: datetime,
) -> SnapshotFile | audit.SnapshotCode:
    if source is None:
        return "unknown_source"
    if binding is None:
        return "not_commissioned"
    if drifted:
        return "drift_suspended"
    if not live_eligible(conn, source.entry, source.digest, binding):
        return "ineligible"
    previous = conn.execute(
        "SELECT sample_at, clock_high_water_at FROM observations WHERE source_id = ?", (source.entry.id,)
    ).fetchone()
    return validate_snapshot(raw, source.entry, previous, now)


def import_snapshot(
    database: Path, path: Path, source_id: str, operator: str, capture: Path, now: datetime,
) -> Refused | None:
    source_id = SOURCE_ID.validate_python(source_id)
    actor = audit.host_actor(OPERATOR.validate_python(operator))
    with capture.open("rb") as file:
        raw = file.read(SNAPSHOT_LIMIT + 1)
    with closing(connect(database)) as conn, transaction(conn, write=True):
        site = load_site(path)
        LiveVolume(site).verify(conn)
        drifted = reconcile(conn, site, actor, now)
        source = site.sources.get(source_id)
        binding = binding_for(conn, source_id)
        snapshot = prepare_snapshot(conn, source, binding, source_id in drifted, raw, now)
        if isinstance(snapshot, str):
            asset_id = source.entry.asset_id if source else binding["asset_id"] if binding else None
            target = asset(conn, asset_id)
            audit.append(conn, actor, now, audit.SnapshotEvent(
                source_id, target["id"] if target else None, "refused", snapshot,
            ))
            return Refused(snapshot)
        assert source is not None and binding is not None
        captured_at = stamp(snapshot.captured_at) if snapshot.captured_at is not None else None
        # Validation rejected a clock behind the previous high-water mark.
        collected_at = stamp(now)
        conn.execute(
            """
            INSERT OR REPLACE INTO observations (
                source_id, generation, last_attempt_at, clock_high_water_at, collected_at, sample_at, sample_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_id, binding["generation"], collected_at, collected_at, collected_at, captured_at,
                encode_sample(SwitchSample(kind="switch", ports=snapshot.ports), snapshot.provenance),
            ),
        )
        audit.append(conn, actor, now, audit.SnapshotEvent(
            source_id, source.entry.asset_id, "accepted", None, binding["generation"],
            snapshot.captured_at, sha256(raw).hexdigest(),
        ))
    return None
