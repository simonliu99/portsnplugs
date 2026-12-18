import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Generic, Literal, TypeVar

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, PrivateAttr

from hub.auth.http import AuthHTTP, ReadAccess
from hub.inventory.write import component_order
from hub.live import ReadSource, live_eligible
from hub.models import AssetKind, Mode, SourceKind
from hub.readers.fixture import (
    AdminState,
    BmcSample,
    FilesystemSample,
    MetricsSample,
    ObservedSwitchSample,
    PduSample,
    Sample,
    UpsSample,
)
from hub.readers.refresh import Clock

T = TypeVar("T")
Quality = Literal["fresh", "stale", "unknown", "uncertain", "mismatch"]
Identity = Literal["verified", "mismatch", "unknown", "attested"]
ReasonCode = Literal[
    "certificate_mismatch", "identity_mismatch", "time_uncertain", "awaiting_observation",
    "read_failed", "capture_time_unknown", "expired",
]
_REASONS: dict[ReasonCode, str] = {
    "certificate_mismatch": "Redfish certificate mismatch",
    "identity_mismatch": "Source identity mismatch",
    "time_uncertain": "Observation time is uncertain",
    "awaiting_observation": "Waiting for an observation",
    "read_failed": "Source read failed",
    "capture_time_unknown": "Snapshot capture time is unknown",
    "expired": "Observation has expired",
}


@dataclass(frozen=True)
class Catalog:
    sources: tuple[ReadSource, ...]
    grafana_url: str | None


class Value(BaseModel, Generic[T]):
    value: T | None
    unit: str | None
    reason: str | None


def value(item: T | None, unit: str | None = None, reason: str = "Not observed") -> Value[T]:
    return Value(value=item, unit=unit, reason=reason if item is None else None)


class Site(BaseModel):
    id: str
    name: str
    description: str
    revision: int


class AssetSummary(BaseModel):
    id: str
    name: str
    kind: AssetKind


class Endpoint(BaseModel):
    asset: AssetSummary
    component_id: str
    component_label: str


class VerifiedLink(BaseModel):
    id: str
    kind: Literal["ethernet", "power_feed"]
    a: Endpoint
    b: Endpoint
    source: str
    verifier: str
    verified_at: datetime
    revision: int
    source_revision: str | None
    imported: bool


class SourceState(BaseModel):
    id: str
    asset_id: str
    kind: SourceKind
    mode: Mode
    capability: Literal["fixture", "snapshot", "reader"]
    identity: Identity
    quality: Quality
    provenance: str | None
    reason: str | None
    sample_at: datetime | None
    collected_at: datetime | None
    last_attempt_at: datetime | None
    failure: str | None
    _reason_code: ReasonCode | None = PrivateAttr(default=None)

    @property
    def reason_code(self) -> ReasonCode | None:
        return self._reason_code


class Reading(BaseModel):
    sample: Sample
    provenance: str


class Port(BaseModel):
    id: str
    label: str
    admin_state: Value[AdminState]
    speed: Value[int]
    vlans: Value[tuple[int, ...]]
    macs: Value[tuple[str, ...]]
    link: VerifiedLink | None


class Lag(BaseModel):
    id: str
    label: str
    member_ids: tuple[str, ...]


class SwitchView(BaseModel):
    asset: AssetSummary
    observation: SourceState | None
    ports: list[Port]
    lags: list[Lag]


class Outlet(BaseModel):
    id: str
    label: str
    energized: Value[bool]
    link: VerifiedLink | None


class Bank(BaseModel):
    id: str
    label: str
    outlets: list[Outlet]


class PduView(BaseModel):
    asset: AssetSummary
    observation: SourceState | None
    banks: list[Bank]


class UpsView(BaseModel):
    asset: AssetSummary
    observation: SourceState | None
    state: Value[str]
    charge: Value[float]
    load: Value[float]
    runtime: Value[int]


class BmcView(BaseModel):
    observation: SourceState
    power: Value[str]
    health: Value[str]


class NodeView(BaseModel):
    asset: AssetSummary
    observation: SourceState | None
    cpu: Value[float]
    memory: Value[int]
    filesystems: Value[tuple[FilesystemSample, ...]]
    bmc: BmcView | None
    grafana_url: str | None
    switches: list[SwitchView]
    pdus: list[PduView]


class Networking(BaseModel):
    site: Site
    switches: list[SwitchView]


class Power(BaseModel):
    site: Site
    pdus: list[PduView]
    ups: list[UpsView]


class Nodes(BaseModel):
    site: Site
    nodes: list[AssetSummary]


class NodeDetail(BaseModel):
    site: Site
    node: NodeView


class Sources(BaseModel):
    site: Site
    sources: list[SourceState]


def read_time(row: sqlite3.Row | None, key: str) -> datetime | None:
    return datetime.fromisoformat(row[key]) if row is not None and row[key] else None


def interpret(
    source: ReadSource, row: sqlite3.Row | None, now: datetime
) -> tuple[SourceState, Sample | None]:
    attempt = read_time(row, "last_attempt_at")
    collected = read_time(row, "collected_at")
    sampled = read_time(row, "sample_at")
    failure: str | None = row["failure"] if row else None
    reading = Reading.model_validate_json(row["sample_json"]) if row and row["sample_json"] else None
    expiry = timedelta(seconds=source.freshness_seconds)

    identity: Identity = "unknown"
    if row is not None and row["identity_mismatch"]:
        identity = "mismatch"
    elif reading is not None:
        identity = "attested" if source.capability == "snapshot" else "verified"
    quality: Quality = "unknown"
    reason: ReasonCode | None = None
    if failure == "certificate_mismatch":
        quality, reason = "mismatch", "certificate_mismatch"
    elif failure == "identity_mismatch":
        quality, reason = "mismatch", "identity_mismatch"
    elif (row and row["time_uncertain"]) or (attempt and now < attempt) or (
        collected and now < collected
    ):
        quality, reason = "uncertain", "time_uncertain"
    elif reading is None:
        reason = "awaiting_observation" if failure is None else "read_failed"
    elif failure:
        quality, reason = "stale", "read_failed"
    elif source.mode == "captured_snapshot" and sampled is None:
        reason = "capture_time_unknown"
    elif (collected and now - collected > expiry) or (sampled and now - sampled > expiry):
        quality, reason = "stale", "expired"
    else:
        quality = "fresh"
    state = SourceState(
        id=source.id, asset_id=source.asset_id, kind=source.kind, mode=source.mode,
        capability=source.capability, identity=identity, quality=quality,
        provenance=reading.provenance if reading else None, reason=_REASONS[reason] if reason else None,
        sample_at=sampled, collected_at=collected, last_attempt_at=attempt, failure=failure,
    )
    state._reason_code = reason
    return state, reading.sample if reading else None


class Snapshot:
    def __init__(
        self, conn: sqlite3.Connection, catalog: Catalog, now: datetime, site: sqlite3.Row
    ) -> None:
        self.catalog = catalog
        self.site = Site.model_validate(dict(site))
        self.assets = {
            row["id"]: AssetSummary.model_validate(dict(row))
            for row in conn.execute(
                "SELECT id, kind, name FROM assets WHERE retired_at IS NULL ORDER BY name, id"
            )
        }
        self.parts: dict[str, dict[str, sqlite3.Row]] = {asset_id: {} for asset_id in self.assets}
        for row in sorted(conn.execute("SELECT * FROM components WHERE retired_at IS NULL"), key=component_order):
            if row["asset_id"] in self.parts:
                self.parts[row["asset_id"]][row["id"]] = row
        self.members: dict[tuple[str, str], list[str]] = {}
        for row in conn.execute(
            """
            SELECT l.* FROM lag_members l JOIN components c
                ON c.asset_id = l.asset_id AND c.id = l.port_id
            WHERE c.retired_at IS NULL ORDER BY l.port_id
            """
        ):
            self.members.setdefault((row["asset_id"], row["lag_id"]), []).append(row["port_id"])
        self.links: dict[tuple[str, str], VerifiedLink] = {}
        for row in conn.execute("SELECT * FROM links WHERE ended_at IS NULL"):
            if row["a_asset"] not in self.assets or row["b_asset"] not in self.assets:
                continue
            a = self.endpoint(row["a_asset"], row["a_component"])
            b = self.endpoint(row["b_asset"], row["b_component"])
            link = VerifiedLink(
                id=row["id"], kind=row["kind"], a=a, b=b, source=row["verification_source"],
                verifier=row["verifier_label"], verified_at=row["verified_at"],
                revision=row["revision"], source_revision=row["source_revision"],
                imported=row["verifier_kind"] == "imported",
            )
            self.links[(a.asset.id, a.component_id)] = link
            self.links[(b.asset.id, b.component_id)] = link

        bindings = {
            row["id"]: row for row in conn.execute(
                """
                SELECT b.id, b.asset_id, b.object_id, b.suspended, b.restore_inhibited, b.manifest_digest, o.*
                FROM source_bindings b LEFT JOIN observations o
                    ON o.source_id = b.id AND o.generation = b.generation
                WHERE NOT b.suspended AND NOT b.restore_inhibited
                """
            )
        }
        self.observations: dict[tuple[str, str], tuple[SourceState, Sample | None]] = {}
        for source in catalog.sources:
            row = bindings.get(source.id)
            if row is None or source.asset_id not in self.assets:
                continue
            if source.digest is not None:
                if not live_eligible(conn, source, source.digest, row):
                    continue
            elif (row["asset_id"], row["object_id"]) != (source.asset_id, source.object_id):
                continue
            self.observations[(source.asset_id, source.kind)] = interpret(
                source, row if row["source_id"] else None, now
            )

    def endpoint(self, asset_id: str, component_id: str) -> Endpoint:
        return Endpoint(
            asset=self.assets[asset_id], component_id=component_id,
            component_label=self.parts[asset_id][component_id]["label"],
        )

    def observation(self, asset: AssetSummary) -> tuple[SourceState | None, Sample | None]:
        key = (asset.id, "metrics" if asset.kind == "node" else asset.kind)
        return self.observations.get(key, (None, None))

    def switches(self, node_id: str | None = None) -> list[SwitchView]:
        result = []
        for asset in self.assets.values():
            if asset.kind != "switch":
                continue
            observation, sample = self.observation(asset)
            samples = {port.id: port for port in sample.ports} if isinstance(sample, ObservedSwitchSample) else {}
            ports, lags = [], []
            for part in self.parts[asset.id].values():
                identity = part["id"]
                if part["kind"] == "lag":
                    members = tuple(self.members.get((asset.id, identity), []))
                    lags.append(Lag(id=identity, label=part["label"], member_ids=members))
                if part["kind"] != "port":
                    continue
                link = self.links.get((asset.id, identity))
                if node_id is not None and (link is None or link.b.asset.id != node_id):
                    continue
                port = samples.get(identity)
                ports.append(Port(
                    id=identity, label=part["label"], link=link,
                    admin_state=value(port.admin_state if port else None),
                    speed=value(port.speed_mbps if port else None, "Mbps"),
                    vlans=value(port.vlans if port else None), macs=value(port.macs if port else None),
                ))
            if node_id is None or ports:
                if node_id is not None:
                    visible = {port_view.id for port_view in ports}
                    lags = [lag for lag in lags if visible.intersection(lag.member_ids)]
                result.append(SwitchView(asset=asset, observation=observation, ports=ports, lags=lags))
        return result

    def pdus(self, node_id: str | None = None) -> list[PduView]:
        result = []
        for asset in self.assets.values():
            if asset.kind != "pdu":
                continue
            observation, sample = self.observation(asset)
            samples = {outlet.id: outlet for outlet in sample.outlets} if isinstance(sample, PduSample) else {}
            grouped: dict[str, list[Outlet]] = {}
            for part in self.parts[asset.id].values():
                if part["kind"] != "outlet":
                    continue
                identity = part["id"]
                link = self.links.get((asset.id, identity))
                if node_id is not None and (link is None or link.b.asset.id != node_id):
                    continue
                outlet = samples.get(identity)
                grouped.setdefault(part["bank_id"], []).append(Outlet(
                    id=identity, label=part["label"], link=link,
                    energized=value(outlet.energized if outlet else None),
                ))
            banks = [
                Bank(id=part["id"], label=part["label"], outlets=grouped.get(part["id"], []))
                for part in self.parts[asset.id].values()
                if part["kind"] == "bank" and (node_id is None or part["id"] in grouped)
            ]
            if node_id is None or banks:
                result.append(PduView(asset=asset, observation=observation, banks=banks))
        return result

    def ups(self) -> list[UpsView]:
        result = []
        for asset in self.assets.values():
            if asset.kind == "ups":
                observation, sample = self.observation(asset)
                units = sample if isinstance(sample, UpsSample) else None
                result.append(UpsView(
                    asset=asset, observation=observation,
                    state=value(units.state if units else None),
                    charge=value(units.charge_percent if units else None, "%"),
                    load=value(units.load_percent if units else None, "%"),
                    runtime=value(units.runtime_seconds if units else None, "s"),
                ))
        return result

    def node(self, node_id: str) -> NodeView:
        asset = self.assets.get(node_id)
        if asset is None or asset.kind != "node":
            raise HTTPException(status_code=404, detail="Node not found")
        observation, sample = self.observation(asset)
        metrics = sample if isinstance(sample, MetricsSample) else None
        reason = "No metrics binding" if observation is None else "Not observed"
        bmc = None
        managed = self.observations.get((asset.id, "bmc"))
        if managed is not None:
            state, reading = managed
            bmc_sample = reading if isinstance(reading, BmcSample) else None
            bmc = BmcView(
                observation=state,
                power=value(bmc_sample.power if bmc_sample else None),
                health=value(bmc_sample.health if bmc_sample else None),
            )
        return NodeView(
            asset=asset, observation=observation,
            cpu=value(metrics.cpu_percent if metrics else None, "%", reason),
            memory=value(metrics.memory_used_bytes if metrics else None, "bytes", reason),
            filesystems=value(metrics.filesystems if metrics else None, "bytes", reason),
            bmc=bmc,
            grafana_url=self.catalog.grafana_url if observation else None,
            switches=self.switches(node_id), pdus=self.pdus(node_id),
        )


def read_router(auth: AuthHTTP, catalog: Callable[[sqlite3.Connection], Catalog], clock: Clock) -> APIRouter:
    router = APIRouter()

    def snapshot(
        access: Annotated[ReadAccess | None, Depends(auth.api_read, scope="function")],
    ) -> Snapshot:
        assert access is not None
        return Snapshot(access.conn, catalog(access.conn), clock(), access.site)

    @router.get("/networking")
    def networking(view: Annotated[Snapshot, Depends(snapshot)]) -> Networking:
        return Networking(site=view.site, switches=view.switches())

    @router.get("/power")
    def power(view: Annotated[Snapshot, Depends(snapshot)]) -> Power:
        return Power(site=view.site, pdus=view.pdus(), ups=view.ups())

    @router.get("/nodes")
    def nodes(view: Annotated[Snapshot, Depends(snapshot)]) -> Nodes:
        return Nodes(site=view.site, nodes=[asset for asset in view.assets.values() if asset.kind == "node"])

    @router.get("/nodes/{node_id}")
    def node(node_id: str, view: Annotated[Snapshot, Depends(snapshot)]) -> NodeDetail:
        return NodeDetail(site=view.site, node=view.node(node_id))

    @router.get("/sources")
    def sources(view: Annotated[Snapshot, Depends(snapshot)]) -> Sources:
        return Sources(site=view.site, sources=[state for state, _ in view.observations.values()])

    return router
