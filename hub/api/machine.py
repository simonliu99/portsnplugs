import logging
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from datetime import datetime
from pathlib import Path
from threading import BoundedSemaphore
from typing import Annotated, Literal, cast, get_args

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
from pydantic import BaseModel
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from hub.api import read
from hub.auth import machine
from hub.db import connect, transaction
from hub.demo import VolumeUnavailable
from hub.models import AssetKind, LinkKind, Mode, SourceKind
from hub.readers.device import FailureCode
from hub.readers.refresh import Clock

_ACCESS = logging.getLogger(machine.MACHINE_LOGGER)
_FAILURES = frozenset(get_args(FailureCode))
_PROJECTIONS = BoundedSemaphore(2)


class MachineSite(BaseModel):
    id: str
    name: str
    revision: int


class MachineAsset(BaseModel):
    id: str
    name: str
    kind: AssetKind


class MachineEndpoint(BaseModel):
    asset: MachineAsset
    component_id: str


class MachineLink(BaseModel):
    id: str
    kind: LinkKind
    a: MachineEndpoint
    b: MachineEndpoint
    verified_at: datetime
    revision: int
    imported: bool


class MachineSource(BaseModel):
    id: str
    asset_id: str
    kind: SourceKind
    capability: Literal["fixture", "snapshot", "reader"]
    mode: Mode
    identity: read.Identity
    quality: read.Quality
    sample_at: datetime | None
    collected_at: datetime | None
    last_attempt_at: datetime | None
    failure: FailureCode | None
    reason_code: read.ReasonCode | None


class MachineValue[T](BaseModel):
    value: T | None
    unit: str | None


class MachinePort(BaseModel):
    id: str
    speed: MachineValue[int]
    vlans: MachineValue[tuple[int, ...]]
    link: MachineLink | None


class MachineLag(BaseModel):
    id: str
    label: str
    member_ids: tuple[str, ...]


class MachineSwitch(BaseModel):
    asset: MachineAsset
    observation: MachineSource | None
    ports: list[MachinePort]
    lags: list[MachineLag]


class MachineOutlet(BaseModel):
    id: str
    energized: MachineValue[bool]
    link: MachineLink | None


class MachineBank(BaseModel):
    id: str
    label: str
    outlets: list[MachineOutlet]


class MachinePdu(BaseModel):
    asset: MachineAsset
    observation: MachineSource | None
    banks: list[MachineBank]


class MachineUps(BaseModel):
    asset: MachineAsset
    observation: MachineSource | None
    state: MachineValue[str]
    charge: MachineValue[float]
    load: MachineValue[float]
    runtime: MachineValue[int]


class MachineBmc(BaseModel):
    observation: MachineSource
    power: MachineValue[str]
    health: MachineValue[str]


class MachineNodeComponent(BaseModel):
    id: str
    label: str
    link: MachineLink | None


class MachineNode(BaseModel):
    asset: MachineAsset
    observation: MachineSource | None
    cpu: MachineValue[float]
    memory: MachineValue[int]
    bmc: MachineBmc | None
    interfaces: list[MachineNodeComponent]
    psus: list[MachineNodeComponent]
    switches: list[MachineSwitch]
    pdus: list[MachinePdu]


class MachineNetworking(BaseModel):
    site: MachineSite
    switches: list[MachineSwitch]


class MachinePower(BaseModel):
    site: MachineSite
    pdus: list[MachinePdu]
    ups: list[MachineUps]


class MachineNodes(BaseModel):
    site: MachineSite
    nodes: list[MachineAsset]


class MachineNodeDetail(BaseModel):
    site: MachineSite
    node: MachineNode


class MachineSources(BaseModel):
    site: MachineSite
    sources: list[MachineSource]


def _asset(asset: read.AssetSummary) -> MachineAsset:
    return MachineAsset(id=asset.id, name=asset.name, kind=asset.kind)


def _endpoint(endpoint: read.Endpoint) -> MachineEndpoint:
    return MachineEndpoint(asset=_asset(endpoint.asset), component_id=endpoint.component_id)


def _link(link: read.VerifiedLink | None) -> MachineLink | None:
    if link is None:
        return None
    return MachineLink(
        id=link.id, kind=link.kind, a=_endpoint(link.a), b=_endpoint(link.b),
        verified_at=link.verified_at, revision=link.revision, imported=link.imported,
    )


def _source(state: read.SourceState) -> MachineSource:
    failure = state.failure if state.failure in _FAILURES else "reader_error" if state.failure else None
    return MachineSource(
        id=state.id, asset_id=state.asset_id, kind=state.kind, capability=state.capability, mode=state.mode,
        identity=state.identity, quality=state.quality, sample_at=state.sample_at,
        collected_at=state.collected_at, last_attempt_at=state.last_attempt_at,
        failure=cast(FailureCode | None, failure), reason_code=state.reason_code,
    )


def _observation(state: read.SourceState | None) -> MachineSource | None:
    return _source(state) if state is not None else None


def _value[T](reading: read.Value[T]) -> MachineValue[T]:
    return MachineValue(value=reading.value, unit=reading.unit)


def _switches(views: list[read.SwitchView]) -> list[MachineSwitch]:
    return [
        MachineSwitch(
            asset=_asset(view.asset), observation=_observation(view.observation),
            lags=[MachineLag(id=lag.id, label=lag.label, member_ids=lag.member_ids) for lag in view.lags],
            ports=[
                MachinePort(id=p.id, speed=_value(p.speed), vlans=_value(p.vlans), link=_link(p.link))
                for p in view.ports if p.admin_state.value is None
            ],
        )
        for view in views
    ]


def _pdus(views: list[read.PduView]) -> list[MachinePdu]:
    return [
        MachinePdu(
            asset=_asset(view.asset), observation=_observation(view.observation),
            banks=[
                MachineBank(
                    id=bank.id, label=bank.label, outlets=[
                        MachineOutlet(id=o.id, energized=_value(o.energized), link=_link(o.link))
                        for o in bank.outlets
                    ],
                )
                for bank in view.banks
            ],
        )
        for view in views
    ]


def _site(snapshot: read.Snapshot) -> MachineSite:
    site = snapshot.site
    return MachineSite(id=site.id, name=site.name, revision=site.revision)


class MachineBoundary:
    """Report the status actually sent, including errors raised outside the AuthHTTP guard."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.rejected: dict[int, int] = {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not machine.machine_path(scope["path"]):
            await self.app(scope, receive, send)
            return
        status: int | None = None

        async def observe(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, observe)
        except Exception:
            if status is not None:
                raise
            response = JSONResponse(
                {"detail": "Internal server error"}, 500, headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, observe)
        finally:
            client = scope.get("state", {}).get("machine_client_id")
            if client is not None and status is not None:
                _ACCESS.info("client_id=%s route=%s status=%d", client, scope["route"].path, status)
            elif status is not None and status >= 400:
                # Restrict both the data and the volume of rejected-request reports.
                count = self.rejected.get(status, 0)
                if count < 2**20:
                    count += 1
                    self.rejected[status] = count
                    if count & (count - 1) == 0:
                        _ACCESS.info("rejected status=%d count=%d", status, count)


def machine_router(
    database: Path, verify_site: machine.VerifySite, catalog: Callable[[sqlite3.Connection], read.Catalog],
    clock: Clock,
) -> APIRouter:
    router = APIRouter(prefix=machine.MACHINE_PREFIX)
    # This dependency describes the security scheme. The machine authenticator parses the raw value.
    bearer = HTTPBearer(auto_error=False, scheme_name="MachineBearer")

    def snapshot(
        request: Request, _bearer: Annotated[object, Depends(bearer)],
    ) -> Iterator[read.Snapshot]:
        header = request.headers.get("authorization", "")
        denied = HTTPException(401, "Machine credential required", headers={"WWW-Authenticate": "Bearer"})
        if "cookie" in request.headers or not header:
            raise denied
        try:
            with closing(connect(database, read_only=True, check_same_thread=False, timeout=1)) as conn:
                with transaction(conn):
                    site = verify_site(conn)
                    now = clock()
                    credential = machine.authorize(conn, site, header, now)
                    if credential is None:
                        raise denied
                    client_id, scopes = credential
                    if machine.READ_SCOPE not in scopes.split():
                        raise HTTPException(403, "Machine access denied")
                    request.state.machine_client_id = client_id
                    if not _PROJECTIONS.acquire(blocking=False):
                        raise HTTPException(429, "Machine reads busy")
                    try:
                        yield read.Snapshot(conn, catalog(conn), now, site)
                    finally:
                        _PROJECTIONS.release()
        except (VolumeUnavailable, sqlite3.Error):
            raise HTTPException(503, "Inventory is unavailable") from None

    @router.get("/networking")
    def networking(view: Annotated[read.Snapshot, Depends(snapshot, scope="function")]) -> MachineNetworking:
        return MachineNetworking(site=_site(view), switches=_switches(view.switches()))

    @router.get("/power")
    def power(view: Annotated[read.Snapshot, Depends(snapshot, scope="function")]) -> MachinePower:
        return MachinePower(
            site=_site(view), pdus=_pdus(view.pdus()), ups=[
                MachineUps(
                    asset=_asset(u.asset), observation=_observation(u.observation), state=_value(u.state),
                    charge=_value(u.charge), load=_value(u.load), runtime=_value(u.runtime),
                )
                for u in view.ups()
            ],
        )

    @router.get("/nodes")
    def nodes(view: Annotated[read.Snapshot, Depends(snapshot, scope="function")]) -> MachineNodes:
        return MachineNodes(
            site=_site(view), nodes=[_asset(asset) for asset in view.assets.values() if asset.kind == "node"],
        )

    @router.get("/nodes/{node_id}")
    def node(node_id: str, view: Annotated[read.Snapshot, Depends(snapshot, scope="function")]) -> MachineNodeDetail:
        detail = view.node(node_id)
        interfaces: list[MachineNodeComponent] = []
        psus: list[MachineNodeComponent] = []
        for part in view.parts[node_id].values():
            component = MachineNodeComponent(
                id=part["id"], label=part["label"], link=_link(view.links.get((node_id, part["id"]))),
            )
            (interfaces if part["kind"] == "interface" else psus).append(component)
        bmc = detail.bmc
        return MachineNodeDetail(
            site=_site(view), node=MachineNode(
                asset=_asset(detail.asset), observation=_observation(detail.observation),
                cpu=_value(detail.cpu), memory=_value(detail.memory),
                bmc=MachineBmc(
                    observation=_source(bmc.observation), power=_value(bmc.power), health=_value(bmc.health),
                ) if bmc is not None else None,
                interfaces=interfaces, psus=psus, switches=_switches(detail.switches), pdus=_pdus(detail.pdus),
            ),
        )

    @router.get("/sources")
    def sources(view: Annotated[read.Snapshot, Depends(snapshot, scope="function")]) -> MachineSources:
        return MachineSources(site=_site(view), sources=[_source(state) for state, _ in view.observations.values()])

    return router
