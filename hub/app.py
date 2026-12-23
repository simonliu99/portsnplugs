import asyncio
import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager, closing, suppress
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp

from hub.api.accounts import accounts_router
from hub.api.audit import audit_router
from hub.api.inventory import inventory_router
from hub.api.machine import MachineBoundary, machine_router
from hub.api.read import Catalog, read_router
from hub.api.readers import reader_router
from hub.api.site import site_router
from hub.audit.write import host_actor
from hub.auth.http import AuthHTTP, canonical_origin, parse_address
from hub.auth.setup import Announce, Setup, print_line, setup_router
from hub.auth.store import Store
from hub.browser_http import BrowserAssets, BrowserSecurityHeaders, Shell, document_error
from hub.db import connect, open_site, transaction
from hub.demo import FixtureVolume, fixture_open
from hub.live import LiveVolume, ReadSource, load_site, reconcile
from hub.models import SourceKind, utc_now
from hub.readers import store as reader_store
from hub.readers.claims import SourceClaims
from hub.readers.device import Reader
from hub.readers.egress import Policy, production_policy
from hub.readers.fixture import Transport, packaged_settings, packaged_transport
from hub.readers.refresh import Clock, Refresh, live_plan
from hub.readers.vault import KEY_FILE, Vault
from hub.readiness import Readiness

STATIC = Path(__file__).resolve().parents[1] / "web" / "dist"


def _reader_kind(adapter: str) -> SourceKind:
    if adapter == "bmc":
        return "bmc"
    kind = reader_store.ADAPTER_KINDS[adapter]
    assert kind != "node"
    return kind


class _BrowserApp(FastAPI):
    def build_middleware_stack(self) -> ASGIApp:
        # FastAPI can generate error responses before its user middleware runs.
        return BrowserSecurityHeaders(super().build_middleware_stack())


def create_app(
    *,
    database: Path | None = None,
    fixture: str | None = None,
    site: Path | None = None,
    origin: str | None = None,
    machine_enabled: bool | None = None,
    address_limit: bool | None = None,
    trusted_proxy: str | None = None,
    static: Path = STATIC,
    clock: Clock = utc_now,
    transport: Transport = packaged_transport,
    schedule: bool = True,
    announce: Announce = print_line,
    egress: Policy = production_policy,
    readers: Mapping[str, Reader] = reader_store.READERS,
    snmpv3_key: Path = KEY_FILE,
) -> FastAPI:
    database = database or Path(os.environ.get("PORTSNPLUGS_DATABASE", "/data/inventory.db"))
    profile = fixture if fixture is not None else os.environ.get("PORTSNPLUGS_FIXTURE", "")
    configured_site = os.environ.get("PORTSNPLUGS_SITE")
    if site is None and configured_site:
        site = Path(configured_site)
    configured_origin = origin if origin is not None else os.environ.get("PORTSNPLUGS_ORIGIN", "")
    browser_origin = canonical_origin(configured_origin) if configured_origin else None
    if machine_enabled is None:
        machine_enabled = os.environ.get("PORTSNPLUGS_MACHINE_API") == "1"
    if machine_enabled and (browser_origin is None or not browser_origin.url.startswith("https://")):
        raise ValueError("Machine access requires an exact HTTPS origin")
    if address_limit is None:
        switch = os.environ.get("PORTSNPLUGS_ADDRESS_LIMIT", "")
        if switch not in {"", "0", "1"}:
            raise ValueError("PORTSNPLUGS_ADDRESS_LIMIT must be 0 or 1")
        address_limit = switch == "1"
    proxy = trusted_proxy if trusted_proxy is not None else os.environ.get("PORTSNPLUGS_TRUSTED_PROXY", "")
    try:
        proxy_address = parse_address(proxy) if proxy else None
    except ValueError:
        raise ValueError("PORTSNPLUGS_TRUSTED_PROXY must be one IP address") from None
    volume: FixtureVolume | LiveVolume | None = None

    def active_volume() -> FixtureVolume | LiveVolume:
        if volume is None:
            raise RuntimeError("Application has not started")
        return volume

    def verify_volume(conn: sqlite3.Connection) -> sqlite3.Row:
        return active_volume().verify(conn)

    def catalog(conn: sqlite3.Connection) -> Catalog:
        current = active_volume()
        if isinstance(current, LiveVolume):
            return Catalog((
                *(
                    ReadSource(
                        source.entry.id, source.entry.asset_id, source.entry.identity, "switch",
                        "captured_snapshot", "snapshot", source.entry.freshness_seconds, source.digest,
                        source.entry.ports,
                    )
                    for source in current.site.sources.values()
                ),
                *(
                    ReadSource(
                        row["id"], row["asset_id"], row["object_id"], _reader_kind(row["adapter"]),
                        "live", "reader", row["freshness_seconds"],
                    )
                    for row in reader_store.bound_sources(conn)
                ),
            ), None)
        return Catalog(tuple(
            ReadSource(
                source.id, source.asset_id, source.object_id, source.kind, source.mode,
                "fixture", source.freshness_seconds,
            )
            for source in current.settings.sources
        ), current.settings.grafana_url)

    def live_assets() -> frozenset[str] | None:
        current = active_volume()
        if isinstance(current, LiveVolume):
            return frozenset(source.entry.asset_id for source in current.site.sources.values())
        return None

    store = Store(database, clock, verify_volume)
    store.address_limit = address_limit
    auth = AuthHTTP(store, browser_origin, machine_enabled=machine_enabled, trusted_proxy=proxy_address)
    setup = Setup(store, announce=announce)
    readiness = Readiness(database, verify_volume, schedule=schedule)
    claims = SourceClaims()
    keys = Vault(snmpv3_key)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        nonlocal volume
        refresh: Refresh
        if site is not None:
            if profile:
                raise ValueError("Configure either PORTSNPLUGS_SITE or PORTSNPLUGS_FIXTURE")
            live = LiveVolume(load_site(site))
            open_site(database, live.site.site_id, live.profile)
            with closing(connect(database)) as conn, transaction(conn, write=True):
                live.verify(conn)
                reconcile(conn, live.site, host_actor("hub-startup"), clock())
                has_v3 = reader_store.uses_vault(conn)
            fault = keys.load(live.site.site_id)
            if fault is not None and (has_v3 or fault != "missing"):
                logging.getLogger(__name__).warning("SNMPv3 key file %s is %s", keys.path, fault)
            volume = live
            plan = live_plan(database, live, readers, keys)
            refresh = Refresh(database, live, claims=claims, clock=clock, plan=plan)
        else:
            if fixture is None:
                if "PORTSNPLUGS_DEMO" in os.environ:
                    raise ValueError("The legacy anonymous demo setting was removed")
                selected = os.environ.get("PORTSNPLUGS_SETTINGS")
                if selected is not None and Path(selected).read_bytes() != packaged_settings(profile):
                    raise ValueError("Runtime requires the exact packaged synthetic settings")
            volume = fixture_open(database, profile)
            refresh = Refresh(database, volume, claims=claims, clock=clock, transport=transport)
        store.prepare()
        setup.arm()
        if isinstance(volume, LiveVolume):
            claims.start_workers()
        task = asyncio.create_task(refresh.run()) if schedule else None
        readiness.start(task)
        try:
            yield
        finally:
            readiness.stop()
            claims.close_writes()
            try:
                if task is not None:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
            finally:
                await claims.join_workers()
                if machine_enabled:
                    # A read-only WAL connection can leave idle sidecars when it closes.
                    # Let SQLite remove them on a normal writer-capable close before offline restore.
                    try:
                        with closing(connect(database, timeout=1)) as conn:
                            conn.execute("PRAGMA user_version").fetchone()
                    except sqlite3.Error:
                        logging.getLogger(__name__).warning("Could not close the machine API volume cleanly")

    app = _BrowserApp(
        title="Ports and Plugs", version="1", lifespan=lifespan,
        docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False,
        max_body_size=16_384,
    )
    app.state.setup = setup
    app.state.readiness = readiness
    app.state._source_claims = claims
    app.middleware("http")(auth.guard)
    app.include_router(auth.router())
    app.include_router(setup_router(auth, setup))

    api = APIRouter(prefix="/api/v1", dependencies=[Depends(auth.api_read, scope="function")])
    api.include_router(read_router(auth, catalog, clock))
    api.include_router(inventory_router(auth))
    api.include_router(site_router(auth))
    api.include_router(audit_router(auth))
    api.include_router(accounts_router(auth))
    api.include_router(reader_router(auth, live_assets, egress, readers, claims, keys))
    app.include_router(api)
    if machine_enabled:
        app.include_router(machine_router(database, verify_volume, catalog, clock))
        app.add_middleware(MachineBoundary)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _error: RequestValidationError) -> JSONResponse:
        # Request data can contain credentials or a private draft.
        return JSONResponse(
            {"detail": [{"type": "invalid_request", "loc": ["body"], "msg": "Invalid request"}]},
            status_code=422,
        )

    @app.get("/readyz", include_in_schema=False)
    async def ready() -> JSONResponse:
        available = await readiness.check()
        return JSONResponse(
            {"status": "ready" if available else "unavailable"},
            status_code=200 if available else 503,
            headers={"Cache-Control": "no-store"},
        )

    if (static / "index.html").is_file():
        shell = Shell(static / "index.html")
        app.mount("/assets", BrowserAssets(static), name="assets")
        app.exception_handler(HTTPException)(document_error)

        def node_page(request: Request, node_id: str) -> Response:
            return shell.respond(request)

        for route in ("/", "/networking", "/power", "/nodes", "/sources", "/audit", "/settings", "/accounts"):
            app.add_api_route(route, shell.respond, methods=["GET"], include_in_schema=False)
        app.add_api_route("/nodes/{node_id}", node_page, methods=["GET"], include_in_schema=False)
    return app
