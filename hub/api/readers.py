"""Editor API for reader sources. Every route needs an editor; a fixture profile answers 409."""

import asyncio
import logging
import re
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import replace
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, StringConstraints
from starlette.concurrency import run_in_threadpool

from hub.auth.http import AuthHTTP, ReadAccess
from hub.auth.store import Session
from hub.db import connect, transaction
from hub.demo import FixtureUnavailable
from hub.inventory import write
from hub.readers import bmc, store
from hub.readers.claims import CommissioningWriteBusy, CommissioningWriteUnavailable, SourceClaims
from hub.readers.device import Found, Reader, failure_code
from hub.readers.egress import Policy
from hub.readers.vault import Vault

logger = logging.getLogger(__name__)
SourceID = Annotated[str, StringConstraints(pattern=r"^rs-[0-9a-f]{12}$")]
_IF_MATCH = re.compile(r'"reader-([0-9]{1,18})"')


class ReaderSources(BaseModel):
    sources: list[store.ReaderSourceView]


class ReaderSourceResult(BaseModel):
    id: str
    asset_id: str
    revision: int


class DiscoverResult(BaseModel):
    identities: list[str]
    provenance: str
    bound_identity: str | None
    revision: int
    presented_certificate_sha256: str | None = None


class EnableRequest(write.EditInput):
    identity: store.DeviceText | None = None


class EnableResult(BaseModel):
    id: str
    asset_id: str
    revision: int
    generation: int
    identity: str
    created: int
    adopted: int
    missing: int
    skipped: int


def etag(revision: int) -> str:
    return f'"reader-{revision}"'


def expected_revision(request: Request) -> int:
    value = request.headers.get("if-match")
    if value is None:
        raise HTTPException(428, "If-Match is required")
    match = _IF_MATCH.fullmatch(value)
    if match is None:
        raise HTTPException(412, "Reader source changed")
    return int(match[1])


def reader_router(
    auth: AuthHTTP, site_assets: Callable[[], frozenset[str] | None], policy: Policy,
    readers: Mapping[str, Reader], claims: SourceClaims, keys: Vault,
) -> APIRouter:
    router = APIRouter(prefix="/reader-sources")

    def require_editor(session: Session) -> frozenset[str]:
        if session.role != "editor":
            raise HTTPException(403, "Editor access required")
        assets = site_assets()
        if assets is None:
            raise HTTPException(409, "Reader sources need a live site")
        return assets

    @contextmanager
    def opened(request: Request, *, write_lock: bool) -> Iterator[store.Context]:
        try:
            with closing(connect(auth.store.database)) as conn, transaction(conn, write=write_lock):
                site = auth.store.verify_site(conn)
                session = auth.require_session(conn, request)
                auth.require_csrf(request, session)
                assets = require_editor(session)
                yield store.Context(conn, session.actor, auth.store.clock(), site, assets, policy, keys)
        except write.MutationError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
        except (FixtureUnavailable, sqlite3.Error) as exc:
            raise HTTPException(503, "Reader source change could not be committed") from exc

    @router.get("")
    def list_sources(
        access: Annotated[ReadAccess | None, Depends(auth.api_read, scope="function")],
    ) -> ReaderSources:
        assert access is not None
        require_editor(access.session)
        return ReaderSources(sources=store.views(access.conn, keys))

    @router.post("", status_code=201)
    def create_source(request: Request, response: Response, draft: store.SourceCreate) -> ReaderSourceResult:
        with opened(request, write_lock=True) as context:
            source_id, asset_id = store.create(context, draft)
        response.headers["ETag"] = etag(1)
        return ReaderSourceResult(id=source_id, asset_id=asset_id, revision=1)

    @router.patch("/{source_id}")
    def change_source(
        request: Request, response: Response, source_id: SourceID, draft: store.SourceUpdate,
    ) -> ReaderSourceResult:
        with opened(request, write_lock=True) as context:
            revision = store.change(context, source_id, expected_revision(request), draft)
            asset_id = store.source_row(context.conn, source_id)["asset_id"]
        response.headers["ETag"] = etag(revision)
        return ReaderSourceResult(id=source_id, asset_id=asset_id, revision=revision)

    @router.post("/{source_id}/disable")
    def disable_source(request: Request, source_id: SourceID) -> ReaderSourceResult:
        with opened(request, write_lock=True) as context:
            store.disable(context, source_id)
            row = store.source_row(context.conn, source_id)
        return ReaderSourceResult(id=source_id, asset_id=row["asset_id"], revision=row["revision"])

    @router.delete("/{source_id}", status_code=204)
    def delete_source(request: Request, source_id: SourceID) -> Response:
        with opened(request, write_lock=True) as context:
            store.delete(context, source_id)
        return Response(status_code=204)

    def check(request: Request, source_id: str, identity: str | None, *, enable: bool) -> store.Probe:
        with opened(request, write_lock=False) as context:
            revision = expected_revision(request) if enable else None
            return store.load_probe(context, source_id, revision=revision, identity=identity, enable=enable)

    def commit(request: Request, probe: store.Probe, found: Found) -> tuple[int, write.Discovery]:
        # The session, CSRF token and role are verified again: a session can end during the read.
        with opened(request, write_lock=True) as context:
            return store.enable(context, probe, found)

    async def read_device(probe: store.Probe, identity: str | None, *, discover: bool = False) -> Found:
        try:
            async with asyncio.timeout(probe.timeout_seconds) as budget:
                target = replace(probe.target, deadline=budget.when())
                if discover and probe.adapter == "bmc":
                    return await bmc.discover(target, probe.identity)
                return await readers[probe.adapter](target, identity)
        except Exception as exc:
            code = failure_code(exc)
            conflict = code in {"identity_mismatch", "certificate_mismatch"}
            raise HTTPException(409 if conflict else 502, code) from None

    @router.post("/{source_id}/discover", response_model_exclude_unset=True)
    async def discover_source(request: Request, source_id: SourceID) -> DiscoverResult:
        try:
            probe = await run_in_threadpool(check, request, source_id, None, enable=False)
            claim = claims.try_claim(source_id)
            if claim is None:
                raise HTTPException(409, "read_in_flight")
            try:
                found = await read_device(probe, None, discover=True)
                result = DiscoverResult(
                    identities=list(found.identities), provenance=found.provenance, bound_identity=probe.identity,
                    revision=probe.revision,
                )
                if found.presented_certificate_sha256 is not None:
                    result.presented_certificate_sha256 = found.presented_certificate_sha256
            finally:
                claim.release()
        except HTTPException as exc:
            logger.info("Reader source %s discover: %s", source_id, exc.status_code)
            raise
        logger.info("Reader source %s discover: ok", source_id)
        return result

    @router.post("/{source_id}/enable")
    async def enable_source(
        request: Request, response: Response, source_id: SourceID, body: EnableRequest | None = None,
    ) -> EnableResult:
        try:
            identity = body.identity if body is not None else None
            probe = await run_in_threadpool(check, request, source_id, identity, enable=True)
            claim = claims.try_claim(source_id)
            if claim is None:
                raise HTTPException(409, "read_in_flight")
            try:
                found = await read_device(probe, probe.identity)
                generation, discovery = await claim.run_worker(commit, request, probe, found)
            except CommissioningWriteBusy as exc:
                raise HTTPException(503, "commissioning_write_busy") from exc
            except CommissioningWriteUnavailable as exc:
                raise HTTPException(503, "Reader source change could not be committed") from exc
            finally:
                claim.release()
        except HTTPException as exc:
            logger.info("Reader source %s enable: %s", source_id, exc.status_code)
            raise
        assert probe.identity is not None
        response.headers["ETag"] = etag(probe.revision)
        return EnableResult(
            id=source_id, asset_id=probe.asset_id, revision=probe.revision, generation=generation,
            identity=probe.identity, created=len(discovery.created), adopted=len(discovery.adopted),
            missing=discovery.missing, skipped=found.skipped,
        )

    return router
