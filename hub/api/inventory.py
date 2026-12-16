import sqlite3
from collections.abc import Callable
from contextlib import closing
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from hub.api.inventory_validation import VALIDATION_RESPONSE, InventoryValidationRoute
from hub.auth.http import AuthHTTP, ReadAccess
from hub.auth.store import Session
from hub.db import connect, transaction
from hub.demo import FixtureUnavailable
from hub.inventory import write
from hub.inventory.seed import WEB_IMPORT_BYTES, import_web_inventory
from hub.models import ID, AssetKind, LinkKind


class EditComponent(BaseModel):
    id: str
    kind: write.ComponentKind
    label: str
    device_key: str | None
    bank_id: str | None
    retired_at: datetime | None


class EditAsset(BaseModel):
    id: str
    kind: AssetKind
    name: str
    management_address: str | None
    retired_at: datetime | None
    components: list[EditComponent]


class EditLink(BaseModel):
    id: str
    kind: LinkKind
    a: write.LinkEndpoint
    b: write.LinkEndpoint
    source: str
    verifier: str
    verified_at: datetime
    evidence_note: str | None
    ended_at: datetime | None
    revision: int
    source_revision: str | None


class InventorySnapshot(BaseModel):
    revision: int
    assets: list[EditAsset]
    links: list[EditLink]


class MutationResult(BaseModel):
    id: str
    revision: int


def etag(revision: int) -> str:
    return f'"inventory-{revision}"'


def require_editor(auth: AuthHTTP, request: Request, session: Session) -> None:
    auth.require_csrf(request, session)
    if session.role != "editor":
        raise HTTPException(403, "Editor access required")


def mutate(
    auth: AuthHTTP, request: Request, response: Response, change: Callable[[write.Edit, sqlite3.Row], str],
) -> MutationResult:
    try:
        with closing(connect(auth.store.database)) as conn, transaction(conn, write=True):
            site = auth.store.verify_site(conn)
            session = auth.require_session(conn, request)
            require_editor(auth, request, session)
            expected = request.headers.get("if-match")
            if expected is None:
                raise HTTPException(428, "If-Match is required")
            if expected != etag(site["revision"]):
                raise HTTPException(412, "Inventory revision changed")
            revision = site["revision"] + 1
            identity = change(write.Edit(conn, session.actor, auth.store.clock(), revision), site)
    except write.MutationError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    except (FixtureUnavailable, sqlite3.Error) as exc:
        raise HTTPException(503, "Inventory change could not be committed") from exc
    response.headers["ETag"] = etag(revision)
    return MutationResult(id=identity, revision=revision)


def snapshot(access: ReadAccess) -> InventorySnapshot:
    conn = access.conn
    parts: dict[str, list[EditComponent]] = {}
    for row in sorted(conn.execute("SELECT * FROM components"), key=write.component_order):
        parts.setdefault(row["asset_id"], []).append(EditComponent.model_validate(dict(row)))
    assets = [
        EditAsset.model_validate({**dict(row), "components": parts.get(row["id"], [])})
        for row in conn.execute("SELECT * FROM assets ORDER BY name, id")
    ]
    links = [
        EditLink(
            id=row["id"], kind=row["kind"],
            a=write.LinkEndpoint(asset_id=row["a_asset"], component_id=row["a_component"]),
            b=write.LinkEndpoint(asset_id=row["b_asset"], component_id=row["b_component"]),
            source=row["verification_source"], verifier=row["verifier_label"],
            verified_at=row["verified_at"], evidence_note=row["evidence_note"],
            ended_at=row["ended_at"], revision=row["revision"], source_revision=row["source_revision"],
        )
        for row in conn.execute("SELECT * FROM links ORDER BY revision DESC, id")
    ]
    return InventorySnapshot(revision=access.site["revision"], assets=assets, links=links)


def inventory_router(auth: AuthHTTP) -> APIRouter:
    router = APIRouter(prefix="/inventory", route_class=InventoryValidationRoute)

    @router.get("")
    def read_inventory(
        response: Response, access: Annotated[ReadAccess | None, Depends(auth.api_read, scope="function")],
    ) -> InventorySnapshot:
        assert access is not None
        if access.session.role != "editor":
            raise HTTPException(403, "Editor access required")
        inventory = snapshot(access)
        response.headers["ETag"] = etag(inventory.revision)
        return inventory

    def precheck_upload(request: Request) -> None:
        with auth.read(request) as access:
            require_editor(auth, request, access.session)

    @router.post(
        "/import", status_code=201, max_body_size=WEB_IMPORT_BYTES,
        openapi_extra={"requestBody": {
            "required": True,
            "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}},
        }},
    )
    async def import_inventory(request: Request, response: Response) -> MutationResult:
        await run_in_threadpool(precheck_upload, request)
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != "application/octet-stream":
            raise HTTPException(415, "Select a web inventory export file")
        raw = await request.body()
        return await run_in_threadpool(
            mutate, auth, request, response, lambda edit, site: import_web_inventory(edit, site, raw),
        )

    @router.post("/assets", status_code=201, responses=VALIDATION_RESPONSE)
    def create_asset(request: Request, response: Response, draft: write.AssetDraft) -> MutationResult:
        return mutate(auth, request, response, lambda edit, _site: write.create_asset(edit, draft))

    @router.patch("/assets/{asset_id}", responses=VALIDATION_RESPONSE)
    def change_asset(
        request: Request, response: Response, asset_id: ID, draft: write.AssetUpdate | write.Retirement,
    ) -> MutationResult:
        return mutate(auth, request, response, lambda edit, _site: write.change_asset(edit, asset_id, draft))

    @router.post("/assets/{asset_id}/components", status_code=201, responses=VALIDATION_RESPONSE)
    def create_component(
        request: Request, response: Response, asset_id: ID, draft: write.ComponentDraft,
    ) -> MutationResult:
        return mutate(auth, request, response, lambda edit, _site: write.create_component(edit, asset_id, draft))

    @router.patch("/assets/{asset_id}/components/{component_id}", responses=VALIDATION_RESPONSE)
    def change_component(
        request: Request, response: Response, asset_id: ID, component_id: ID,
        draft: write.ComponentUpdate | write.Retirement,
    ) -> MutationResult:
        return mutate(
            auth, request, response, lambda edit, _site: write.change_component(edit, asset_id, component_id, draft),
        )

    @router.post("/links", status_code=201, responses=VALIDATION_RESPONSE)
    def create_link(request: Request, response: Response, draft: write.LinkDraft) -> MutationResult:
        return mutate(auth, request, response, lambda edit, _site: write.create_link(edit, draft))

    @router.patch("/links/{link_id}", responses=VALIDATION_RESPONSE)
    def change_link(
        request: Request, response: Response, link_id: ID, draft: write.LinkDraft | write.EndLink,
    ) -> MutationResult:
        return mutate(auth, request, response, lambda edit, _site: write.change_link(edit, link_id, draft))

    return router
