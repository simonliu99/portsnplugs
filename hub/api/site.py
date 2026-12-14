import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from hub.api.inventory import MutationResult, etag, mutate
from hub.api.read import Site
from hub.audit.write import SiteState, SiteUpdateEvent, append
from hub.auth.http import AuthHTTP, ReadAccess
from hub.inventory.seed import import_available
from hub.inventory.write import Edit
from hub.models import Label, SiteDescription, StrictModel


class SiteSettings(Site):
    import_available: bool


class SiteDraft(StrictModel):
    name: Label
    description: SiteDescription


def site_router(auth: AuthHTTP) -> APIRouter:
    router = APIRouter(prefix="/site")

    @router.get("")
    def read_site(
        response: Response, access: Annotated[ReadAccess | None, Depends(auth.api_read, scope="function")],
    ) -> SiteSettings:
        assert access is not None
        settings = SiteSettings.model_validate({
            **dict(access.site), "import_available": import_available(access.conn, access.site),
        })
        response.headers["ETag"] = etag(settings.revision)
        return settings

    @router.patch("")
    def update_site(request: Request, response: Response, draft: SiteDraft) -> MutationResult:
        def save(edit: Edit, site: sqlite3.Row) -> str:
            edit.conn.execute(
                "UPDATE site SET name = ?, description = ?, revision = ? WHERE singleton = 1",
                (draft.name, draft.description, edit.revision),
            )
            append(edit.conn, edit.actor, edit.now, SiteUpdateEvent(
                site["id"], edit.revision, SiteState(site["name"], site["description"]),
                SiteState(draft.name, draft.description),
            ))
            return str(site["id"])

        return mutate(auth, request, response, save)

    return router
