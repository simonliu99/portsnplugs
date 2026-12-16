from collections.abc import Callable, Coroutine
from typing import Literal

from fastapi import Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel

DraftField = Literal["name", "management_address", "label", "bank_id", "kind", "a", "b", "evidence_note", "confirmed"]


class InventoryValidationIssue(BaseModel):
    type: Literal["invalid_request"] = "invalid_request"
    loc: tuple[Literal["body"]] = ("body",)
    msg: Literal["Invalid request"] = "Invalid request"


class InventoryFieldIssue(InventoryValidationIssue):
    field: DraftField


class InventoryValidationError(BaseModel):
    detail: list[InventoryFieldIssue] | list[InventoryValidationIssue] | str


VALIDATION_RESPONSE: dict[int | str, dict[str, object]] = {
    422: {"model": InventoryValidationError, "description": "Invalid inventory change"},
}

_ASSET_FIELDS: dict[DraftField, tuple[tuple[str, ...], ...]] = {
    "name": (("name",),),
    "management_address": (("management_address",),),
}
_COMPONENT_FIELDS: dict[DraftField, tuple[tuple[str, ...], ...]] = {
    "label": (("label",),),
    "bank_id": (("bank_id",),),
}
_LINK_FIELDS: dict[DraftField, tuple[tuple[str, ...], ...]] = {
    "kind": (("kind",),),
    "a": (("a",), ("a", "asset_id"), ("a", "component_id")),
    "b": (("b",), ("b", "asset_id"), ("b", "component_id")),
    "evidence_note": (("evidence_note",),),
    "confirmed": (("confirmed",),),
}

# PATCH validation reports both union branches. Match the editable branch by its full location.
_ROUTES = {
    "create_asset": (("body",), _ASSET_FIELDS),
    "change_asset": (("body", "function-after[validate_update(), AssetUpdate]"), _ASSET_FIELDS),
    "create_component": (("body",), _COMPONENT_FIELDS),
    "change_component": (("body", "function-after[validate_update(), ComponentUpdate]"), _COMPONENT_FIELDS),
    "create_link": (("body",), _LINK_FIELDS),
    "change_link": (("body", "LinkDraft"), _LINK_FIELDS),
}
_NON_EDIT_KEYS = {"change_asset": "retire", "change_component": "retire", "change_link": "end"}


class InventoryValidationRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[object, object, Response]]:
        handle = super().get_route_handler()
        mapping = _ROUTES.get(self.name)
        if mapping is None:
            return handle
        prefix, fields = mapping
        non_edit_key = _NON_EDIT_KEYS.get(self.name)

        async def handle_inventory(request: Request) -> Response:
            try:
                return await handle(request)
            except RequestValidationError as error:
                if not isinstance(error.body, dict) or (non_edit_key is not None and non_edit_key in error.body):
                    raise
                errors = error.errors()
                if any(tuple(issue["loc"][:1]) != ("body",) for issue in errors):
                    raise
                locations = {tuple(issue["loc"]) for issue in errors if issue["type"] != "extra_forbidden"}
                detail = [
                    InventoryFieldIssue(field=field)
                    for field, paths in fields.items()
                    if any(prefix + path in locations for path in paths)
                ]
                if not detail:
                    raise
                response = InventoryValidationError(detail=detail)
                return JSONResponse(status_code=422, content=response.model_dump(mode="json"))

        return handle_inventory
