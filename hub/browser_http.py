import json
import re
from collections.abc import Iterator
from hashlib import sha256
from pathlib import Path

from fastapi import Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
        "style-src-elem 'self' 'unsafe-inline'; style-src-attr 'none'; img-src 'self'; "
        "font-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_SECURITY_HEADERS['Content-Security-Policy'] = '; '.join(
    item for item in _SECURITY_HEADERS['Content-Security-Policy'].split('; ')
    if not item.startswith('frame-ancestors ')
)
_HASHED_ASSET = re.compile(r"assets/[^/]+-[A-Za-z0-9_-]{8}\.[^/.]+")
_ENTITY_TAG = re.compile(r'(?:^|,)[ \t]*(?:W/)?("[\x21\x23-\x7e\x80-\xff]*")[ \t]*(?=,|$)')
_ACCEPT_PART = re.compile(r'"(?:[^"\\]|\\.)*"|[,;]')
_QUALITY = re.compile(r"0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?")
_RESERVED = {"api", "auth", "assets", "readyz"}
_NOT_FOUND = (
    '<!doctype html><html lang="en"><meta charset="utf-8">'
    '<title>Page not found · Ports and Plugs</title>'
    '<main><h1>Page not found</h1><p><a href="/">Return to Ports and Plugs</a></p></main></html>'
)


def _set_security_headers(headers: MutableHeaders) -> None:
    for name, value in _SECURITY_HEADERS.items():
        headers[name] = value


class BrowserSecurityHeaders:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                _set_security_headers(MutableHeaders(scope=message))
            await send(message)

        await self.app(scope, receive, send_with_headers)


async def server_error(_request: Request, _error: Exception) -> PlainTextResponse:
    # ServerErrorMiddleware sends this response outside the user middleware stack and re-raises.
    response = PlainTextResponse("Internal Server Error", status_code=500)
    _set_security_headers(response.headers)
    return response


class Shell:
    def __init__(self, path: Path) -> None:
        self.body = path.read_bytes()
        self.etag = f'"{sha256(self.body).hexdigest()}"'

    def respond(self, request: Request) -> Response:
        headers = {"Cache-Control": "no-cache", "ETag": self.etag}
        validators = ",".join(request.headers.getlist("if-none-match"))
        if validators.strip() == "*" or any(
            match[1] == self.etag for match in _ENTITY_TAG.finditer(validators)
        ):
            return Response(status_code=304, headers=headers)
        return HTMLResponse(self.body, headers=headers)


def _manifest_outputs(static: Path) -> set[str]:
    try:
        manifest = json.loads((static / ".vite" / "manifest.json").read_bytes())
    except (OSError, ValueError):
        return set()
    if not isinstance(manifest, dict):
        return set()
    outputs: set[str] = set()
    for entry in manifest.values():
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            return set()
        outputs.add(entry["file"])
        for key in ("css", "assets"):
            names = entry.get(key, [])
            if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                return set()
            outputs.update(names)
    return outputs


class BrowserAssets(StaticFiles):
    def __init__(self, static: Path) -> None:
        super().__init__(directory=static / "assets")
        self.hashed = {name for name in _manifest_outputs(static) if _HASHED_ASSET.fullmatch(name)}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_cache_policy(message: Message) -> None:
            # FileResponse decides the status of range requests when it sends the response.
            if message["type"] == "http.response.start" and message["status"] in {200, 206, 304}:
                path = self.get_path(scope)
                MutableHeaders(scope=message)["Cache-Control"] = (
                    "public, max-age=31536000, immutable" if f"assets/{path}" in self.hashed else "no-cache"
                )
            await send(message)

        await super().__call__(scope, receive, send_with_cache_policy)


def _accept_parts(value: str, separator: str) -> Iterator[str]:
    start = 0
    for match in _ACCEPT_PART.finditer(value):
        if match[0] == separator:
            yield value[start:match.start()].strip()
            start = match.end()
    yield value[start:].strip()


def _accepts_html(value: str) -> bool:
    for item in _accept_parts(value, ","):
        parts = iter(_accept_parts(item, ";"))
        if next(parts).lower() != "text/html":
            continue
        quality: list[str] = []
        for parameter in parts:
            key, _, val = parameter.partition("=")
            if key.strip().lower() == "q":
                quality.append(val.strip())
        if not quality or (
            len(quality) == 1 and _QUALITY.fullmatch(quality[0]) and float(quality[0]) > 0
        ):
            return True
    return False


async def document_error(request: Request, error: HTTPException) -> Response:
    if (
        error.status_code != 404 or request.method not in {"GET", "HEAD"}
        or request.scope.get("route") is not None
        or request.url.path.removeprefix("/").partition("/")[0] in _RESERVED
    ):
        return await http_exception_handler(request, error)

    if _accepts_html(",".join(request.headers.getlist("accept"))):
        response = HTMLResponse(_NOT_FOUND, status_code=404)
    else:
        response = await http_exception_handler(request, error)
    response.headers.add_vary_header("Accept")
    response.headers["Cache-Control"] = "no-store"
    return response
