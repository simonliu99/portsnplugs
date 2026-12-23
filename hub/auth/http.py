import ipaddress
import re
import sqlite3
from collections.abc import Awaitable, Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hmac import compare_digest, digest
from secrets import token_bytes, token_hex
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from hub.audit import write as audit
from hub.auth.machine import machine_path
from hub.auth.store import DEVICE_SECONDS, SESSION_SECONDS, Session, Store
from hub.db import connect, transaction
from hub.demo import FixtureUnavailable
from hub.models import Role, StrictModel

SESSION_COOKIE = "__Host-pp-session"
BOOTSTRAP_COOKIE = "__Host-pp-login"
DEVICE_COOKIE = "__Host-pp-device"
CSRF_HEADER = "x-csrf-token"
BOOTSTRAP_SECONDS = 300
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_AUTH_HEADERS = {"host", "origin", "cookie", CSRF_HEADER, "if-match", "authorization"}
_BOOTSTRAP_VALUE = re.compile(r"([0-9]{1,12})\.([0-9a-f]{64})\.([0-9a-f]{64})")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class Origin:
    url: str
    authority: str


def canonical_origin(value: str) -> Origin:
    if not value or not value.isascii() or any(ord(char) <= 32 for char in value):
        raise ValueError("Set an exact browser origin")
    url = urlsplit(value)
    if (
        url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
        or url.path or "?" in value or "#" in value or url.netloc.endswith(":") or "\\" in value
    ):
        raise ValueError("Set an exact browser origin")
    host = url.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(_DNS_LABEL.fullmatch(label) is None for label in host.split(".")):
            raise ValueError("Invalid browser origin host") from None
        loopback = host == "localhost" or host.endswith(".localhost")
    else:
        loopback = address.is_loopback
        host = f"[{address}]" if address.version == 6 else str(address)
    if url.scheme == "http" and not loopback:
        raise ValueError("HTTP browser origins must use a loopback host")
    port = url.port
    if port == 0:
        raise ValueError("Invalid browser origin port")
    default = 80 if url.scheme == "http" else 443
    authority = f"{host}:{port}" if port is not None and port != default else host
    return Origin(f"{url.scheme}://{authority}", authority)


def parse_address(value: str) -> Address:
    if "%" in value:
        raise ValueError("Address scopes are refused")
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def address_key(address: Address) -> str:
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.IPv6Network((int(address), 64), strict=False))
    return str(address)


def peer_address(request: Request) -> Address | None:
    try:
        return parse_address(request.client.host) if request.client is not None else None
    except ValueError:
        return None


class Credentials(StrictModel):
    username: Annotated[str, Field(max_length=64, repr=False)]
    password: Annotated[str, Field(max_length=1024, repr=False)]


class Bootstrap(BaseModel):
    csrf_token: str


class SetupStatus(BaseModel):
    required: bool


class SetupRequest(StrictModel):
    setup_code: Annotated[str, Field(max_length=64, repr=False)]
    username: Annotated[str, Field(max_length=64, repr=False)]
    password: Annotated[str, Field(max_length=1024, repr=False)]


class SessionView(Bootstrap):
    username: str
    role: Role

    @classmethod
    def from_session(cls, session: Session) -> "SessionView":
        return cls(username=session.username, role=session.role, csrf_token=session.csrf_token)


@dataclass(frozen=True)
class ReadAccess:
    conn: sqlite3.Connection
    site: sqlite3.Row
    session: Session


def _set_cookie(response: Response, name: str, value: str, max_age: int) -> None:
    response.set_cookie(
        name, value, max_age=max_age, path="/", secure=True, httponly=True, samesite="strict",
    )


def set_device_cookie(response: Response, value: str) -> None:
    _set_cookie(response, DEVICE_COOKIE, value, DEVICE_SECONDS)


def expire_session_cookie(response: Response) -> None:
    _set_cookie(response, SESSION_COOKIE, "", 0)


def _cookies(request: Request) -> dict[str, str]:
    values = {}
    header = request.headers.get("cookie", "")
    for item in header.split(";") if header else ():
        name, separator, value = item.strip().partition("=")
        if not separator or not name or name in values:
            raise ValueError("Invalid or duplicate cookie")
        values[name] = value
    return values


def _csrf_matches(request: Request, expected: str) -> bool:
    supplied = request.headers.get(CSRF_HEADER)
    return supplied is not None and compare_digest(supplied.encode(), expected.encode())


class AuthHTTP:
    def __init__(
        self, store: Store, origin: Origin | None, *, machine_enabled: bool = False,
        trusted_proxy: Address | None = None,
    ) -> None:
        self.store = store
        self.origin = origin
        self.machine_enabled = machine_enabled
        self.trusted_proxy = trusted_proxy
        self.bootstrap_key = token_bytes(32)

    def from_proxy(self, request: Request) -> bool:
        return self.trusted_proxy is not None and peer_address(request) == self.trusted_proxy

    def client_address(self, request: Request) -> str:
        if self.from_proxy(request):
            try:
                return address_key(parse_address(request.headers.get("x-forwarded-for", "")))
            except ValueError:
                raise HTTPException(400, "The trusted proxy must send one client address") from None
        peer = peer_address(request)
        return "unidentified" if peer is None else address_key(peer)

    async def guard(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        machine = machine_path(request.url.path)
        error_headers = {"Cache-Control": "no-store"} if machine else None
        seen: set[str] = set()
        for raw_name, _ in request.headers.raw:
            name = raw_name.decode("latin1").lower()
            if name == "x-forwarded-for" and self.from_proxy(request):
                if name in seen:
                    return JSONResponse({"detail": "Duplicate security header"}, 400, headers=error_headers)
                seen.add(name)
            elif name == "forwarded" or name.startswith("x-forwarded-") or name == "x-real-ip":
                return JSONResponse({"detail": "Forwarding headers are refused"}, 400, headers=error_headers)
            if name in _AUTH_HEADERS:
                if name in seen:
                    return JSONResponse({"detail": "Duplicate security header"}, 400, headers=error_headers)
                seen.add(name)
        host = request.headers.get("host")
        origin = self.origin
        if origin is None and host is not None:
            # Without a configured origin, bind each request to the address the browser used.
            try:
                origin = canonical_origin(f"{request.scope['scheme']}://{host}")
            except ValueError:
                origin = None
        if origin is None or host != origin.authority:
            return JSONResponse({"detail": "Invalid Host"}, 400, headers=error_headers)
        if machine and self.machine_enabled and request.scope["scheme"] != "https":
            return JSONResponse({"detail": "HTTPS required"}, 400, headers=error_headers)
        try:
            request.state.browser_cookies = _cookies(request)
        except ValueError:
            return JSONResponse({"detail": "Invalid request cookies"}, 400, headers=error_headers)
        if request.method not in _SAFE_METHODS and request.headers.get("origin") != origin.url:
            return JSONResponse({"detail": "Invalid Origin"}, 403, headers=error_headers)
        response = await call_next(request)
        if machine or request.url.path.startswith(("/api/v1/", "/auth/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    def session_token(self, request: Request) -> str | None:
        cookies: dict[str, str] = request.state.browser_cookies
        return cookies.get(SESSION_COOKIE)

    def require_session(self, conn: sqlite3.Connection, request: Request) -> Session:
        session = self.store.resolve(conn, self.session_token(request))
        if session is None:
            raise HTTPException(401, "Sign in required")
        return session

    def require_csrf(self, request: Request, session: Session) -> None:
        if not _csrf_matches(request, session.csrf_token):
            raise HTTPException(403, "Invalid CSRF token")

    @contextmanager
    def read(self, request: Request) -> Iterator[ReadAccess]:
        try:
            # FastAPI can hand the connection between worker threads. The dependency and
            # its handler use the connection sequentially and only within this request.
            with closing(connect(self.store.database, check_same_thread=False)) as conn, transaction(conn):
                site = self.store.verify_site(conn)
                yield ReadAccess(conn, site, self.require_session(conn, request))
        except (FixtureUnavailable, sqlite3.Error) as exc:
            raise HTTPException(503, "Inventory is unavailable") from exc

    def api_read(self, request: Request) -> Iterator[ReadAccess | None]:
        if request.method in {"GET", "HEAD"}:
            with self.read(request) as access:
                yield access
        else:
            yield None

    def issue_bootstrap(self) -> str:
        expires = int(self.store.clock().timestamp()) + BOOTSTRAP_SECONDS
        payload = f"{expires}.{token_hex(32)}"
        return f"{payload}.{self.sign_bootstrap(payload)}"

    def sign_bootstrap(self, payload: str) -> str:
        return digest(self.bootstrap_key, payload.encode("ascii"), "sha256").hex()

    def require_bootstrap_csrf(self, request: Request) -> None:
        cookies: dict[str, str] = request.state.browser_cookies
        token = cookies.get(BOOTSTRAP_COOKIE, "")
        match = _BOOTSTRAP_VALUE.fullmatch(token)
        now = int(self.store.clock().timestamp())
        if (
            match is None or not now < int(match[1]) <= now + BOOTSTRAP_SECONDS
            or not compare_digest(self.sign_bootstrap(f"{match[1]}.{match[2]}"), match[3])
            or not _csrf_matches(request, token)
        ):
            raise HTTPException(403, "Invalid CSRF token")

    def router(self) -> APIRouter:
        router = APIRouter(prefix="/auth")

        @router.get("/bootstrap")
        def bootstrap(response: Response) -> Bootstrap:
            token = self.issue_bootstrap()
            _set_cookie(response, BOOTSTRAP_COOKIE, token, BOOTSTRAP_SECONDS)
            return Bootstrap(csrf_token=token)

        @router.post("/login")
        def login(request: Request, response: Response, credentials: Credentials) -> SessionView:
            self.require_bootstrap_csrf(request)
            address = (self.client_address(request),) if self.store.address_limit else ()
            try:
                cookies: dict[str, str] = request.state.browser_cookies
                result = self.store.login(
                    credentials.username, credentials.password, self.session_token(request),
                    cookies.get(DEVICE_COOKIE), *address,
                )
            except (FixtureUnavailable, sqlite3.Error) as exc:
                raise HTTPException(503, "Sign-in is unavailable") from exc
            if result.throttled:
                raise HTTPException(429, "Sign-in temporarily unavailable")
            if result.session is None or result.token is None:
                raise HTTPException(401, "Invalid username or password")
            _set_cookie(response, SESSION_COOKIE, result.token, SESSION_SECONDS)
            _set_cookie(response, BOOTSTRAP_COOKIE, "", 0)
            if result.device is not None:
                set_device_cookie(response, result.device)
            return SessionView.from_session(result.session)

        @router.get("/session")
        def session(request: Request) -> SessionView:
            with self.read(request) as access:
                return SessionView.from_session(access.session)

        @router.post("/logout", status_code=204)
        def logout(request: Request) -> Response:
            try:
                with closing(connect(self.store.database)) as conn, transaction(conn, write=True):
                    self.store.verify_site(conn)
                    session = self.require_session(conn, request)
                    self.require_csrf(request, session)
                    self.store.delete_session(conn, self.session_token(request))
                    audit.append(
                        conn, session.actor, self.store.clock(), audit.LogoutEvent(session.account_id),
                    )
            except (FixtureUnavailable, sqlite3.Error) as exc:
                raise HTTPException(503, "Sign-out is unavailable") from exc
            response = Response(status_code=204)
            expire_session_cookie(response)
            return response

        return router
