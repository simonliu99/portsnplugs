import json
import os
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.auth.http import BOOTSTRAP_COOKIE, DEVICE_COOKIE, SESSION_COOKIE
from hub.demo import fixture_initialize
from hub.tests.support import ORIGIN, login, provision

SHELL = b"<!doctype html><html><title>Fixture A</title><div>Shell A</div></html>"
PAGES = ("/", "/networking", "/power", "/nodes", "/nodes/fixture-node", "/sources", "/audit", "/settings", "/accounts")
HASHED = "/assets/bundle-Alpha123.js"
LOOSE = "/assets/loose-Loose123.js"
STABLE = "/assets/stable.css"
CSS = "/assets/theme-Theme123.css"
IMAGE = "/assets/diagram-Image123.svg"
IMMUTABLE = "public, max-age=31536000, immutable"
DOCUMENT = {"Accept": "text/html"}


@pytest.fixture
def static(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_bytes(SHELL)
    for path in (HASHED, LOOSE, STABLE, CSS, IMAGE):
        (dist / path[1:]).write_bytes(b"asset")
    (dist / ".vite").mkdir()
    (dist / ".vite/manifest.json").write_text(json.dumps({
        "index.html": {"file": HASHED[1:], "css": [CSS[1:], STABLE[1:]], "assets": [IMAGE[1:]]},
    }))
    return dist


def browser_app(database: Path, static: Path) -> FastAPI:
    return create_app(database=database, fixture="dual", origin=ORIGIN, static=static, schedule=False,
                      announce=lambda _line: None)


def assert_security(response: httpx.Response) -> None:
    directives = dict(part.strip().split(" ", 1) for part in response.headers["content-security-policy"].split(";"))
    assert directives == {
        "default-src": "'none'", "script-src": "'self'", "connect-src": "'self'", "style-src": "'self'",
        "style-src-elem": "'self' 'unsafe-inline'", "style-src-attr": "'none'", "img-src": "'self'",
        "font-src": "'self'", "form-action": "'self'", "base-uri": "'none'", "object-src": "'none'",
        "frame-ancestors": "'none'",
    }
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "strict-transport-security" not in response.headers


@pytest.mark.parametrize("path", ["/", HASHED], ids=["shell", "asset"])
def test_security_headers_cover_shell_and_asset(tmp_path: Path, static: Path, path: str) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        response = client.get(path)
        assert response.status_code == 200
        assert "content-security-policy" in response.headers


def test_security_headers_cover_response_paths(tmp_path: Path, static: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database, "editor")
    app = browser_app(database, static)

    @app.get("/broken")
    async def broken() -> None:
        raise RuntimeError("Private failure detail")

    with TestClient(app, base_url=ORIGIN, raise_server_exceptions=False) as client:
        shell = client.get("/")
        assert shell.status_code == 200
        assert_security(shell)
        revalidated = client.get("/", headers={"If-None-Match": shell.headers["etag"]})
        assert revalidated.status_code == 304
        assert_security(revalidated)
        for response, status in (
            (client.get(HASHED), 200),
            (client.get("/missing", headers=DOCUMENT), 404),
            (client.get("/missing"), 404),
            (client.get("/readyz"), 200),
            (client.get("/", headers={"Host": "other.test"}), 400),
            (client.get("/", headers={"Forwarded": "for=127.0.0.1"}), 400),
            (client.get("/", headers={"Cookie": "broken-cookie"}), 400),
            (client.get("/auth/session"), 401),
            (client.get("/api/v1/inventory"), 401),
            (client.post("/auth/login"), 403),
            (client.post("/auth/login", headers={"Origin": ORIGIN}, json={}), 422),
            (client.get("/broken"), 500),
        ):
            assert response.status_code == status, response.text
            assert_security(response)
            if response.request.url.path.startswith(("/auth/", "/api/v1/")) and status != 403:
                assert response.headers["cache-control"] == "no-store"
            if status == 500:
                assert response.headers["content-type"].startswith("text/plain")
                assert response.text == "Internal Server Error"

        bootstrap = client.get("/auth/bootstrap")
        signed_in = client.post(
            "/auth/login", headers={"Origin": ORIGIN, "X-CSRF-Token": bootstrap.json()["csrf_token"]},
            json={"username": account.username, "password": account.password},
        )
        assert signed_in.status_code == 200
        assert_security(signed_in)
        assert signed_in.headers["cache-control"] == "no-store"
        assert [value.partition("=")[0] for value in signed_in.headers.get_list("set-cookie")] == [
            SESSION_COOKIE, BOOTSTRAP_COOKIE, DEVICE_COOKIE,
        ]


def test_security_headers_cover_oversized_requests(tmp_path: Path, static: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        response = client.post("/auth/login", content=b"x" * 20_000)
        assert response.status_code == 413
        assert response.headers["content-type"] == "text/plain; charset=utf-8"
        assert response.text == "Content Too Large"
        assert_security(response)


def test_shell_validates_etags_by_content(tmp_path: Path, static: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    old_index = (static / "index.html").stat()
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        original = client.get("/")
        assert original.status_code == 200 and original.content == SHELL
        etag = original.headers["etag"]
        assert etag.startswith('"') and etag.endswith('"') and len(etag) > 2
        for page in PAGES:
            response = client.get(page)
            assert response.status_code == 200 and response.content == SHELL
            assert response.headers["cache-control"] == "no-cache"
            assert response.headers["etag"] == etag
            assert "last-modified" not in response.headers
            for validator in (etag, f"W/{etag}", f'"other,tag", W/{etag}', "*"):
                cached = client.get(page, headers={"If-None-Match": validator})
                assert cached.status_code == 304 and cached.content == b"", (page, validator)
                assert cached.headers["cache-control"] == "no-cache"
                assert cached.headers["etag"] == etag
                assert "last-modified" not in cached.headers
        for headers in ({"If-None-Match": '"unmatched"'}, {"If-Modified-Since": "Wed, 01 Jan 2053 00:00:00 GMT"}):
            response = client.get("/", headers=headers)
            assert response.status_code == 200 and response.content == SHELL

    changed = SHELL.replace(b"Shell A", b"Shell B")
    index = static / "index.html"
    index.write_bytes(changed)
    os.utime(index, ns=(old_index.st_atime_ns, old_index.st_mtime_ns))
    assert (index.stat().st_size, index.stat().st_mtime_ns) == (old_index.st_size, old_index.st_mtime_ns)
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        response = client.get("/", headers={"If-None-Match": etag})
        assert response.status_code == 200 and response.content == changed
        assert response.headers["etag"] != etag


def test_immutable_requires_manifest_and_hash(tmp_path: Path, static: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        for path in (HASHED, CSS, IMAGE):
            bundled = client.get(path)
            assert bundled.status_code == 200 and bundled.headers["cache-control"] == IMMUTABLE
            cached = client.get(path, headers={"If-None-Match": bundled.headers["etag"]})
            assert cached.status_code == 304 and cached.headers["cache-control"] == IMMUTABLE
        partial = client.get(HASHED, headers={"Range": "bytes=1-1"})
        assert partial.status_code == 206 and partial.content == b"s"
        assert partial.headers["content-range"] == "bytes 1-1/5"
        assert partial.headers["cache-control"] == IMMUTABLE
        for path in (LOOSE, STABLE):
            revalidate = client.get(path)
            assert revalidate.status_code == 200 and revalidate.headers["cache-control"] == "no-cache"
        for error, status in (
            (client.get("/assets/missing-Abcdef12.js"), 404),
            (client.post(HASHED, headers={"Origin": ORIGIN}), 405),
            (client.get(HASHED, headers={"Range": "bytes=10-10"}), 416),
        ):
            assert error.status_code == status
            assert "immutable" not in error.headers.get("cache-control", "")

    manifest = static / ".vite/manifest.json"
    for invalid in (b"{", b"\xff", json.dumps({"entry": {"file": HASHED[1:], "css": [1]}}).encode(), None):
        if invalid is None:
            manifest.unlink()
        else:
            manifest.write_bytes(invalid)
        with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
            response = client.get(HASHED)
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-cache"


def test_document_404_negotiation(tmp_path: Path, static: Path) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    account = provision(database)
    app = browser_app(database, static)

    @app.get("/matched-missing")
    async def matched_missing() -> None:
        raise HTTPException(404, "Matched route detail")

    with TestClient(app, base_url=ORIGIN) as client:
        login(client, account)
        for path in ("/matched-neighbor", "/apiary", "/assets-list", "/unknown"):
            document = client.get(path, headers={"Accept": 'application/json, Text/Html;q=0.8, */*;q=0.1'})
            assert document.status_code == 404
            assert document.headers["content-type"].startswith("text/html")
            assert '<a href="/">Return to Ports and Plugs</a>' in document.text
            assert path not in document.text
        head = client.head("/unknown", headers=DOCUMENT)
        assert head.status_code == 404 and head.content == b""
        assert head.headers["content-type"].startswith("text/html")

        del client.headers["accept"]
        for accept in (None, "*/*", "text/*", "text/html;q=0, */*;q=1", "application/json",
                       'application/example; x="before,text/html,after"', "text/html;q=invalid"):
            response = client.get("/unknown", headers={"Accept": accept} if accept is not None else {})
            assert response.status_code == 404 and response.json() == {"detail": "Not Found"}
            assert response.headers["content-type"] == "application/json"

        for path, detail in (
            ("/api", "Not Found"), ("/api/v1/missing", "Not Found"),
            ("/auth", "Not Found"), ("/auth/missing", "Not Found"),
            ("/assets", "Not Found"), ("/assets/missing.js", "Not Found"),
            ("/readyz/subpath", "Not Found"), ("/matched-missing", "Matched route detail"),
            ("/api/v1/nodes/missing", "Node not found"),
        ):
            response = client.get(path, headers=DOCUMENT)
            assert response.status_code == 404, (path, response.text)
            assert response.headers["content-type"] == "application/json", path
            assert response.json() == {"detail": detail}, path
            assert "vary" not in response.headers, path
        ready = client.get("/readyz", headers=DOCUMENT)
        assert ready.status_code == 200 and ready.json() == {"status": "ready"}
        wrong_method = client.post("/networking", headers={**DOCUMENT, "Origin": ORIGIN})
        assert wrong_method.status_code == 405 and wrong_method.json() == {"detail": "Method Not Allowed"}

    with TestClient(browser_app(database, tmp_path / "absent"), base_url=ORIGIN) as client:
        response = client.get("/unknown", headers=DOCUMENT)
        assert response.status_code == 404 and response.json() == {"detail": "Not Found"}
        assert "vary" not in response.headers


@pytest.mark.parametrize("accept, media_type", [("text/html", "text/html"), ("*/*", "application/json")])
def test_document_404_varies_and_does_not_store(
    tmp_path: Path, static: Path, accept: str, media_type: str,
) -> None:
    database = tmp_path / "inventory.db"
    fixture_initialize(database, "dual")
    with TestClient(browser_app(database, static), base_url=ORIGIN) as client:
        response = client.get("/unknown", headers={"Accept": accept})
        assert response.status_code == 404
        assert response.headers["content-type"].split(";", 1)[0] == media_type
        assert response.headers["Vary"] == "Accept"
        assert response.headers["Cache-Control"] == "no-store"
