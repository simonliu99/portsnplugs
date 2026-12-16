"""Start the packaged HTTPS hub, or check its readiness with `ready`."""

import argparse
import http.client
import ipaddress
import json
import logging
import os
import shutil
import ssl
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from hub.auth.http import Origin, canonical_origin
from hub.auth.machine import MACHINE_LOGGER
from hub.db import data_volume_lock, initialize
from hub.demo import fixture_initialize
from hub.live import LiveVolume, load_site

PORT = 8443
DEFAULT_DATABASE = "/data/inventory.db"


def require_https_origin() -> Origin | None:
    value = os.environ.get("PORTSNPLUGS_ORIGIN", "")
    if not value:
        if os.environ.get("PORTSNPLUGS_MACHINE_API") == "1":
            raise SystemExit("Machine access requires an exact HTTPS origin")
        return None
    if urlsplit(value).scheme.lower() != "https":
        raise SystemExit("PORTSNPLUGS_ORIGIN must be an https origin")
    try:
        return canonical_origin(value)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None


def ensure_volume(database: Path) -> None:
    site = os.environ.get("PORTSNPLUGS_SITE", "")
    fixture = os.environ.get("PORTSNPLUGS_FIXTURE", "")
    if bool(site) == bool(fixture):
        raise SystemExit("Configure either PORTSNPLUGS_SITE or PORTSNPLUGS_FIXTURE")
    try:
        if site:
            live = LiveVolume(load_site(Path(site)))
            initialize(database, live.site.site_id, live.site.name, live.profile, if_missing=True)
        else:
            fixture_initialize(database, fixture, if_missing=True)
    except ValueError as exc:
        # Validation errors from other libraries can contain the rejected value.
        raise SystemExit(exc.args[0] if type(exc) is ValueError else "Invalid site configuration") from None
    except OSError as exc:
        raise SystemExit(f"Could not prepare the data volume: {exc}") from None


def subject_alt_name(origin: Origin | None) -> str:
    if origin is None:
        return "DNS:localhost"
    host = urlsplit(origin.url).hostname or ""
    try:
        return f"IP:{ipaddress.ip_address(host)}"
    except ValueError:
        return f"DNS:{host}"


def openssl_pair(directory: Path, san: str) -> None:
    command = [
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-days", "825", "-subj", "/CN=Ports and Plugs", "-addext", f"subjectAltName={san}",
        # Explicit end-entity TLS server certificate.
        "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
        "-keyout", str(directory / "key.pem"), "-out", str(directory / "cert.pem"),
    ]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit("Could not generate the TLS certificate") from None
    if result.returncode != 0:
        raise SystemExit("Could not generate the TLS certificate")


def load_pair(cert: Path, key: Path) -> None:
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)


def ensure_certificate(
    directory: Path,
    origin: Origin | None,
    *,
    generate: Callable[[Path, str], None] = openssl_pair,
    load: Callable[[Path, Path], None] = load_pair,
) -> tuple[Path, Path]:
    tls = directory / "tls"
    cert, key = tls / "cert.pem", tls / "key.pem"
    # An existing directory belongs to the owner: check it and never write to it.
    if os.path.lexists(tls):
        if not (cert.is_file() and key.is_file()):
            raise SystemExit(
                f"TLS needs both {cert} and {key}; supply both or remove {tls} to generate a new pair"
            )
        try:
            load(cert, key)
        except (OSError, ValueError):
            raise SystemExit(f"TLS certificate and key in {tls} do not load as a pair") from None
        return cert, key
    previous = os.umask(0o077)
    try:
        for entry in directory.iterdir():
            if entry.name.startswith(".tls-"):
                shutil.rmtree(entry)
        staging = Path(tempfile.mkdtemp(prefix=".tls-", dir=directory))
        generate(staging, subject_alt_name(origin))
        os.rename(staging, tls)
    finally:
        os.umask(previous)
    return cert, key


def run(cert: Path, key: Path) -> None:
    import uvicorn

    machine_enabled = os.environ.get("PORTSNPLUGS_MACHINE_API") == "1"
    if machine_enabled:
        logger = logging.getLogger(MACHINE_LOGGER)
        logger.handlers = [logging.StreamHandler()]
        logger.setLevel(logging.INFO)
        logger.propagate = False
    uvicorn.run(
        "hub.app:create_app", factory=True, host="0.0.0.0", port=PORT,
        ssl_certfile=str(cert), ssl_keyfile=str(key), proxy_headers=False, workers=1,
        access_log=not machine_enabled,
    )


def ready() -> None:
    value = os.environ.get("PORTSNPLUGS_ORIGIN", "")
    authority = canonical_origin(value).authority if value else f"127.0.0.1:{PORT}"
    # The check reaches this container's own listener, whose certificate may be self-signed.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=2, context=context)
    try:
        connection.request("GET", "/readyz", headers={"Host": authority})
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read(128)) != {"status": "ready"}:
            raise SystemExit(f"Readiness failed with HTTP {response.status}")
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Readiness failed: {type(exc).__name__}") from None
    finally:
        connection.close()


def serve() -> None:
    origin = require_https_origin()
    database = Path(os.environ.get("PORTSNPLUGS_DATABASE", DEFAULT_DATABASE))
    try:
        database.parent.mkdir(parents=True, exist_ok=True)
        with data_volume_lock(database.parent):
            ensure_volume(database)
            cert, key = ensure_certificate(database.parent, origin)
            run(cert, key)
    except OSError as exc:
        raise SystemExit(f"Could not access the data volume: {exc}") from None


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m hub.serve")
    parser.add_argument("command", nargs="?", choices=("serve", "ready"), default="serve")
    args = parser.parse_args(argv)
    if args.command == "ready":
        ready()
    else:
        serve()


if __name__ == "__main__":
    main()
