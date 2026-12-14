"""TLS and Host checks against a staged hub listener, run on the host or in the image."""

import hashlib
import http.client
import socket
import ssl
import sys
from pathlib import Path


def unverified() -> ssl.SSLContext:
    # The staged hub serves a self-signed certificate; these checks compare it directly.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def served_der(port: int, host: str = "127.0.0.1") -> bytes:
    with socket.create_connection((host, port), timeout=5) as raw:
        with unverified().wrap_socket(raw, server_hostname="localhost") as tls:
            der = tls.getpeercert(binary_form=True)
    assert der, "The listener presented no certificate"
    return der


def response(port: int, method: str, path: str, headers: dict[str, str]) -> tuple[int, bytes]:
    connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=unverified())
    try:
        connection.request(method, path, body=b"{}" if method == "POST" else None,
                           headers={**headers, "Content-Type": "application/json"})
        reply = connection.getresponse()
        return reply.status, reply.read()
    finally:
        connection.close()


def status(port: int, method: str, path: str, headers: dict[str, str]) -> int:
    return response(port, method, path, headers)[0]


def verify(port: int, cafile: str, name: str) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=name):
                return "verified"
    except ssl.SSLCertVerificationError as exc:
        return exc.reason or "CERTIFICATE_VERIFY_FAILED"


def main() -> None:
    command, port, *arguments = sys.argv[1:]
    number = int(port)
    if command == "fingerprint":
        print(hashlib.sha256(served_der(number)).hexdigest())
    elif command == "der-equal":
        expected = ssl.PEM_cert_to_DER_cert(Path(arguments[0]).read_text(encoding="ascii"))
        assert served_der(number) == expected, "The served certificate differs from the expected PEM"
        print("served certificate matches", Path(arguments[0]).name)
    elif command == "der-at":
        # der-at <port> <host> <pem> [refused-ok]: the listener at host serves the PEM's certificate,
        # or, with refused-ok, refuses the connection (ConnectionRefusedError only).
        host, pem, *flags = arguments
        expected = ssl.PEM_cert_to_DER_cert(Path(pem).read_text(encoding="ascii"))
        try:
            served = served_der(number, host)
        except ConnectionRefusedError:
            if flags == ["refused-ok"]:
                print(f"{host} refused the connection")
                return
            raise
        if served != expected:
            raise SystemExit(f"The certificate served on {host} differs from {Path(pem).name}")
        print(f"served certificate on {host} matches {Path(pem).name}")
    elif command == "response":
        method, path, *pairs = arguments
        headers = dict(pair.split("=", 1) for pair in pairs)
        code, body = response(number, method, path, headers)
        print(code, body.decode("utf-8", "replace"))
    elif command == "plain":
        with socket.create_connection(("127.0.0.1", number), timeout=5) as raw:
            raw.sendall(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            raw.settimeout(5)
            try:
                reply = raw.recv(64)
            except (ConnectionResetError, TimeoutError):
                reply = b""
        assert not reply.startswith(b"HTTP/"), "Plain HTTP received an HTTP status line"
        print("plain HTTP got no status line")
    elif command == "status":
        method, path, *pairs = arguments
        headers = dict(pair.split("=", 1) for pair in pairs)
        print(status(number, method, path, headers))
    elif command == "verify":
        cafile, *names = arguments
        for name in names:
            print(name, verify(number, cafile, name))
    else:
        raise SystemExit(f"Unknown TLS probe command {command}")


if __name__ == "__main__":
    main()
