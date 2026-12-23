"""Send sign-ins to a hub from inside its Docker network and print each status and refusal."""

import http.client
import json
import os
import ssl
import sys


def send(
    authority: str, method: str, path: str, headers: dict[str, str], body: str | None = None,
) -> tuple[int, dict[str, str]]:
    # The staged hub serves a self-signed certificate, which the tls case verifies.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection("hub", 8443, timeout=15, context=context)
    try:
        connection.request(method, path, body=body, headers={"Host": authority, **headers})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def attempt(authority: str, username: str, password: str, forwarded: dict[str, str]) -> str:
    status, reply = send(authority, "GET", "/auth/bootstrap", forwarded)
    if status == 200:
        token = reply["csrf_token"]
        headers = {
            **forwarded, "Origin": f"https://{authority}", "X-CSRF-Token": token,
            "Cookie": f"__Host-pp-login={token}", "Content-Type": "application/json",
        }
        body = json.dumps({"username": username, "password": password})
        status, reply = send(authority, "POST", "/auth/login", headers, body)
    return f"{status} {reply.get('detail', 'Signed in')}"


def main() -> None:
    authority, username, count, *address = sys.argv[1:]
    forwarded = {"X-Forwarded-For": address[0]} if address else {}
    password = os.environ["PORTSNPLUGS_TEST_PASSWORD"]
    for _ in range(int(count)):
        print(attempt(authority, username, password, forwarded))


if __name__ == "__main__":
    main()
