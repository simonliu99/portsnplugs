"""Drive the readers case through the hub API from inside the case's internal network.

Usage: python readers-driver.py first
       python readers-driver.py restart <collected_at printed by the first phase>
Standard library only: it runs in the staged image. The account comes from
PORTSNPLUGS_TEST_USERNAME and PORTSNPLUGS_TEST_PASSWORD.
"""

import http.client
import json
import os
import socket
import ssl
import sys
import time
from typing import Any

ORIGIN = "https://hub:8443"
SERIAL = "SYNTH-NUT-0001"
OTHER_SERIAL = "SYNTH-UPS-9999"
READERS = "/api/v1/reader-sources"


class Hub:
    def __init__(self) -> None:
        # The hub's certificate is generated in its container, so this client does not verify it.
        self.context = ssl.create_default_context()
        self.context.check_hostname = False
        self.context.verify_mode = ssl.CERT_NONE
        self.cookies: dict[str, str] = {}
        self.csrf: str | None = None

    def request(
        self, method: str, path: str, body: object = None, headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        connection = http.client.HTTPSConnection("hub", 8443, timeout=30, context=self.context)
        sent = {"Host": "hub:8443", "Origin": ORIGIN, **(headers or {})}
        if self.cookies:
            sent["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        if self.csrf is not None:
            sent.setdefault("X-CSRF-Token", self.csrf)
        data = None
        if body is not None:
            sent["Content-Type"] = "application/json"
            data = json.dumps(body)
        try:
            connection.request(method, path, body=data, headers=sent)
            response = connection.getresponse()
            raw = response.read()
            for header in response.headers.get_all("set-cookie") or []:
                name, _, rest = header.partition("=")
                value = rest.split(";", 1)[0]
                if value:
                    self.cookies[name] = value
                else:
                    self.cookies.pop(name, None)
            return response.status, json.loads(raw) if raw else None
        finally:
            connection.close()

    def sign_in(self) -> None:
        status, bootstrap = self.request("GET", "/auth/bootstrap")
        assert status == 200, status
        status, session = self.request(
            "POST", "/auth/login", {
                "username": os.environ["PORTSNPLUGS_TEST_USERNAME"],
                "password": os.environ["PORTSNPLUGS_TEST_PASSWORD"],
            },
            {"X-CSRF-Token": bootstrap["csrf_token"]},
        )
        assert status == 200, status
        self.csrf = session["csrf_token"]

    def expect(self, method: str, path: str, status: int, body: object = None, **headers: str) -> Any:
        actual, reply = self.request(method, path, body, headers)
        assert actual == status, (method, path, actual, reply)
        return reply


def source(name: str, host: str) -> dict[str, object]:
    return {
        "adapter": "nut", "name": name, "host": host, "port": 3493, "options": {"ups_name": "ups"},
        "interval_seconds": 30, "timeout_seconds": 5, "freshness_seconds": 120,
    }


def wait_for_reading(hub: Hub, after: str | None) -> dict[str, Any]:
    deadline = time.monotonic() + 60
    while True:
        power = hub.expect("GET", "/api/v1/power", 200)
        named = [ups for ups in power["ups"] if ups["asset"]["name"] == "Synthetic UPS"]
        if named:
            ups, = named
            observation = ups["observation"]
            if observation is not None and observation["quality"] == "fresh" and observation["collected_at"] != after:
                result: dict[str, Any] = ups
                return result
        assert time.monotonic() < deadline, f"No fresh UPS reading: {power}"
        time.sleep(0.5)


def first(hub: Hub) -> None:
    assert hub.expect("GET", "/api/v1/inventory", 200)["assets"] == []
    refused = hub.expect("POST", READERS, 422, source("Loopback UPS", "127.0.0.1"))
    assert refused["detail"] == "target_refused", refused

    created = hub.expect("POST", READERS, 201, source("Synthetic UPS", socket.gethostbyname("nut")))
    found = hub.expect("POST", f"{READERS}/{created['id']}/discover", 200)
    assert (found["identities"], found["bound_identity"], found["provenance"]) == ([SERIAL], None, "NUT upsd"), found
    enabled = hub.expect(
        "POST", f"{READERS}/{created['id']}/enable", 200, {"identity": found["identities"][0]},
        **{"If-Match": '"reader-1"'},
    )
    assert (enabled["identity"], enabled["generation"]) == (SERIAL, 1), enabled

    ups = wait_for_reading(hub, None)
    observation = ups["observation"]
    assert ups["asset"]["name"] == "Synthetic UPS" and ups["asset"]["id"] == created["asset_id"], ups
    assert (observation["identity"], observation["capability"], observation["mode"]) == ("verified", "reader", "live")
    values = (ups["state"]["value"], ups["charge"]["value"], ups["load"]["value"], ups["runtime"]["value"])
    assert values == ("online", 87, 31, 2400), values

    other = hub.expect("POST", READERS, 201, source("Other UPS", socket.gethostbyname("nut-other")))
    found = hub.expect("POST", f"{READERS}/{other['id']}/discover", 200)
    assert found["identities"] == [OTHER_SERIAL], found
    refused = hub.expect(
        "POST", f"{READERS}/{other['id']}/enable", 409, {"identity": SERIAL}, **{"If-Match": '"reader-1"'},
    )
    assert refused["detail"] == "identity_mismatch", refused
    print(json.dumps({"collected_at": observation["collected_at"], "values": values}))


def restart(hub: Hub, previous: str) -> None:
    listed = hub.expect("GET", READERS, 200)["sources"]
    assert sorted((item["identity"] or "", item["enabled"]) for item in listed) == [("", False), (SERIAL, True)], listed
    ups = wait_for_reading(hub, previous)
    other = [item for item in hub.expect("GET", "/api/v1/power", 200)["ups"] if item["asset"]["name"] == "Other UPS"]
    assert [item["observation"] for item in other] == [None], other
    print(json.dumps({"collected_at": ups["observation"]["collected_at"], "charge": ups["charge"]["value"]}))


def main() -> None:
    hub = Hub()
    hub.sign_in()
    if sys.argv[1] == "first":
        first(hub)
    else:
        restart(hub, sys.argv[2])


if __name__ == "__main__":
    main()
