"""Drive the readers case through the hub API from inside the case's internal network.

Usage: python readers-driver.py first
       python readers-driver.py restart <collected_at printed by the first phase>
       python readers-driver.py pdu | redfish
       python readers-driver.py v3-first | v3-no-key | v3-returned | v3-paused | v3-enable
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
INVENTORY = "/api/v1/inventory"
COMMUNITY = "SYNTH-RO-COMMUNITY-42"
REDFISH_USERNAME = "synth-rf-monitor"
REDFISH_PASSWORD = "synth-rf-reader-key"
REDFISH_UUID = "b3f1e8d7-19b8-4ac6-b690-760d742d68a3"
DUAL_UUID = "0f453c89-9e31-4f42-ab2a-3ad725e749d7"
IPMI_USERNAME = "fixture-reader"
IPMI_PASSWORD = "synthetic-ipmi-17"
IPMI_GUID = "0102030405060708090a0b0c0d0e0f10"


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

    def sign_in(self, *, viewer: bool = False) -> None:
        prefix = "PORTSNPLUGS_TEST_VIEWER" if viewer else "PORTSNPLUGS_TEST"
        status, bootstrap = self.request("GET", "/auth/bootstrap")
        assert status == 200, status
        status, session = self.request(
            "POST", "/auth/login", {
                "username": os.environ[prefix + "_USERNAME"],
                "password": os.environ[prefix + "_PASSWORD"],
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


def pdu(hub: Hub) -> None:
    assert hub.expect("GET", INVENTORY, 200)["assets"] == []
    sources = {}
    for name in ("sentry4", "sentry3", "other"):
        item = hub.expect("POST", READERS, 201, {
            "adapter": "snmp-sentry", "name": name, "host": socket.gethostbyname(name), "port": 1161,
            "credential": {"community": COMMUNITY}, "options": {},
        })
        sources[name] = item["asset_id"]
        path = f"{READERS}/{item['id']}"
        if name == "other":
            assert hub.expect("POST", path + "/discover", 502) == {"detail": "unsupported"}
            continue
        generation = name[-1]
        provenance = f"Sentry{generation}-MIB"
        found = hub.expect("POST", path + "/discover", 200)
        assert found["provenance"] == provenance
        assert found["identities"] == [f"SYNTH-S{generation}-0001", f"SYNTH-S{generation}-0002"]
        enabled = hub.expect("POST", path + "/enable", 200, {"identity": found["identities"][0]},
                             **{"If-Match": '"reader-1"'})
        assert (enabled["created"], enabled["missing"], enabled["skipped"]) == (10, 0, 0), enabled

    deadline = time.monotonic() + 60
    while True:
        power = hub.expect("GET", "/api/v1/power", 200)["pdus"]
        observed = {item["asset"]["name"]: item for item in power}
        if all((observed[name]["observation"] or {}).get("quality") == "fresh" for name in ("sentry4", "sentry3")):
            break
        assert time.monotonic() < deadline, power
        time.sleep(0.2)
    selected = None
    for name in ("sentry4", "sentry3"):
        item = observed[name]
        assert item["observation"]["provenance"] == f"Sentry{name[-1]}-MIB"
        assert item["observation"]["identity"] == "verified"
        outlets = {outlet["label"]: outlet for bank in item["banks"] for outlet in bank["outlets"]}
        assert len(outlets) == 8
        assert [outlets[f"AA{number}"]["energized"]["value"] for number in (1, 2, 3)] == [True, False, None]
        if name == "sentry4":
            selected = outlets["AA1"]["id"]
    assert selected is not None
    assert observed["other"]["banks"] == [] and observed["other"]["observation"] is None

    def write(path: str, body: object) -> Any:
        revision = hub.expect("GET", INVENTORY, 200)["revision"]
        return hub.expect("POST", INVENTORY + path, 201, body, **{"If-Match": f'"inventory-{revision}"'})

    node = write("/assets", {"kind": "node", "name": "Synthetic node"})["id"]
    psu = write(f"/assets/{node}/components", {"kind": "psu", "label": "PSU 1"})["id"]
    link = write("/links", {
        "kind": "power_feed", "a": {"asset_id": sources["sentry4"], "component_id": selected},
        "b": {"asset_id": node, "component_id": psu}, "confirmed": True, "evidence_note": "Synthetic verified feed",
    })["id"]
    node_view = hub.expect("GET", f"/api/v1/nodes/{node}", 200)["node"]
    assigned, = [outlet for item in node_view["pdus"] for bank in item["banks"] for outlet in bank["outlets"]]
    assert (assigned["id"], assigned["link"]["id"], assigned["energized"]["value"]) == (selected, link, True)
    print(json.dumps({"sentry4": "fresh", "sentry3": "fresh", "other": "unsupported", "linked_outlet": "energized"}))


def switch(hub: Hub) -> None:
    assert hub.expect("GET", INVENTORY, 200)["assets"] == []
    identity = "02:15:00:00:00:01"
    name = "Synthetic switch"
    source = hub.expect("POST", READERS, 201, {
        "adapter": "snmp-switch", "name": name, "host": socket.gethostbyname("switch"), "port": 1161,
        "credential": {"community": COMMUNITY},
    })
    asset = source["asset_id"]
    created, = hub.expect("GET", INVENTORY, 200)["assets"]
    assert created["id"] == asset and created["components"] == []
    path = f"{READERS}/{source['id']}"
    found = hub.expect("POST", path + "/discover", 200)
    assert found["identities"] == [identity] and found["provenance"] == "Dell OS9 SNMP"
    revision = hub.expect("GET", INVENTORY, 200)["revision"]
    enabled = hub.expect("POST", path + "/enable", 200, {"identity": found["identities"][0]},
                         **{"If-Match": '"reader-1"'})
    assert (enabled["created"], enabled["adopted"], enabled["skipped"]) == (2, 0, 2), enabled
    inventory = hub.expect("GET", INVENTORY, 200)
    assert inventory["revision"] == revision + 1
    components = inventory["assets"][0]["components"]
    assert {(part["kind"], part["label"]) for part in components} == {("port", "Ethernet 1/1"), ("port", "Ethernet 1/2")}
    port_id, = [part["id"] for part in components if part["label"] == "Ethernet 1/1"]

    def write(path: str, body: object) -> Any:
        current = hub.expect("GET", INVENTORY, 200)["revision"]
        return hub.expect("POST", INVENTORY + path, 201, body, **{"If-Match": f'"inventory-{current}"'})

    node = write("/assets", {"kind": "node", "name": "Synthetic node"})["id"]
    interface = write(f"/assets/{node}/components", {"kind": "interface", "label": "Test NIC"})["id"]
    link = write("/links", {
        "kind": "ethernet", "a": {"asset_id": asset, "component_id": port_id},
        "b": {"asset_id": node, "component_id": interface}, "confirmed": True, "evidence_note": "Synthetic verified link",
    })["id"]

    deadline = time.monotonic() + 60
    while True:
        node_view = hub.expect("GET", f"/api/v1/nodes/{node}", 200)["node"]
        item, = node_view["switches"]
        reading = item["observation"] or {}
        if reading.get("quality") == "fresh":
            break
        assert time.monotonic() < deadline, reading
        time.sleep(0.2)
    assert (reading["identity"], reading["provenance"]) == ("verified", "Dell OS9 SNMP")
    assigned, = item["ports"]
    assert (assigned["id"], assigned["link"]["id"]) == (port_id, link)
    assert assigned["speed"]["value"] == 10000 and assigned["vlans"]["value"] == [10]
    assert assigned["macs"]["value"] == ["02:15:00:00:01:10", "02:15:00:00:01:11", "02:15:00:00:01:12"]
    networking, = hub.expect("GET", "/api/v1/networking", 200)["switches"]
    other, = [port for port in networking["ports"] if port["id"] != port_id]
    assert other["vlans"]["value"] == [] and other["macs"]["value"] == ["02:15:00:00:01:10"]
    print(json.dumps({"identity": identity, "ethernet_ports": len(components), "linked_switch_port": assigned["label"]}))


V3_IDENTITY = "02:15:00:00:00:01"
V3_CREDENTIAL = {
    "username": "synth-v3-reader", "authentication_passphrase": "synth-v3-auth-phrase",
    "privacy_passphrase": "synth-v3-priv-phrase",
}


def collected(hub: Hub, view: str, group: str, after: str) -> str:
    deadline = time.monotonic() + 60
    while True:
        item, = hub.expect("GET", f"/api/v1/{view}", 200)[group]
        reading = item["observation"] or {}
        at: str = reading.get("collected_at") or ""
        if reading.get("quality") == "fresh" and at > after:
            return at
        assert time.monotonic() < deadline, (view, after, reading)
        time.sleep(0.2)


def commission_v3(hub: Hub) -> None:
    for adapter, host, options, credential, identity in (
        ("snmp-sentry", "sentry4", {}, {"community": COMMUNITY}, "SYNTH-S4-0001"),
        ("snmp-switch-v3", "switch-v3-boots-7", {"engine_id": "0x800000000473796E74683033"}, V3_CREDENTIAL,
         V3_IDENTITY),
    ):
        created = hub.expect("POST", READERS, 201, {
            "adapter": adapter, "name": host, "host": socket.gethostbyname(host), "port": 1161,
            "options": options, "credential": credential, "interval_seconds": 30, "freshness_seconds": 600,
        })
        path = f"{READERS}/{created['id']}"
        found = hub.expect("POST", path + "/discover", 200)
        assert identity in found["identities"], found
        hub.expect("POST", path + "/enable", 200, {"identity": identity}, **{"If-Match": '"reader-1"'})


def v3(hub: Hub, phase: str) -> None:
    started = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    if phase == "v3-first":
        commission_v3(hub)
    listed = {item["adapter"]: item for item in hub.expect("GET", READERS, 200)["sources"]}
    assert set(listed) == {"snmp-switch-v3", "snmp-sentry"}, sorted(listed)
    assert listed["snmp-sentry"]["enabled"] is True, listed["snmp-sentry"]
    source = listed["snmp-switch-v3"]
    path = f"{READERS}/{source['id']}"
    revision = {"If-Match": f'"reader-{source["revision"]}"'}
    state = tuple(source[key] for key in ("enabled", "restore_inhibited", "credential_set", "credential_available"))
    wanted = {"v3-no-key": (True, False, True, False), "v3-paused": (False, True, True, True),
              "v3-enable": (False, True, True, True)}.get(phase, (True, False, True, True))
    assert state == wanted, (phase, state)
    result = {"phase": phase, "pdu": collected(hub, "power", "pdus", started)}
    if phase == "v3-no-key":
        deadline = time.monotonic() + 60
        while True:
            item, = hub.expect("GET", "/api/v1/networking", 200)["switches"]
            code = (item["observation"] or {}).get("failure")
            if code == "credential_unavailable":
                break
            assert time.monotonic() < deadline, item["observation"]
            time.sleep(0.2)
        refused = hub.expect("PATCH", path, 409, {"credential": V3_CREDENTIAL}, **revision)
        assert refused == {"detail": "key_unavailable"}, refused
        result["v3"] = code
    elif phase == "v3-paused":
        result["pdu"] = collected(hub, "power", "pdus", result["pdu"])
    else:
        if phase == "v3-enable":
            hub.expect("POST", path + "/enable", 200, {"identity": V3_IDENTITY}, **revision)
        result["v3"] = collected(hub, "networking", "switches", started)
    print(json.dumps(result))


def test_packaged_redfish_source(editor: Hub) -> None:
    address = socket.gethostbyname("redfish")
    created = editor.expect("POST", READERS, 201, {
        "adapter": "bmc", "name": "Synthetic Redfish BMC", "host": address, "port": 8444,
        "options": {"protocol": "redfish"},
        "credential": {"redfish": {"username": REDFISH_USERNAME, "password": REDFISH_PASSWORD}},
    })
    path = f"{READERS}/{created['id']}"
    preview = editor.expect("POST", path + "/discover", 200)
    assert preview["identities"] == []
    pin = preview["presented_certificate_sha256"]
    assert isinstance(pin, str) and len(pin) == 64
    edit = editor.expect("PATCH", path, 200, {"options": {"protocol": "redfish", "redfish_sha256": pin}},
                         **{"If-Match": f'"reader-{preview["revision"]}"'})
    found = editor.expect("POST", path + "/discover", 200)
    assert found["identities"] == [f"redfish:{REDFISH_UUID}"]
    editor.expect("POST", path + "/enable", 200, {"identity": found["identities"][0]},
                  **{"If-Match": f'"reader-{edit["revision"]}"'})
    viewer = Hub()
    viewer.sign_in(viewer=True)
    viewer.expect("GET", READERS, 403)
    deadline = time.monotonic() + 60
    while True:
        response = viewer.expect("GET", f"/api/v1/nodes/{created['asset_id']}", 200)
        payload = json.dumps(response)
        for marker in (REDFISH_UUID, address, pin, REDFISH_USERNAME, REDFISH_PASSWORD, '"credential"', '"secret_json"'):
            assert marker not in payload, "Reader configuration visible in the authenticated viewer response"
        bmc = response["node"]["bmc"]
        if bmc and bmc["observation"]["quality"] == "fresh":
            break
        assert time.monotonic() < deadline, "The packaged hub did not collect a fresh Redfish observation"
        time.sleep(0.25)
    assert (bmc["power"]["value"], bmc["health"]["value"]) == ("on", "ok")
    assert (bmc["observation"]["identity"], bmc["observation"]["provenance"]) == ("verified", "Redfish")
    print(json.dumps({"power": "on", "health": "ok", "quality": "fresh"}))


def assert_bmc_viewer_fields(response: dict[str, Any], markers: tuple[str, ...]) -> None:
    fields = response["node"]
    assert {"bmc", "asset"} <= fields.keys(), "viewer response scope"
    payload = json.dumps(response)
    for field in ("credential", "credentials", "credential_set", "secret_json", "redfish_sha256", "ipmi_port"):
        assert json.dumps(field) not in payload, f"reader field exposed in viewer response: {field}"
    assert all(marker not in payload for marker in markers), "BMC marker exposed in viewer response"


def assert_fresh_bmc(bmc: dict[str, Any], provenance: str, power: str) -> None:
    observation = bmc.get("observation") or {}
    assert (observation.get("quality"), observation.get("provenance")) == ("fresh", provenance), (
        f"missing fresh {provenance} sample"
    )
    assert observation["identity"] == "verified"
    assert (bmc["power"]["value"], bmc["health"]["value"]) == (power, "ok")


def test_packaged_bmc_detects_both_protocols(editor: Hub) -> None:
    viewer = Hub()
    viewer.sign_in(viewer=True)
    viewer.expect("GET", READERS, 403)
    for host, provenance, power in (
        ("redfish", "Redfish", "on"), ("ipmi", "IPMI 2.0", "off"), ("dual", "Redfish", "on"),
    ):
        address = socket.gethostbyname(host)
        options: dict[str, Any] = {"protocol": "auto", "ipmi_port": 8623}
        credential = {}
        if host != "ipmi":
            credential["redfish"] = {"username": REDFISH_USERNAME, "password": REDFISH_PASSWORD}
        if host != "redfish":
            credential["ipmi"] = {"username": IPMI_USERNAME, "password": IPMI_PASSWORD}
        source = editor.expect("POST", READERS, 201, {
            "adapter": "bmc", "name": f"Synthetic {host} BMC", "host": address, "port": 8444,
            "options": options, "credential": credential,
        })
        path = f"{READERS}/{source['id']}"
        expected = "ipmi:" + IPMI_GUID
        pin = None
        if provenance == "Redfish":
            preview = editor.expect("POST", path + "/discover", 200)
            assert preview["identities"] == []
            pin = preview["presented_certificate_sha256"]
            assert len(pin) == 64
            source = editor.expect(
                "PATCH", path, 200, {"options": {**options, "redfish_sha256": pin}},
                **{"If-Match": f'"reader-{preview["revision"]}"'},
            )
            expected = "redfish:" + (DUAL_UUID if host == "dual" else REDFISH_UUID)
        found = editor.expect("POST", path + "/discover", 200)
        assert (found["provenance"], found["identities"]) == (provenance, [expected])
        editor.expect("POST", path + "/enable", 200, {"identity": expected},
                      **{"If-Match": f'"reader-{source["revision"]}"'})
        markers = (address, expected, REDFISH_USERNAME, REDFISH_PASSWORD, IPMI_USERNAME, IPMI_PASSWORD)
        if pin is not None:
            markers += (pin,)
        deadline = time.monotonic() + 60
        while True:
            response = viewer.expect("GET", f"/api/v1/nodes/{source['asset_id']}", 200)
            assert_bmc_viewer_fields(response, markers)
            reading = response["node"]["bmc"] or {}
            if (reading.get("observation") or {}).get("quality") == "fresh" or time.monotonic() >= deadline:
                assert_fresh_bmc(reading, provenance, power)
                break
            time.sleep(0.25)
        print(json.dumps({"peer": host, "provenance": provenance, "power": power, "quality": "fresh"}))


def main() -> None:
    hub = Hub()
    hub.sign_in()
    if sys.argv[1] == "first":
        first(hub)
    elif sys.argv[1] == "pdu":
        pdu(hub)
    elif sys.argv[1] == "switch":
        switch(hub)
    elif sys.argv[1].startswith("v3-"):
        v3(hub, sys.argv[1])
    elif sys.argv[1] == "redfish":
        test_packaged_redfish_source(hub)
    elif sys.argv[1] == "bmc":
        test_packaged_bmc_detects_both_protocols(hub)
    else:
        restart(hub, sys.argv[2])


if __name__ == "__main__":
    main()
