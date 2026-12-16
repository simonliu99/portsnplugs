import json
import shutil
from base64 import b64encode
from collections.abc import Callable, Sequence
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from hub import backup as recovery
from hub.app import create_app
from hub.db import connect
from hub.inventory.seed import export_seed
from hub.live import LiveVolume, load_site
from hub.models import stamp
from hub.tests.bmc import AUTHORIZATION, IDENTITY, PAIR, create, draft, leaves, peer_at
from hub.tests.readers import (
    READERS,
    SITE_ID,
    ReaderCase,
    change,
    enable,
    observation,
    query,
    write,
)
from hub.tests.sentry import poll
from hub.tests.sim import ipmi
from hub.tests.sim.redfish import OTHER_UUID, ROOT, Certificate, Peer, Reply
from hub.tests.support import provision
from hub.tests.test_backup import local_storage
from hub.tests.test_bmc_auto import configuration, ipmi_at, pairs

__all__ = ["ipmi_at", "leaves", "local_storage", "peer_at"]
pytestmark = pytest.mark.usefixtures("local_storage")


def no_markers(surface: str, payload: bytes, markers: tuple[bytes, ...]) -> None:
    if any(marker in payload for marker in markers):
        raise AssertionError(f"BMC credential found in {surface}")


def test_bmc_credentials_stay_out_of_public_surfaces(
    readers: ReaderCase, peer_at: Callable[..., Peer], tmp_path: Path, caplog: pytest.LogCaptureFixture,
    ipmi_at: Callable[..., ipmi.Peer],
) -> None:
    caplog.set_level("INFO")
    peer = peer_at()
    udp = ipmi_at()
    markers = tuple(value.encode() for value in (*PAIR.values(), *udp.pair.values(), AUTHORIZATION.split()[1]))
    with readers.app() as client:
        security = readers.signed_in(client)
        added = create(client, security, peer, options=configuration(peer, udp), credential=pairs(udp))
        assert enable(client, security, added["id"], 1, IDENTITY)["identity"] == IDENTITY
        poll(readers)
        crew = client.get(READERS)
        assert crew.status_code == 200 and crew.json()["sources"][0]["redfish_credential_set"]
        assert crew.json()["sources"][0]["ipmi_credential_set"]
        node = client.get(f"/api/v1/nodes/{added['asset_id']}")
        audit = client.get("/api/v1/audit")
        assert node.status_code == audit.status_code == 200
        assert node.json()["node"]["bmc"]["power"]["value"] == "on"
        assert str(added["id"]) in audit.text
        surfaces = {"Sources": crew.content, "node": node.content, "audit": audit.content, "logs": caplog.text.encode()}
        invalid = client.patch(f"{READERS}/{added['id']}", headers={**security, "If-Match": '"reader-2"'}, json={
            "credential": {"ipmi": {"username": udp.pair["username"], "unexpected": udp.pair["password"]}},
        })
        assert invalid.status_code == 422
        surfaces["request error"] = invalid.content
        assert not udp.trace()
        assert client.delete(f"{READERS}/{added['id']}", headers=security).status_code == 204
        switched = create(client, security, peer, asset_id=added["asset_id"], options=configuration(peer, udp),
                          credential=pairs(udp))
        count = peer.connections
        enable(client, security, switched["id"], 1, ipmi.IDENTITY)
        poll(readers)
        response = client.get(f"/api/v1/nodes/{added['asset_id']}")
        assert response.json()["node"]["bmc"]["observation"]["provenance"] == "IPMI 2.0"
        assert peer.connections == count and udp.trace(14).count("chassis") == 2
        surfaces.update({"IPMI node": response.content, "logs": caplog.text.encode()})

    for is_web in (False, True):
        output = tmp_path / ("web.json" if is_web else "inventory.yaml")
        export_seed(
            readers.database, output, "fixture-operator", readers.clock(),
            LiveVolume(load_site(readers.site)).verify, for_web=is_web,
        )
        surfaces[output.name] = output.read_bytes()
        assert b"Synthetic BMC" in surfaces[output.name]
    assert any(
        exchange.request and exchange.request.headers.get("authorization") == AUTHORIZATION
        for exchange in peer.trace(8)
    )
    for surface, payload in surfaces.items():
        no_markers(surface, payload, markers)
        with pytest.raises(AssertionError, match="credential found"):
            no_markers(surface, payload + b" " + markers[0], markers)


def test_bmc_invalid_credentials_get_constant_422(
    readers: ReaderCase, peer_at: Callable[..., Peer], caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        added = create(client, security, peer)
        for method, path in (("POST", READERS), ("PATCH", f"{READERS}/{added['id']}")):
            headers = {**security, "Content-Type": "application/json", "If-Match": '"reader-1"'}
            for marker, body in (
                (b"synthetic-broken-json", b'{"credential":"synthetic-broken-json"'),
                (b"synthetic-broken-shape", b'{"credential":{"redfish":{"other":"synthetic-broken-shape"}}}'),
            ):
                response = client.request(method, path, headers=headers, content=body)
                no_markers("validation response", response.content, (marker,))
                no_markers("validation log", caplog.text.encode(), (marker,))
                assert response.status_code == 422
                assert response.json() == {"detail": [{
                    "type": "invalid_request", "loc": ["body"], "msg": "Invalid request",
                }]}
        assert peer.connections == 0


@pytest.mark.parametrize(("pair_set", "accepted"), [
    ({"redfish": PAIR}, True),
    ({"ipmi": ipmi.PAIR}, True),
    ({"redfish": PAIR, "ipmi": ipmi.PAIR}, True),
    ({}, False),
    ({"redfish": None, "ipmi": ipmi.PAIR}, False),
    ({"redfish": PAIR, "ipmi": None}, False),
    (None, True),
])
def test_bmc_credential_schema_matches_requests(
    readers: ReaderCase, peer_at: Callable[..., Peer], pair_set: dict[str, Any] | None, accepted: bool,
) -> None:
    schema = create_app(fixture="minimal", origin="http://localhost").openapi()["components"]["schemas"]
    fields = {
        "redfish": "#/components/schemas/RedfishCredential",
        "ipmi": "#/components/schemas/IpmiCredential",
    }
    variants = schema["BmcCredential"]["anyOf"]
    assert [variant["required"] for variant in variants] == [["redfish"], ["ipmi"]]
    for variant in variants:
        assert {key: field["$ref"] for key, field in variant["properties"].items()} == fields
        assert variant["additionalProperties"] is False
    for model in ("SourceCreate", "SourceUpdate"):
        request = schema[model]
        assert "credential" not in request.get("required", [])
        choices = request["properties"]["credential"]["anyOf"]
        assert {"$ref": "#/components/schemas/BmcCredential"} in choices
        assert {"type": "null"} in choices
        if pair_set is None:
            admitted = {"type": "null"} in choices
        else:
            admitted = any(set(variant["required"]) <= pair_set.keys() for variant in variants) and all(
                key in fields and schema[fields[key].rsplit("/", 1)[-1]]["type"] == "object"
                and isinstance(pair, dict) for key, pair in pair_set.items()
            )
        assert admitted is accepted

    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        created = client.post(
            READERS, headers=security, json=draft(peer, name="Synthetic schema request", credential=pair_set),
        )
        if accepted:
            assert created.status_code == 201
            source = created.json()
            assert client.delete(f"{READERS}/{source['id']}", headers=security).status_code == 204
        else:
            assert created.status_code == 422
        previous = create(client, security, peer)
        source_id = previous["id"]
        patch_url = f"{READERS}/{source_id}"
        omitted = change(client, security, source_id, 1, interval_seconds=45)
        row_query = "SELECT secret_json FROM reader_credentials WHERE source_id = ?"
        preserved, = query(readers.database, row_query, source_id)
        assert json.loads(preserved["secret_json"]) == {"redfish": PAIR}
        updated = client.patch(
            patch_url, headers={**security, "If-Match": f'"reader-{omitted["revision"]}"'}, json={"credential": pair_set},
        )
        if accepted:
            assert updated.status_code == 200
            rows = query(readers.database, row_query, source_id)
            assert [json.loads(row["secret_json"]) for row in rows] == ([] if pair_set is None else [pair_set])
        else:
            for response in (created, updated):
                assert response.status_code == 422
                assert response.json() == {"detail": [{
                    "type": "invalid_request", "loc": ["body"], "msg": "Invalid request",
                }]}
            preserved, = query(readers.database, row_query, source_id)
            assert json.loads(preserved["secret_json"]) == {"redfish": PAIR}
        assert peer.connections == 0


@pytest.mark.parametrize("dual", [False, True])
def test_bmc_clear_credentials_disables_dispatch(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer], dual: bool,
) -> None:
    peer = peer_at()
    udp = ipmi_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer, **(
            {"options": configuration(peer, udp), "credential": pairs(udp)} if dual else {}
        ))
        enable(client, security, source["id"], 1, ipmi.IDENTITY if dual else IDENTITY)
        change(client, security, source["id"], 1, credential=None)
        assert query(readers.database, "SELECT id FROM reader_sources")[0]["id"] == source["id"]
        _assert_credential_cleared(query(
            readers.database, "SELECT 1 FROM reader_credentials WHERE source_id = ?", source["id"],
        ))
        view = client.get(READERS).json()["sources"][0]
        assert not view["enabled"] and not view["redfish_credential_set"] and not view["ipmi_credential_set"]
        assert source["id"] not in readers.scheduled()
        count, datagrams = peer.connections, len(udp.trace(7 if dual else 0))
        assert enable(client, security, source["id"], 2, None, expected=409)["detail"] == "credential_missing"
        assert peer.connections == count and len(udp.trace()) == datagrams


def _assert_credential_cleared(rows: Sequence[object]) -> None:
    assert not rows, "credential row remains"


def check_database(path: Path, expected: dict[str, dict[str, dict[str, str]]]) -> None:
    stored = {
        row["source_id"]: json.loads(row["secret_json"])
        for row in query(path, "SELECT source_id, secret_json FROM reader_credentials")
    }
    _assert_exact_rows(path.name, stored, expected)
    markers = tuple(
        marker
        for pairs in expected.values() for protocol, pair in pairs.items()
        for marker in (
            pair["username"].encode(), pair["password"].encode(),
            *((basic(pair).split()[1].encode(),) if protocol == "redfish" else ()),
        )
    )
    with closing(connect(path)) as conn:
        tables = conn.execute("SELECT name FROM sqlite_schema WHERE type = 'table'").fetchall()
        assert {"reader_credentials", "site", "observations"} <= {table["name"] for table in tables}
        for table in tables:
            name = table["name"]
            escaped = name.replace('"', '""')
            for row in conn.execute(f'SELECT * FROM "{escaped}"'):
                for field in row.keys():
                    value = row[field]
                    if name == "reader_credentials" and field == "secret_json":
                        if json.loads(value) == expected[row["source_id"]]:
                            continue
                    if isinstance(value, str | bytes):
                        payload = value.encode() if isinstance(value, str) else value
                        no_markers(f"{path.name} {name}.{field}", payload, markers)


def _assert_exact_rows(
    surface: str, stored: object, expected: dict[str, dict[str, dict[str, str]]],
) -> None:
    if stored != expected:
        raise AssertionError(f"{surface}: configured reader pairs differ")


def basic(pair: dict[str, str]) -> str:
    value = f"{pair['username']}:{pair['password']}".encode("ascii")
    return "Basic " + b64encode(value).decode("ascii")


@pytest.mark.parametrize("protocol", ["redfish", "auto-redfish", "auto-ipmi"])
def test_bmc_plain_backup_preserves_credentials_and_dispatch(
    readers: ReaderCase, peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
    tmp_path: Path, protocol: str, ipmi_at: Callable[..., ipmi.Peer],
) -> None:
    active, inactive = peer_at(), peer_at(host="::1")
    inactive.uuid = OTHER_UUID
    inactive_pair = {"username": "synth-disabled-reader", "password": "synth-disabled-pair"}
    inactive.authorization = basic(inactive_pair)
    active_udp = ipmi_at()
    inactive_udp = ipmi_at(
        host="::1", pair={"username": "fixture-disabled", "password": "fixture-dis-key"}, guid=ipmi.OTHER_GUID,
    )
    active_credentials, inactive_credentials = {"redfish": PAIR}, {"redfish": inactive_pair}
    active_options = {"protocol": "redfish", "redfish_sha256": active.leaf.fingerprint}
    inactive_options = {"protocol": "redfish", "redfish_sha256": inactive.leaf.fingerprint}
    if protocol.startswith("auto"):
        active_options = configuration(active, active_udp)
        inactive_options = configuration(inactive, inactive_udp)
        active_credentials["ipmi"], inactive_credentials["ipmi"] = active_udp.pair, inactive_udp.pair
    uses_ipmi = protocol == "auto-ipmi"
    bound = ipmi.IDENTITY if uses_ipmi else IDENTITY
    disabled_id = "ipmi:" + ipmi.OTHER_GUID.hex() if uses_ipmi else f"redfish:{OTHER_UUID}"
    with readers.app() as client:
        security = readers.signed_in(client)
        running = create(client, security, active, options=active_options, credential=active_credentials)
        disabled = create(client, security, inactive, name="Synthetic disabled BMC",
                          options=inactive_options, credential=inactive_credentials)
        enable(client, security, running["id"], 1, bound)
        enable(client, security, disabled["id"], 1, disabled_id)
        assert client.post(f"{READERS}/{disabled['id']}/disable", headers=security).status_code == 200
    poll(readers)
    saved = observation(readers.database, running["id"])
    assert saved is not None and saved["sample_json"] is not None
    assert readers.scheduled() == [running["id"]]
    target = tmp_path / "restored"
    backups = tmp_path / "backups"
    target.mkdir(mode=0o700)
    backups.mkdir(mode=0o700)
    profile = f"live:{SITE_ID}"
    expected = {running["id"]: active_credentials, disabled["id"]: inactive_credentials}
    artifact = recovery.backup(readers.database, backups, SITE_ID, profile)
    check_database(artifact, expected)
    restored = target / readers.database.name
    recovery.restore(restored, artifact, SITE_ID, profile, "fixture-operator", readers.clock())
    check_database(restored, expected)
    for index, database in enumerate((artifact, restored)):
        control = tmp_path / f"scanner-control-{index}.db"
        shutil.copyfile(database, control)
        write(control, "UPDATE site SET name = ?", PAIR["password"])
        with pytest.raises(AssertionError, match=r"credential found in .* site\.name"):
            check_database(control, expected)
    restored_case = ReaderCase(restored, readers.site, readers.clock, readers.editor, readers.nut)
    copied = observation(restored, running["id"])
    assert copied is not None and copied["collected_at"] == saved["collected_at"]
    with restored_case.app() as client:
        restored_case.signed_in(client)
        views = {source["id"]: source for source in client.get(READERS).json()["sources"]}

    before_active, before_inactive = active.connections, inactive.connections
    before_udp = len(active_udp.trace(14 if uses_ipmi else 0))
    before_inactive_udp = len(inactive_udp.trace(7 if uses_ipmi else 0))
    active.power, active.health = "Off", "Critical"
    active_udp.chassis = bytes.fromhex("08 00 00")
    readers.clock.advance(60)
    expected_time = readers.clock()
    eligible = restored_case.scheduled()
    poll(restored_case)
    reading = observation(restored, running["id"])
    assert reading is not None
    received_active, received_inactive = active.connections - before_active, inactive.connections - before_inactive
    _assert_eligibility(
        running["id"] in eligible and views[running["id"]]["enabled"],
        disabled["id"] in eligible or views[disabled["id"]]["enabled"],
    )
    assert eligible == [running["id"]]
    assert views[running["id"]]["identity"] == bound and views[disabled["id"]]["identity"] == disabled_id
    observed = json.loads(reading["sample_json"])
    _assert_restore_protocol(observed["provenance"], "IPMI 2.0" if uses_ipmi else "Redfish")
    _assert_restore_sample(reading["collected_at"], observed["sample"], stamp(expected_time))
    assert len(inactive_udp.trace()) == before_inactive_udp
    if uses_ipmi:
        assert received_active == received_inactive == 0
        assert active_udp.trace(before_udp + 7)[before_udp:] == [
            "capabilities", "open", "rakp1", "rakp3", "privilege", "chassis", "close",
        ]
        for fault, failure in (("rakp2_mac", "auth_failed"), ("", "identity_mismatch")):
            active_udp.fault = fault
            if not fault:
                active_udp.guid = ipmi.OTHER_GUID
            datagrams = len(active_udp.trace())
            readers.clock.advance(60)
            poll(restored_case)
            rejected = observation(restored, running["id"])
            assert rejected is not None
            _assert_retained(dict(rejected), dict(reading), failure)
            assert active_udp.trace(datagrams + 3)[datagrams:] == ["capabilities", "open", "rakp1"]
            assert active.connections == before_active
            if failure == "identity_mismatch":
                assert rejected["identity_mismatch"] == 1
                with restored_case.app() as client:
                    restored_case.signed_in(client, provision(restored))
                    response = client.get(f"/api/v1/nodes/{running['asset_id']}")
                    assert response.status_code == 200
                    bmc = response.json()["node"]["bmc"]
                state = bmc["observation"]
                assert (state["identity"], state["quality"], state["failure"], state["provenance"]) == (
                    "mismatch", "mismatch", "identity_mismatch", "IPMI 2.0",
                )
                assert datetime.fromisoformat(state["collected_at"]) == datetime.fromisoformat(reading["collected_at"])
                assert (bmc["power"]["value"], bmc["health"]["value"]) == (
                    observed["sample"]["power"], observed["sample"]["health"],
                )
        return
    assert (received_active, received_inactive) == (4, 0)
    assert any(
        exchange.request and exchange.request.headers.get("authorization") == AUTHORIZATION
        for exchange in active.trace(before_active + received_active)[before_active:]
    )

    for failure, leaf, uuid in (
        ("certificate_mismatch", leaves[1], active.uuid), ("identity_mismatch", leaves[0], OTHER_UUID),
    ):
        active.leaf, active.uuid = leaf, uuid
        connections = active.connections
        readers.clock.advance(60)
        poll(restored_case)
        rejected = observation(restored, running["id"])
        assert rejected is not None
        _assert_retained(dict(rejected), dict(reading), failure)
        if failure == "certificate_mismatch":
            assert active.trace(connections + 1)[-1].application_bytes == 0
    if protocol == "auto-redfish":
        active.leaf, active.uuid = leaves[0], IDENTITY.removeprefix("redfish:")
        active.replies[ROOT] = Reply(410)
        readers.clock.advance(60)
        poll(restored_case)
        rejected = observation(restored, running["id"])
        assert rejected is not None
        _assert_retained(dict(rejected), dict(reading), "refused")
        assert active_udp.trace() == []


def _assert_restore_sample(collected: str, sample: dict[str, Any], expected_at: str) -> None:
    assert (collected, sample) == (expected_at, {"kind": "bmc", "power": "off", "health": "critical"}), (
        "restored read did not replace the saved values and collection time"
    )


def _assert_eligibility(enabled_source: bool, disabled_source: bool) -> None:
    assert enabled_source, "restored enabled source is inhibited"
    assert not disabled_source, "restored disabled source is eligible"


def _assert_restore_protocol(protocol: str, expected: str) -> None:
    assert protocol == expected, "restored source changed its bound protocol"


def _assert_retained(rejected: dict[str, Any], previous: dict[str, Any], failure: str) -> None:
    assert rejected["failure"] == failure and (
        rejected["collected_at"], rejected["sample_json"],
    ) == (previous["collected_at"], previous["sample_json"]), "rejected read replaced the verified sample"


def test_bmc_defensive_restore_checkers() -> None:
    with pytest.raises(AssertionError, match="credential row remains"):
        _assert_credential_cleared([{"source_id": "fixture"}])
    for surface in ("snapshot", "restored volume"):
        with pytest.raises(AssertionError, match=f"{surface}: configured reader pairs differ"):
            _assert_exact_rows(surface, {"fixture": {"redfish": PAIR}}, {"fixture": {"redfish": PAIR, "ipmi": ipmi.PAIR}})
    with pytest.raises(AssertionError, match="restored read did not replace"):
        _assert_restore_sample("before", {"kind": "bmc", "power": "on", "health": "ok"}, "after")
    _assert_eligibility(True, False)
    with pytest.raises(AssertionError, match="restored enabled source is inhibited"):
        _assert_eligibility(False, False)
    with pytest.raises(AssertionError, match="restored disabled source is eligible"):
        _assert_eligibility(True, True)
    _assert_restore_protocol("IPMI 2.0", "IPMI 2.0")
    with pytest.raises(AssertionError, match="restored source changed its bound protocol"):
        _assert_restore_protocol("Redfish", "IPMI 2.0")
    for failure in ("auth_failed", "identity_mismatch"):
        with pytest.raises(AssertionError, match="rejected read replaced"):
            _assert_retained(
                {"failure": failure, "collected_at": "after", "sample_json": "new sample"},
                {"collected_at": "before", "sample_json": "previous sample"}, failure,
            )
