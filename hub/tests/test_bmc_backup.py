import json
import shutil
from base64 import b64encode
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

import pytest

from hub import backup as recovery
from hub.db import connect
from hub.inventory.seed import export_seed
from hub.live import LiveVolume, load_site
from hub.models import stamp
from hub.tests.bmc import AUTHORIZATION, IDENTITY, PAIR, create, leaves, peer_at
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
from hub.tests.sim.redfish import OTHER_UUID, Certificate, Peer
from hub.tests.test_backup import local_storage

__all__ = ["leaves", "local_storage", "peer_at"]
pytestmark = pytest.mark.usefixtures("local_storage")


def no_markers(surface: str, payload: bytes, markers: tuple[bytes, ...]) -> None:
    if any(marker in payload for marker in markers):
        raise AssertionError(f"BMC credential found in {surface}")


def test_bmc_credentials_stay_out_of_public_surfaces(
    readers: ReaderCase, peer_at: Callable[..., Peer], tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    peer = peer_at()
    markers = (PAIR["username"].encode(), PAIR["password"].encode(), AUTHORIZATION.split()[1].encode())
    with readers.app() as client:
        security = readers.signed_in(client)
        added = create(client, security, peer)
        assert enable(client, security, added["id"], 1, IDENTITY)["identity"] == IDENTITY
        poll(readers)
        crew = client.get(READERS)
        assert crew.status_code == 200 and crew.json()["sources"][0]["redfish_credential_set"]
        node = client.get(f"/api/v1/nodes/{added['asset_id']}")
        audit = client.get("/api/v1/audit")
        assert node.status_code == audit.status_code == 200
        assert node.json()["node"]["bmc"]["power"]["value"] == "on"
        assert str(added["id"]) in audit.text
        surfaces = {"Sources": crew.content, "node": node.content, "audit": audit.content, "logs": caplog.text.encode()}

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


def test_bmc_clear_credentials_disables_dispatch(readers: ReaderCase, peer_at: Callable[..., Peer]) -> None:
    peer = peer_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, peer)
        enable(client, security, source["id"], 1, IDENTITY)
        change(client, security, source["id"], 1, credential=None)
        assert query(readers.database, "SELECT id FROM reader_sources")[0]["id"] == source["id"]
        assert not query(readers.database, "SELECT 1 FROM reader_credentials WHERE source_id = ?", source["id"])
        view = client.get(READERS).json()["sources"][0]
        assert not view["enabled"] and not view["redfish_credential_set"]
        assert source["id"] not in readers.scheduled()
        count = peer.connections
        assert enable(client, security, source["id"], 2, expected=409)["detail"] == "credential_missing"
        assert peer.connections == count


def check_database(path: Path, expected: dict[str, dict[str, str]]) -> None:
    pairs = {
        row["source_id"]: json.loads(row["secret_json"])["redfish"]
        for row in query(path, "SELECT source_id, secret_json FROM reader_credentials")
    }
    if pairs != expected:
        pytest.fail(f"{path.name}: configured reader pairs differ")
    markers = tuple(
        marker
        for pair in expected.values()
        for marker in (pair["username"].encode(), pair["password"].encode(), basic(pair).split()[1].encode())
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
                        record = json.loads(value)
                        if record == {"redfish": expected[row["source_id"]]}:
                            continue
                    if isinstance(value, str | bytes):
                        payload = value.encode() if isinstance(value, str) else value
                        no_markers(f"{path.name} {name}.{field}", payload, markers)


def basic(pair: dict[str, str]) -> str:
    value = f"{pair['username']}:{pair['password']}".encode("ascii")
    return "Basic " + b64encode(value).decode("ascii")


@pytest.mark.parametrize("protocol", ["redfish"])
def test_bmc_plain_backup_preserves_credentials_and_dispatch(
    readers: ReaderCase, peer_at: Callable[..., Peer], leaves: tuple[Certificate, Certificate],
    tmp_path: Path, protocol: str,
) -> None:
    active, inactive = peer_at(), peer_at(host="::1")
    inactive.uuid = OTHER_UUID
    inactive_pair = {"username": "synth-disabled-reader", "password": "synth-disabled-pair"}
    inactive.authorization = basic(inactive_pair)
    with readers.app() as client:
        security = readers.signed_in(client)
        running = create(client, security, active, options={
            "protocol": protocol, "redfish_sha256": active.leaf.fingerprint,
        })
        disabled = create(client, security, inactive, name="Synthetic disabled BMC",
                          credential={"redfish": inactive_pair})
        enable(client, security, running["id"], 1, IDENTITY)
        enable(client, security, disabled["id"], 1, f"redfish:{OTHER_UUID}")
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
    expected = {running["id"]: PAIR, disabled["id"]: inactive_pair}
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
    active.power, active.health = "Off", "Critical"
    readers.clock.advance(60)
    expected_time = readers.clock()
    eligible = restored_case.scheduled()
    poll(restored_case)
    reading = observation(restored, running["id"])
    assert reading is not None
    received_active, received_inactive = active.connections - before_active, inactive.connections - before_inactive
    assert eligible == [running["id"]], (
        f"Restored eligibility changed, with {received_active} connections at the enabled peer "
        f"and {received_inactive} at the disabled peer"
    )
    assert views[running["id"]]["enabled"] and not views[disabled["id"]]["enabled"]
    assert views[running["id"]]["identity"] == IDENTITY
    result = json.loads(reading["sample_json"])["sample"]
    assert (reading["collected_at"], result) == (
        stamp(expected_time), {"kind": "bmc", "power": "off", "health": "critical"},
    ), "The restored reader kept the copied values and collection time"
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
        assert rejected is not None and rejected["failure"] == failure
        assert rejected["collected_at"] == reading["collected_at"]
        assert rejected["sample_json"] == reading["sample_json"]
        if failure == "certificate_mismatch":
            assert active.trace(connections + 1)[-1].application_bytes == 0
