import asyncio
import json
import socket
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.readers import ipmi as ipmi_reader
from hub.readers import redfish, store
from hub.readers.device import Found, Target
from hub.tests.bmc import AUTHORIZATION, IDENTITY, PAIR, create, leaves, peer_at
from hub.tests.readers import READERS, ReaderCase, change, enable, observation, query, write
from hub.tests.sentry import poll
from hub.tests.sim import ipmi
from hub.tests.sim.redfish import COLLECTION, OTHER_UUID, ROOT, Certificate, Peer, Reply, Request
from hub.tests.test_reader_sources import audit_events

__all__ = ["leaves", "peer_at"]


@pytest.fixture
def ipmi_at() -> Iterator[Callable[..., ipmi.Peer]]:
    peers: list[ipmi.Peer] = []

    def peer(**kwargs: Any) -> ipmi.Peer:
        started = ipmi.Peer(**kwargs)
        peers.append(started)
        return started

    yield peer
    for started in peers:
        started.close()


def configuration(https: Peer, udp: ipmi.Peer, **options: Any) -> dict[str, Any]:
    return {"protocol": "auto", "redfish_sha256": https.leaf.fingerprint, "ipmi_port": udp.port, **options}


def pairs(udp: ipmi.Peer) -> dict[str, dict[str, str]]:
    return {"redfish": PAIR, "ipmi": udp.pair}


def discover(client: TestClient, security: dict[str, str], source: dict[str, Any], status: int = 200) -> dict[str, Any]:
    response = client.post(f"{READERS}/{source['id']}/discover", headers=security)
    assert response.status_code == status, response.text
    result: dict[str, Any] = response.json()
    return result


def _assert_selected(result: dict[str, Any], identity: str, provenance: str) -> None:
    assert result.get("provenance") == provenance, f"expected {provenance} provenance"
    assert result.get("identities") == [identity], f"expected {provenance} result"


@pytest.mark.parametrize("outcome", ["healthy", "refused", "404", "410", "preview"])
def test_bmc_auto_prefers_redfish_and_falls_back_only_for_absence(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer], outcome: str,
) -> None:
    https, udp = peer_at(), ipmi_at()
    settings = configuration(https, udp)
    with socket.socket() as no_https, readers.app() as client:
        no_https.bind(("127.0.0.1", 0))
        port = https.port
        if outcome == "refused":
            port = no_https.getsockname()[1]
            settings["redfish_sha256"] = None
        if outcome in {"404", "410"}:
            https.replies[ROOT] = Reply(int(outcome))
        if outcome == "preview":
            settings["redfish_sha256"] = None
        security = readers.signed_in(client)
        source = create(client, security, https, port=port, options=settings, credential=pairs(udp))
        result = discover(client, security, source)
        if outcome == "healthy":
            _assert_selected(result, IDENTITY, "Redfish")
            assert udp.trace() == []
        elif outcome == "preview":
            assert result["presented_certificate_sha256"] == https.leaf.fingerprint
            assert result["identities"] == [] and https.trace(1)[0].application_bytes == 0
            assert udp.trace() == []
        else:
            _assert_selected(result, ipmi.IDENTITY, "IPMI 2.0")
            _assert_fallback_trace(udp.trace(6))
            if outcome in {"404", "410"}:
                request = https.trace(1)[0].request
                assert request and request.path == ROOT and "authorization" not in request.headers
        assert not query(readers.database, "SELECT object_id FROM source_bindings")


@pytest.mark.parametrize(("source_timeout", "connect_limit"), [(3, 1.0), (12, 2.0)])
def test_bmc_auto_connect_subdeadline_expires_before_the_read_budget(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    monkeypatch: pytest.MonkeyPatch, source_timeout: int, connect_limit: float,
) -> None:
    https, udp = peer_at(), ipmi_at()
    timeout = asyncio.timeout
    connect = asyncio.SelectorEventLoop.sock_connect
    ipmi_read = ipmi_reader.read
    timers: dict[asyncio.Task[Any], list[tuple[float | None, asyncio.Timeout]]] = {}
    events: list[str] = []

    def record_timeout(delay: float | None) -> asyncio.Timeout:
        timer = timeout(delay)
        task = asyncio.current_task()
        assert task is not None
        timers.setdefault(task, []).append((delay, timer))
        return timer

    def read_timers() -> tuple[asyncio.Timeout, asyncio.Timeout]:
        task = asyncio.current_task()
        assert task is not None
        configured = timers[task]
        assert [delay for delay, _ in configured] == [source_timeout, connect_limit]
        return configured[0][1], configured[1][1]

    async def pending_connect(
        loop: asyncio.SelectorEventLoop, sock: socket.socket, address: tuple[str, int],
    ) -> None:
        if sock.type != socket.SOCK_STREAM or address[1] != https.port:
            await connect(loop, sock, address)
            return
        outer, inner = read_timers()
        outer_deadline, inner_deadline = outer.when(), inner.when()
        assert outer_deadline is not None and inner_deadline is not None
        assert inner_deadline < outer_deadline
        blocked: asyncio.Future[None] = loop.create_future()

        def expire_connect() -> None:
            assert not blocked.done()
            events.append("connect pending")
            inner.reschedule(loop.time())

        loop.call_soon(expire_connect)
        try:
            await blocked
        finally:
            assert blocked.cancelled() and inner.expired() and not outer.expired()
            events.append("connect budget expired")

    async def read_with_remaining_budget(
        host: str, port: int, credential: ipmi_reader.IpmiCredential, required: str | None, *,
        deadline: float, identity_only: bool = False,
    ) -> Found:
        outer, inner = read_timers()
        assert inner.expired() and not outer.expired() and deadline == outer.when()
        found = await ipmi_read(host, port, credential, required, deadline=deadline, identity_only=identity_only)
        assert not outer.expired() and deadline == outer.when()
        events.append("IPMI completed within the outer budget")
        return found

    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=configuration(https, udp), credential=pairs(udp),
                        timeout_seconds=source_timeout)
        with monkeypatch.context() as patches:
            patches.setattr(asyncio, "timeout", record_timeout)
            patches.setattr(asyncio.SelectorEventLoop, "sock_connect", pending_connect)
            patches.setattr(ipmi_reader, "read", read_with_remaining_budget)
            _assert_selected(discover(client, security, source), ipmi.IDENTITY, "IPMI 2.0")
        assert events == ["connect pending", "connect budget expired", "IPMI completed within the outer budget"]
        _assert_fallback_trace(udp.trace(6))
        assert https.connections == 0
        assert not query(readers.database, "SELECT object_id FROM source_bindings")


@pytest.mark.parametrize(("outcome", "failure", "status"), [
    ("pin", "certificate_mismatch", 409), ("basic", "auth_failed", 502),
    ("authenticated-404", "refused", 502), ("collection-404", "refused", 502), ("redirect", "refused", 502),
    ("malformed", "invalid_reply", 502), ("unsupported", "unsupported", 502),
    ("response-timeout", "timeout", 502), ("challenged-404", "refused", 502),
])
def test_bmc_unbound_auto_terminal_redfish_failures_never_try_ipmi(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    monkeypatch: pytest.MonkeyPatch, outcome: str, failure: str, status: int,
) -> None:
    https, udp = peer_at(), ipmi_at()
    settings, credential = configuration(https, udp), pairs(udp)
    if outcome == "pin":
        settings["redfish_sha256"] = "a" * 64
    elif outcome == "basic":
        credential["redfish"] = {"username": "fixture-refused", "password": "fixture-invalid"}
    elif outcome == "authenticated-404":
        answer = https.answer

        def reply(request: Request) -> Reply | None:
            if request.path == ROOT and request.headers.get("authorization") == AUTHORIZATION:
                return Reply(404)
            return answer(request)

        monkeypatch.setattr(https, "answer", reply)
    elif outcome == "collection-404":
        https.replies[COLLECTION] = Reply(404)
    elif outcome == "redirect":
        https.replies[ROOT] = Reply(302, headers=(("Location", "https://synthetic.invalid"),))
    elif outcome == "malformed":
        https.replies[ROOT] = Reply(200, b"{")
    elif outcome == "unsupported":
        https.replies[ROOT] = Reply.json({
            "@odata.id": ROOT, "@odata.type": "#ServiceRoot.ServiceRoot", "Name": "Synthetic", "Id": "synthetic",
        })
    elif outcome == "response-timeout":
        async def timeout(*_args: Any) -> redfish._Response:
            raise TimeoutError

        monkeypatch.setattr(redfish, "_response", timeout)
    elif outcome == "challenged-404":
        https.replies[ROOT] = Reply(404, headers=(("WWW-Authenticate", "Basic realm=fixture"),))
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=settings, credential=credential)
        assert discover(client, security, source, status)["detail"] == failure
        _assert_no_switch(udp.trace())
        assert not query(readers.database, "SELECT object_id FROM source_bindings")
        change(client, security, source["id"], 1, options={"protocol": "ipmi", "ipmi_port": udp.port})
        _assert_selected(discover(client, security, source), ipmi.IDENTITY, "IPMI 2.0")
        assert len(udp.trace(6)) == 6


def _assert_no_switch(alternate: list[str]) -> None:
    assert not alternate, "unexpected second transport"


def _assert_fallback_trace(trace: list[str]) -> None:
    assert trace == ["capabilities", "open", "rakp1", "rakp3", "privilege", "close"], "expected IPMI fallback exchange"


@pytest.mark.parametrize(("outcome", "failure"), [
    ("no-pair", "credential_missing"), ("refused", "unavailable"), ("silent", "timeout"),
])
def test_bmc_auto_absence_has_no_binding(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    monkeypatch: pytest.MonkeyPatch, outcome: str, failure: str,
) -> None:
    https, udp = peer_at(), ipmi_at()
    https.replies[ROOT] = Reply(404)
    settings = configuration(https, udp)
    credential = {"redfish": PAIR} if outcome == "no-pair" else pairs(udp)
    if outcome != "no-pair":
        udp.hold = "capabilities"
        recv = asyncio.SelectorEventLoop.sock_recv

        async def receive(loop: asyncio.SelectorEventLoop, sock: socket.socket, size: int) -> bytes:
            if sock.type == socket.SOCK_DGRAM and sock.getpeername()[1] == udp.port:
                await asyncio.to_thread(udp.trace, 1)
                if outcome == "silent":
                    raise TimeoutError
                raise ConnectionRefusedError
            return await recv(loop, sock, size)

        monkeypatch.setattr(asyncio.SelectorEventLoop, "sock_recv", receive)
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=settings, credential=credential)
        assert discover(client, security, source, 502)["detail"] == failure
        assert udp.trace() == ([] if outcome == "no-pair" else ["capabilities"])
        assert not query(readers.database, "SELECT object_id FROM source_bindings")
        assert observation(readers.database, source["id"]) is None


@pytest.mark.parametrize(("confirmation", "mode", "creds", "expected"), [
    (ipmi.IDENTITY, "auto", {"ipmi"}, "success"),
    (ipmi.IDENTITY, "auto", {"redfish"}, "credential_missing"),
    (IDENTITY, "auto", {"redfish", "ipmi"}, "certificate_unconfirmed"),
    (ipmi.IDENTITY, "redfish", {"redfish", "ipmi"}, "identity_mismatch"),
])
def test_bmc_enable_preflight_follows_confirmed_protocol(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    confirmation: str, mode: str, creds: set[str], expected: str,
) -> None:
    https, udp = peer_at(), ipmi_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(
            client, security, https, options=configuration(https, udp, protocol=mode, redfish_sha256=None),
            credential={key: value for key, value in pairs(udp).items() if key in creds},
        )
        result = enable(client, security, source["id"], 1, confirmation, 200 if expected == "success" else 409)
        assert https.connections == 0
        bindings = query(readers.database, "SELECT object_id FROM source_bindings")
        if expected == "success":
            _assert_ipmi_enabled(result)
            assert len(bindings) == 1 and bindings[0]["object_id"] == ipmi.IDENTITY
            _assert_enable_trace(udp.trace(7))
        else:
            assert result["detail"] == expected and udp.trace() == [] and not bindings


def _assert_enable_trace(trace: list[str]) -> None:
    assert trace == ["capabilities", "open", "rakp1", "rakp3", "privilege", "chassis", "close"], "first Enable trace"


def _assert_ipmi_enabled(result: dict[str, Any]) -> None:
    assert result.get("identity") == ipmi.IDENTITY, "IPMI-only Enable must succeed without a Redfish pin"


@pytest.mark.parametrize(("protocol", "fault", "failure"), [
    ("redfish", "identity", "identity_mismatch"), ("ipmi", "identity", "identity_mismatch"),
    ("redfish", "pin", "certificate_mismatch"), ("redfish", "auth", "auth_failed"),
    ("redfish", "redirect", "refused"), ("redfish", "unsupported", "unsupported"),
    ("redfish", "stalled", "timeout"),
])
def test_bmc_bound_and_confirmed_protocol_stays_selected(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer], protocol: str,
    fault: str, failure: str, monkeypatch: pytest.MonkeyPatch, leaves: tuple[Certificate, Certificate],
) -> None:
    https, udp = peer_at(), ipmi_at()
    identity = IDENTITY if protocol == "redfish" else ipmi.IDENTITY
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=configuration(https, udp), credential=pairs(udp))
        enable(client, security, source["id"], 1, identity)
        assert client.post(f"{READERS}/{source['id']}/disable", headers=security).status_code == 200
    status = 409 if failure in {"identity_mismatch", "certificate_mismatch"} else 502
    with monkeypatch.context() as changed:
        if fault == "identity":
            if protocol == "redfish":
                changed.setattr(https, "uuid", OTHER_UUID)
            else:
                changed.setattr(udp, "guid", ipmi.OTHER_GUID)
        elif fault == "pin":
            changed.setattr(https, "leaf", leaves[1])
        elif fault == "auth":
            changed.setattr(https, "authorization", "Basic synthetic-other")
        elif fault == "redirect":
            changed.setitem(https.replies, ROOT, Reply(302))
        elif fault == "unsupported":
            changed.setitem(https.replies, COLLECTION, Reply.json({
                "@odata.id": COLLECTION, "@odata.type": "#ComputerSystemCollection.ComputerSystemCollection",
                "Name": "Systems", "Members": [],
            }))
        elif fault == "stalled":
            async def timeout(*_args: Any) -> redfish._Response:
                raise TimeoutError

            changed.setattr(redfish, "_response", timeout)
        with readers.app() as client:
            security = readers.signed_in(client)
            assert discover(client, security, source, status)["detail"] == failure
            view = client.get(READERS).json()["sources"][0]
            assert view["identity"] == identity and not view["enabled"]
            assert enable(client, security, source["id"], view["revision"], None, status)["detail"] == failure
            if protocol == "redfish":
                _assert_no_switch(udp.trace())
            else:
                assert https.connections == 0
    with readers.app() as client:
        security = readers.signed_in(client)
        view = client.get(READERS).json()["sources"][0]
        enable(client, security, source["id"], view["revision"], None)
    poll(readers)
    result = observation(readers.database, source["id"])
    assert result is not None and result["collected_at"]
    reading = json.loads(result["sample_json"])
    _assert_continuity(reading["provenance"], "Redfish" if protocol == "redfish" else "IPMI 2.0")


def _assert_continuity(observed: str, expected: str) -> None:
    assert observed == expected, "bound protocol continuity"


def _assert_legacy_mode(options: dict[str, Any]) -> None:
    assert options["protocol"] == "redfish", "stored explicit Redfish mode"


def _assert_binding_unchanged(before: str, after: str) -> None:
    assert after == before, "binding immutability"


def test_bmc_ipmi_port_change_is_audited_as_target_change(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
) -> None:
    https, udp, replacement = peer_at(), ipmi_at(), ipmi_at()
    options = configuration(https, udp, protocol="ipmi")
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=options, credential={"ipmi": udp.pair})
        enable(client, security, source["id"], source["revision"], ipmi.IDENTITY)
        before = client.get(READERS).json()["sources"][0]
        assert before["enabled"] and before["options"]["ipmi_port"] == udp.port
        assert replacement.port != udp.port

        edited = change(
            client, security, source["id"], before["revision"], options={**options, "ipmi_port": replacement.port},
        )
        after = client.get(READERS).json()["sources"][0]
        assert after["options"]["ipmi_port"] == replacement.port
        assert (after["host"], after["port"], after["identity"]) == (
            before["host"], before["port"], ipmi.IDENTITY,
        )
        assert not after["enabled"] and source["id"] not in readers.scheduled()

        change(client, security, source["id"], edited["revision"], interval_seconds=45)
        edits = [event["after"] for event in audit_events(client)
                 if event["action"] == "reader_source.update" and event["subject"]["id"] == source["id"]]
        assert [(edit["changed"], edit["target_changed"]) for edit in edits] == [
            (["options"], True), (["interval_seconds"], False),
        ]
        for edit in edits:
            assert {"host", "port", "ipmi_port", "options"}.isdisjoint(edit)
            assert all(value not in (https.host, https.port, udp.port, replacement.port) for value in edit.values())


def test_bmc_redfish_only_rows_keep_their_protocol_after_upgrade(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
) -> None:
    https, udp = peer_at(), ipmi_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https)
        enable(client, security, source["id"], 1, IDENTITY)
    # Legacy options JSON lacks the IPMI port. The legacy credential row holds just the Redfish pair.
    previous = {"protocol": "redfish", "redfish_sha256": https.leaf.fingerprint}
    write(readers.database, "UPDATE reader_sources SET options_json = ? WHERE id = ?", json.dumps(previous), source["id"])
    with readers.app() as client:
        security = readers.signed_in(client)
        view = client.get(READERS).json()["sources"][0]
        _assert_legacy_mode(view["options"])
        assert view["redfish_credential_set"] and not view["ipmi_credential_set"]
        refused = client.patch(f"{READERS}/{source['id']}", json={
            "options": {"protocol": "ipmi", "ipmi_port": udp.port}, "credential": {"ipmi": udp.pair},
        }, headers={**security, "If-Match": f'"reader-{view["revision"]}"'})
        assert (refused.status_code, refused.json()["detail"]) == (409, "identity_mismatch")
        _assert_binding_unchanged(view["identity"], client.get(READERS).json()["sources"][0]["identity"])
        poll(readers)
        result = observation(readers.database, source["id"])
        assert result is not None and json.loads(result["sample_json"])["provenance"] == "Redfish"
        assert client.delete(f"{READERS}/{source['id']}", headers=security).status_code == 204
        other = create(client, security, https, asset_id=source["asset_id"], options={
            "protocol": "ipmi", "ipmi_port": udp.port,
        }, credential={"ipmi": udp.pair})
        assert other["asset_id"] == source["asset_id"] and other["id"] != source["id"]
        enable(client, security, other["id"], 1, ipmi.IDENTITY)


@pytest.mark.parametrize("operation", ["edit", "delete"])
def test_bmc_edit_or_delete_drops_in_flight_ipmi_sample(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    monkeypatch: pytest.MonkeyPatch, operation: str,
) -> None:
    https, udp = peer_at(), ipmi_at()
    with readers.app() as client:
        security = readers.signed_in(client)
        source = create(client, security, https, options=configuration(https, udp), credential=pairs(udp))
        enable(client, security, source["id"], 1, ipmi.IDENTITY)
        original, received, release = store.READERS["bmc"], Event(), Event()

        async def hold(target: Target, identity: str | None) -> Found:
            result = await original(target, identity)
            assert result.sample is not None and result.provenance == "IPMI 2.0"
            received.set()
            assert await asyncio.to_thread(release.wait, 30)
            return result

        monkeypatch.setitem(store.READERS, "bmc", hold)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(poll, readers)
            try:
                assert received.wait(10), "The scheduled read did not complete the synthetic exchange"
                if operation == "edit":
                    view = client.get(READERS).json()["sources"][0]
                    change(client, security, source["id"], view["revision"], interval_seconds=40)
                else:
                    assert client.delete(f"{READERS}/{source['id']}", headers=security).status_code == 204
            finally:
                release.set()
            pending.result(15)
    _assert_no_publication(observation(readers.database, source["id"]))


def _assert_no_publication(reading: object) -> None:
    assert reading is None, "late sample was published"


def test_ipmi_discover_timeout_releases_reader_slot(
    readers: ReaderCase, peer_at: Callable[..., Peer], ipmi_at: Callable[..., ipmi.Peer],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    https, udp = peer_at(), ipmi_at()
    held, release = Event(), Event()
    receive = ipmi_reader._Session._receive
    sockets: list[socket.socket] = []

    async def hold(session: ipmi_reader._Session) -> bytes:
        if session.phase == ipmi_reader._Phase.PRIVILEGE and not release.is_set():
            await asyncio.to_thread(udp.trace, 5)
            sockets.append(session.sock)
            held.set()
            assert await asyncio.to_thread(release.wait, 20)
            raise TimeoutError
        return await receive(session)

    monkeypatch.setattr(ipmi_reader._Session, "_receive", hold)
    udp.hold = "privilege"
    with readers.app() as client, ThreadPoolExecutor(max_workers=1) as pool:
        security = readers.signed_in(client)
        source = create(client, security, https, options=configuration(https, udp, protocol="ipmi"),
                        credential=pairs(udp))
        pending = pool.submit(discover, client, security, source, 502)
        try:
            assert held.wait(8)
            assert discover(client, security, source, 409)["detail"] == "read_in_flight"
        finally:
            release.set()
        assert pending.result(15)["detail"] == "timeout"
        assert sockets[0].fileno() == -1
        udp.hold = ""
        _assert_selected(discover(client, security, source), ipmi.IDENTITY, "IPMI 2.0")


def test_bmc_defensive_decision_checkers() -> None:
    _assert_selected({"provenance": "Redfish", "identities": [IDENTITY]}, IDENTITY, "Redfish")
    with pytest.raises(AssertionError, match="expected Redfish provenance"):
        _assert_selected({"provenance": "IPMI 2.0", "identities": [ipmi.IDENTITY]}, IDENTITY, "Redfish")
    with pytest.raises(AssertionError, match="expected IPMI 2.0 result"):
        _assert_selected({"provenance": "IPMI 2.0", "identities": []}, ipmi.IDENTITY, "IPMI 2.0")
    typed_absence: dict[str, list[str]] = {"redfish": ["absent"], "ipmi": []}
    with pytest.raises(AssertionError, match="expected IPMI fallback exchange"):
        _assert_fallback_trace(typed_absence["ipmi"])
    with pytest.raises(AssertionError, match="unexpected second transport"):
        _assert_no_switch(["capabilities"])
    with pytest.raises(AssertionError, match="bound protocol continuity"):
        _assert_continuity("Redfish", "IPMI 2.0")
    with pytest.raises(AssertionError, match="first Enable trace"):
        _assert_enable_trace(["detect", "capabilities", "open", "rakp1"])
    with pytest.raises(AssertionError, match="IPMI-only Enable"):
        _assert_ipmi_enabled({"detail": "certificate_unconfirmed"})
    with pytest.raises(AssertionError, match="stored explicit Redfish mode"):
        _assert_legacy_mode({"protocol": "auto"})
    with pytest.raises(AssertionError, match="binding immutability"):
        _assert_binding_unchanged(IDENTITY, ipmi.IDENTITY)
    for operation in ["edit", "delete"]:
        with pytest.raises(AssertionError, match="late sample was published"):
            _assert_no_publication({"source": operation, "kind": "bmc"})
