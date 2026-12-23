import asyncio
import json
import logging
import random
import selectors
import socket
from collections.abc import Awaitable, Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from functools import partial
from secrets import randbelow
from typing import Any
from unittest.mock import Mock

import pytest

from hub.readers import ber, snmp, switch, usm
from hub.readers.ber import DecodeError
from hub.readers.device import Found, ReaderFailure, Target, failure_code
from hub.readers.sentry import SentryOptions
from hub.tests.sim import snmp as v2c
from hub.tests.sim import switch_table as table
from hub.tests.sim import usm as sim
from hub.tests.sim.usm import PRIVATE, SIGNED, Account, Agent, Request

ENGINE = bytes.fromhex("800000000473796e74683032")
CLOCK_START = 100.0
ACCOUNT = Account(ENGINE, b"synth-user", "synth-auth-phrase", "synth-priv-phrase")
NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
REQUEST_ID = 11
WARM = (3, 5)
Answer = Callable[[int, Request], list[bytes]]
Call = Callable[[usm.Client], Awaitable[tuple[snmp.Binding, ...]]]


def user(account: Account = ACCOUNT) -> usm.User:
    return usm.User(
        account.engine, account.name,
        usm.localize(account.authentication.encode(), account.engine),
        usm.localize(account.privacy.encode(), account.engine)[:16],
    )


@dataclass
class Clock:
    now: float = CLOCK_START


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    result = Clock()
    monkeypatch.setattr(usm, "monotonic", lambda: result.now)
    monkeypatch.setattr(usm, "ENGINES", {})
    return result


@pytest.fixture
def draw(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Fix the next random IDs: the request ID, then each message ID."""
    def fix(*values: int) -> None:
        left = list(values)
        monkeypatch.setattr(usm, "randbelow", lambda limit: left.pop(0) if left else randbelow(limit))

    return fix


class IdleSelector(selectors.SelectSelector):
    """Advances the loop's clock to its next timer once no datagram is waiting."""

    now = 0.0

    def select(self, timeout: float | None = None) -> list[tuple[selectors.SelectorKey, int]]:
        ready = super().select(0)
        if not ready:
            assert timeout is not None, "The exchange waits for nothing"
            self.now += timeout
        return ready


class IdleLoop(asyncio.SelectorEventLoop):
    def __init__(self) -> None:
        self.idle = IdleSelector()
        super().__init__(self.idle)

    def time(self) -> float:
        return self.idle.now


async def serve(peer: socket.socket, respond: Callable[[bytes], list[bytes]]) -> None:
    loop = asyncio.get_running_loop()
    while True:
        packet, address = await loop.sock_recvfrom(peer, 65_535)
        for datagram in respond(packet):
            if address:
                await loop.sock_sendto(peer, datagram, address)
            else:
                await loop.sock_sendall(peer, datagram)


async def stop(task: asyncio.Task[None]) -> None:
    if task.done():
        task.result()
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


@dataclass
class Outcome:
    result: tuple[snmp.Binding, ...] | str
    requests: list[Request]


async def get_name(client: usm.Client) -> tuple[snmp.Binding, ...]:
    return await client.get((NAME,))


def exchange(
    respond: Callable[[bytes], list[bytes]], *, who: usm.User | None = None, call: Call = get_name,
) -> tuple[snmp.Binding, ...] | str:
    """One call over a local datagram pair. Waits expire without elapsed time."""
    async def run() -> tuple[snmp.Binding, ...] | str:
        near, far = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with near, far:
            for end in (near, far):
                end.setblocking(False)
                end.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)
                end.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 200_000)
            serving = asyncio.create_task(serve(far, respond))
            try:
                return await call(usm.Client(near, who or user()))
            except (ReaderFailure, DecodeError) as error:
                return failure_code(error)
            finally:
                await stop(serving)

    with asyncio.Runner(loop_factory=IdleLoop) as runner:
        return runner.run(run())


def scripted(answer: Answer, *, warm: tuple[int, int] | None = None, call: Call = get_name) -> Outcome:
    if warm:
        usm.accept_time(ENGINE, *warm, CLOCK_START)
    requests: list[Request] = []

    def respond(packet: bytes) -> list[bytes]:
        requests.append(sim.open_request(ACCOUNT, packet))
        return answer(len(requests), requests[-1])

    return Outcome(exchange(respond, call=call), requests)


def recorded() -> tuple[int, int] | None:
    known = usm.ENGINES.get(ENGINE)
    return (known.boots, known.latest) if known else None


def response(request: Request, **fields: Any) -> bytes:
    pdu = sim.response_pdu(request.identity, [(NAME, "synthetic")])
    return sim.reply(ACCOUNT, request.message_id, pdu, **fields)


def valid(request: Request, seconds: int = 10) -> bytes:
    return response(request, seconds=seconds)


def report(
    request: Request, identity: int = 0, *counters: ber.OID, level: int = SIGNED,
    seconds: int = 50, boots: int = 3, value: bytes = b"\x01",
) -> bytes:
    pdu = sim.report_pdu(identity, counters or (sim.TIME_WINDOWS,), value=value)
    return sim.reply(ACCOUNT, request.message_id, pdu, level=level, seconds=seconds, boots=boots)


def other_request(request: Request) -> bytes:
    pdu = sim.response_pdu(request.identity ^ 1, [(NAME, "forged")])
    return sim.reply(ACCOUNT, request.message_id, pdu)


def altered(packet: bytes) -> bytes:
    return packet[:-1] + bytes([packet[-1] ^ 1])


def wrong_message(request: Request) -> bytes:
    pdu = sim.response_pdu(request.identity, [(NAME, "forged")])
    return sim.reply(ACCOUNT, request.message_id ^ 1, pdu)


def wrong_account(request: Request, **changes: Any) -> bytes:
    fields = {"engine": ENGINE, "name": ACCOUNT.name, "authentication": ACCOUNT.authentication,
              "privacy": ACCOUNT.privacy, **changes}
    pdu = sim.response_pdu(request.identity, [(NAME, "forged")])
    return sim.reply(Account(**fields), request.message_id, pdu)


def reflected(request: Request) -> bytes:
    pdu = snmp.request_pdu(ber.GET, request.identity, (NAME,))
    return sim.reply(ACCOUNT, request.message_id, pdu, level=SIGNED | PRIVATE)


DISCARDED: dict[str, Callable[[Request], bytes]] = {
    "signed-clear-response": lambda request: response(request, level=SIGNED),
    "unsigned-response": lambda request: response(request, level=0),
    "privacy-without-signature": lambda request: response(request, level=PRIVATE),
    "unsigned-time-report": lambda request: report(request, level=0),
    "unsigned-digest-report": lambda request: report(request, 0, sim.DIGESTS, level=0),
    "unsigned-long-report": lambda request: report(request, 0, *[sim.TIME_WINDOWS] * 101, level=0),
    "signed-unrelated-report": lambda request: report(request, 0, sim.USER_NAMES),
    "signed-two-counter-report": lambda request: report(request, 0, sim.TIME_WINDOWS, sim.TIME_WINDOWS),
    "signed-long-report": lambda request: report(request, 0, *[sim.TIME_WINDOWS] * 101),
    "time-report-other-request": lambda request: report(request, REQUEST_ID + 1),
    "time-report-empty-counter": lambda request: report(request, value=b""),
    "time-report-negative-counter": lambda request: report(request, value=b"\xff"),
    "time-report-counter-above-maximum": lambda request: report(request, value=b"\x01\x00\x00\x00\x00"),
    "encrypted-time-report": lambda request: report(request, level=SIGNED | PRIVATE),
    "response-other-request": other_request,
    "response-other-context": lambda request: response(request, context=b"other"),
    "response-other-message": wrong_message,
    "response-other-engine": lambda request: wrong_account(request, engine=ENGINE[:-1] + b"9"),
    "response-other-user": lambda request: wrong_account(request, name=b"synth-other"),
    "response-other-key": lambda request: wrong_account(request, authentication="another-auth-phrase"),
    "altered-ciphertext": lambda request: altered(response(request)),
    "reflected-request": reflected,
    "not-snmp": lambda request: b"x",
}


def test_localized_key() -> None:
    engine = bytes.fromhex("000000000000000000000002")
    expected = "6695febc9288e36282235fc7151f128497b38f3f"
    assert usm.localize(b"maplesyrup", engine).hex() == expected
    assert sim.stretch("maplesyrup", engine).hex() == expected


@pytest.fixture
def captured() -> dict[str, Any]:
    result: dict[str, Any] = json.loads((v2c.FIXTURES / "usm-net-snmp.json").read_text())
    return result


def test_net_snmp_messages(captured: dict[str, Any], draw: Callable[..., None]) -> None:
    account = Account(
        bytes.fromhex(captured["engine_id"]), captured["username"].encode(),
        captured["authentication_passphrase"], captured["privacy_passphrase"],
    )
    who = user(account)
    name = tuple(map(int, captured["oid"].split(".")))
    first, last = (sim.open_request(account, bytes.fromhex(captured[key])) for key in ("first_request", "request"))
    assert (last.tag, last.names, last.boots) == (sim.GET, (name,), captured["boots"])

    window = usm.open_reply(who, bytes.fromhex(captured["report"]), {first.message_id})
    assert (window.private, window.boots) == (False, captured["boots"])
    assert ber.Cursor(window.pdu).integer() == 0
    assert usm.is_time_report(window, last.identity)

    reply = usm.open_reply(who, bytes.fromhex(captured["response"]), {last.message_id})
    assert (reply.private, reply.boots) == (True, captured["boots"])
    identity, status, rows = snmp.decode_pdu(ber.Cursor(reply.pdu))
    assert (identity, status) == (last.identity, 0)
    assert [(row.oid, row.value) for row in rows] == [(name, captured["value"].encode())]

    replies = [bytes.fromhex(captured["report"]), bytes.fromhex(captured["response"])]
    sent: list[Request] = []

    def respond(packet: bytes) -> list[bytes]:
        sent.append(sim.open_request(account, packet))
        return [replies[len(sent) - 1]]

    draw(last.identity, first.message_id, last.message_id)
    assert exchange(respond, who=who, call=lambda client: client.get((name,))) == rows
    assert [(item.message_id, item.boots, item.seconds, item.names) for item in sent] == [
        (first.message_id, 0, 0, (name,)), (last.message_id, window.boots, window.seconds, (name,)),
    ]


@pytest.mark.parametrize("warm", [None, WARM], ids=["cold", "warm"])
@pytest.mark.parametrize("case", DISCARDED)
def test_untrusted_reply_supplies_nothing(
    draw: Callable[..., None], case: str, warm: tuple[int, int] | None,
) -> None:
    draw(REQUEST_ID)
    outcome = scripted(lambda sent, request: [DISCARDED[case](request)], warm=warm)
    assert (outcome.result, len(outcome.requests), recorded()) == ("timeout", 2, warm)

    draw(REQUEST_ID)
    outcome = scripted(lambda sent, request: [DISCARDED[case](request), valid(request)], warm=warm)
    assert outcome.result == (snmp.Binding(NAME, ber.OCTETS, b"synthetic"),)
    assert (len(outcome.requests), recorded()) == (1, (3, 10))


@pytest.mark.parametrize("warm", [None, WARM], ids=["cold", "warm"])
@pytest.mark.parametrize("identity", [0, REQUEST_ID])
def test_time_report_resends_once(
    draw: Callable[..., None], identity: int, warm: tuple[int, int] | None,
) -> None:
    draw(REQUEST_ID)
    outcome = scripted(
        lambda sent, request: [report(request, identity, seconds=400) if sent == 1 else valid(request, 401)], warm=warm,
    )
    assert not isinstance(outcome.result, str)
    first, second = outcome.requests
    assert first.message_id != second.message_id and first.identity == second.identity == REQUEST_ID
    assert [(item.boots, item.seconds) for item in outcome.requests] == [warm or (0, 0), (3, 400)]
    assert recorded() == (3, 401)


@pytest.mark.parametrize("warm", [None, WARM], ids=["cold", "warm"])
@pytest.mark.parametrize("value", [b"\x00", b"\x00\xff\xff\xff\xff"], ids=["zero", "maximum"])
def test_time_report_accepts_the_counter_range(value: bytes, warm: tuple[int, int] | None) -> None:
    outcome = scripted(
        lambda sent, request: [report(request, seconds=400, value=value) if sent == 1 else valid(request, 401)],
        warm=warm,
    )
    assert not isinstance(outcome.result, str)
    assert [(item.boots, item.seconds) for item in outcome.requests] == [warm or (0, 0), (3, 400)]
    assert recorded() == (3, 401)


@pytest.mark.parametrize("warm", [None, WARM], ids=["cold", "warm"])
def test_second_time_report_is_discarded(warm: tuple[int, int] | None) -> None:
    def answer(sent: int, request: Request) -> list[bytes]:
        if sent == 1:
            return [report(request, seconds=400), report(request, seconds=500)]
        return [report(request, seconds=600), valid(request, 401)]

    outcome = scripted(answer, warm=warm)
    assert not isinstance(outcome.result, str)
    assert (len(outcome.requests), recorded()) == (2, (3, 401))

    outcome = scripted(lambda sent, request: [report(request, seconds=400 + sent)])
    assert (outcome.result, len(outcome.requests), recorded()) == ("timeout", 3, (3, 401))


def test_silence_times_out() -> None:
    outcome = scripted(lambda sent, request: [report(request)] if sent == 1 else [])
    assert (outcome.result, len(outcome.requests), recorded()) == ("timeout", 3, (3, 50))
    outcome = scripted(lambda sent, request: [])
    assert (outcome.result, len(outcome.requests), recorded()) == ("timeout", 2, (3, 50))


def test_retry_draws_an_unused_message_id(draw: Callable[..., None]) -> None:
    draw(REQUEST_ID, 7, 7, 7, 8)
    outcome = scripted(lambda sent, request: [])
    assert [request.message_id for request in outcome.requests] == [7, 8]


def test_late_first_reply_is_accepted() -> None:
    held: list[Request] = []

    def answer(sent: int, request: Request) -> list[bytes]:
        held.append(request)
        return [] if sent == 1 else [valid(held[0])]

    outcome = scripted(answer)
    assert not isinstance(outcome.result, str)
    assert len(outcome.requests) == 2


def test_discard_limit() -> None:
    outcome = scripted(lambda sent, request: [b"x"] * 16 + [valid(request)])
    assert (outcome.result, len(outcome.requests), recorded()) == ("invalid_reply", 1, None)
    outcome = scripted(lambda sent, request: [b"x"] * 15 + [valid(request)])
    assert not isinstance(outcome.result, str)


def test_discard_limit_spans_sends() -> None:
    outcome = scripted(lambda sent, request: [b"x"] * 8)
    assert (outcome.result, len(outcome.requests), recorded()) == ("invalid_reply", 2, None)


def test_oversized_datagram_is_discarded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snmp, "WAIT_SECONDS", 60)
    received: list[int] = []
    requests: list[Request] = []

    def respond(packet: bytes) -> list[bytes]:
        requests.append(sim.open_request(ACCOUNT, packet))
        return [bytes(snmp.DATAGRAM_LIMIT + 1), valid(requests[-1])]

    async def run() -> tuple[snmp.Binding, ...] | str:
        loop = asyncio.get_running_loop()
        receive = loop.sock_recv

        async def counted(peer: socket.socket, limit: int) -> bytes:
            packet = await receive(peer, limit)
            received.append(len(packet))
            return packet

        monkeypatch.setattr(loop, "sock_recv", counted)
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as peer:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)
            peer.bind(("::1", 0))
            peer.setblocking(False)
            serving = asyncio.create_task(serve(peer, respond))
            try:
                target = Target("::1", peer.getsockname()[1], SentryOptions())
                async with usm.connect(target, user()) as client:
                    return await client.get((NAME,))
            except ReaderFailure as error:
                return error.code
            finally:
                await stop(serving)

    assert asyncio.run(run()) == (snmp.Binding(NAME, ber.OCTETS, b"synthetic"),)
    assert received[0] == 65_508 and len(received) == 2 and len(requests) == 1


def rows_pdu(request: Request, size: int) -> bytes:
    return sim.response_pdu(request.identity, [((*NAME, index), index) for index in range(1, size + 1)])


def test_binding_limit() -> None:
    def call(client: usm.Client) -> Awaitable[tuple[snmp.Binding, ...]]:
        return client._exchange(ber.BULK, (NAME,))

    def answer(size: int) -> Answer:
        return lambda sent, request: [sim.reply(ACCOUNT, request.message_id, rows_pdu(request, size))]

    outcome = scripted(answer(101), call=call)
    assert (outcome.result, len(outcome.requests), recorded()) == ("too_large", 1, None)
    outcome = scripted(answer(100), call=call)
    assert len(outcome.result) == 100 and recorded() == (3, 50)


def test_matched_reply_can_fail_the_read() -> None:
    def broken(sent: int, request: Request) -> list[bytes]:
        pdu = v2c.field(sim.RESPONSE, v2c.integer(request.identity) + v2c.integer(0) + v2c.integer(0) + b"\x30\x05")
        return [sim.reply(ACCOUNT, request.message_id, pdu)]

    outcome = scripted(broken)
    assert (outcome.result, len(outcome.requests), recorded()) == ("invalid_reply", 1, None)

    def error(sent: int, request: Request) -> list[bytes]:
        return [sim.reply(ACCOUNT, request.message_id, sim.response_pdu(request.identity, [], status=5))]

    outcome = scripted(error)
    assert (outcome.result, len(outcome.requests), recorded()) == ("refused", 1, (3, 50))


def test_engine_time_window(clock: Clock) -> None:
    def refused(boots: int, seconds: int, now: float) -> bool:
        before = usm.ENGINES.get(ENGINE)
        try:
            usm.accept_time(ENGINE, boots, seconds, now)
        except ReaderFailure as failure:
            assert failure.code == "engine_time" and usm.ENGINES.get(ENGINE) is before
            return True
        return False

    assert refused(2**31 - 1, 0, 0) and refused(-1, 0, 0) and refused(3, -1, 0)
    assert not refused(5, 1000, 0)
    assert not refused(5, 1000, 150)
    assert refused(5, 1000, 151)
    assert not refused(5, 1001, 300)
    assert usm.ENGINES[ENGINE] == usm.EngineTime(5, 1001, 300)
    assert refused(4, 9999, 300) and refused(2**31 - 1, 9999, 300)
    assert not refused(6, 0, 900)
    assert usm.EngineTime(5, 2**31 - 2, 0).now(10) == 2**31 - 1


@pytest.mark.parametrize(("known", "boots", "seconds", "expected"), [
    ((3, 1000), 3, 850, None), ((3, 1000), 3, 849, "engine_time"), ((4, 0), 3, 5000, "engine_time"),
    (None, 2**31 - 1, 50, "engine_time"),
])
@pytest.mark.parametrize("kind", ["response", "report"])
def test_matched_reply_with_old_time(
    known: tuple[int, int] | None, boots: int, seconds: int, expected: str | None, kind: str,
) -> None:
    def answer(sent: int, request: Request) -> list[bytes]:
        if kind == "report" and sent == 1:
            return [report(request, boots=boots, seconds=seconds)]
        return [response(request, boots=boots, seconds=seconds)]

    outcome = scripted(answer, warm=known)
    assert recorded() == known
    if expected:
        assert (outcome.result, len(outcome.requests)) == (expected, 1)
    else:
        assert not isinstance(outcome.result, str)


def test_higher_boots_recover_and_lower_boots_fail(clock: Clock) -> None:
    agent = Agent(ACCOUNT, {NAME: "synthetic"}, boots=7)
    assert not isinstance(exchange(agent.answer), str)
    assert (recorded(), agent.reports) == ((7, 1000), [sim.TIME_WINDOWS])
    clock.now += 60
    agent.boots, agent.seconds = 8, 2
    assert not isinstance(exchange(agent.answer), str)
    assert (recorded(), agent.reports) == ((8, 2), [sim.TIME_WINDOWS] * 2)
    agent.boots = 3
    assert exchange(agent.answer) == "engine_time"
    assert recorded() == (8, 2)


def test_idle_read_sends_the_estimated_time(clock: Clock) -> None:
    agent = Agent(ACCOUNT, {NAME: "synthetic"})
    assert not isinstance(exchange(agent.answer), str)
    clock.now += 600
    agent.seconds += 600
    assert not isinstance(exchange(agent.answer), str)
    assert [(item.boots, item.seconds) for item in agent.requests] == [(0, 0), (3, 1000), (3, 1600)]
    assert agent.reports == [sim.TIME_WINDOWS]


@pytest.mark.parametrize(("change", "counter"), [
    ({"authentication": "another-auth-phrase"}, sim.DIGESTS),
    ({"privacy": "another-priv-phrase"}, sim.DECRYPTION),
    ({"name": b"synth-other"}, sim.USER_NAMES),
    ({"engine": ENGINE[:-1] + b"9"}, sim.ENGINE_IDS),
])
def test_wrong_credentials_time_out(change: dict[str, Any], counter: ber.OID) -> None:
    fields = {"engine": ENGINE, "name": ACCOUNT.name, "authentication": ACCOUNT.authentication,
              "privacy": ACCOUNT.privacy}
    agent = Agent(ACCOUNT, {NAME: "synthetic"})
    assert exchange(agent.answer, who=user(Account(**{**fields, **change}))) == "timeout"
    assert agent.reports == [counter, counter] and usm.ENGINES == {}


def test_salt_is_shared_by_every_send(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usm, "_salt", 2**64 - 4)
    other = Account(ENGINE[:-1] + b"9", ACCOUNT.name, ACCOUNT.authentication, ACCOUNT.privacy)
    agents = [Agent(account, {NAME: "synthetic"}) for account in (ACCOUNT, other)]
    for agent in agents:
        assert not isinstance(exchange(agent.answer, who=user(agent.account)), str)
    outcome = scripted(lambda sent, request: [])
    requests = [request for agent in agents for request in agent.requests] + outcome.requests
    salts = [int.from_bytes(request.salt) for request in requests]
    assert salts == [2**64 - 3, 2**64 - 2, 2**64 - 1, 0, 1, 2]


def test_client_refuses_other_pdus(monkeypatch: pytest.MonkeyPatch) -> None:
    peer = Mock()
    peer.send.side_effect = len
    seal = Mock(side_effect=usm.seal)
    monkeypatch.setattr(usm, "seal", seal)
    client = usm.Client(peer, user())
    for tag in (0xA1, 0xA2, 0xA3, 0xA6, 0xA7, 0xA8):
        with pytest.raises(ValueError, match="Only SNMP read requests"):
            client._send_pdu(v2c.field(tag, b""), 1)
    seal.assert_not_called()
    peer.send.assert_not_called()
    for tag in (ber.GET, ber.BULK):
        client._send_pdu(snmp.request_pdu(tag, REQUEST_ID, (NAME,)), 1)
    sent = [sim.open_request(ACCOUNT, call.args[0]).tag for call in peer.send.call_args_list]
    assert sent == [sim.GET, sim.BULK]


@pytest.fixture
def switch_walk() -> v2c.Walk:
    return table.switch_walk()


@pytest.fixture
def udp_agent(switch_walk: v2c.Walk, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Agent, socket.socket]]:
    monkeypatch.setattr(snmp, "WAIT_SECONDS", 60)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("127.0.0.1", 0))
        peer.setblocking(False)
        yield Agent(ACCOUNT, switch_walk), peer


def read_switch(peer: socket.socket, connect: Callable[[Target], Any] | None = None) -> Awaitable[Found]:
    target = Target("127.0.0.1", peer.getsockname()[1], SentryOptions())
    return switch.read(target, table.IDENTITY, connect or partial(usm.connect, user=user()))


def test_switch_read_is_private_and_read_only(
    udp_agent: tuple[Agent, socket.socket], switch_walk: v2c.Walk, caplog: pytest.LogCaptureFixture,
    snmp_server: Callable[..., v2c.Simulator],
) -> None:
    agent, peer = udp_agent
    plain = snmp_server(switch_walk)

    async def run() -> tuple[Found, Found]:
        serving = asyncio.create_task(serve(peer, agent.answer))
        try:
            private = await read_switch(peer)
        finally:
            await stop(serving)
        target = Target("127.0.0.1", plain.port, SentryOptions(), v2c.COMMUNITY)
        return private, await switch.read(target, table.IDENTITY)

    with caplog.at_level(logging.DEBUG):
        private, clear = asyncio.run(run())
    assert private == clear and len(private.ports) == 2
    assert agent.reports == [sim.TIME_WINDOWS]
    assert {request.flags for request in agent.requests} == {sim.SIGNED | sim.PRIVATE | sim.REPORTABLE}
    assert {request.tag for request in agent.requests} == {sim.GET, sim.BULK}
    assert len(agent.requests) == len(plain.requests) + 1

    who = user()
    signed = usm.open_reply(who, response(agent.requests[0]), {agent.requests[0].message_id})
    shown = " ".join((repr(who), repr(signed), repr(usm.Client(peer, who)), caplog.text))
    assert "vlan_local_index_unsupported" in caplog.text
    for secret in (who.engine_id, who.name, who.auth, who.priv, ACCOUNT.authentication.encode(), ACCOUNT.privacy.encode()):
        assert secret.hex() not in shown and repr(secret)[2:-1] not in shown


def test_cancelled_read_keeps_engine_time(udp_agent: tuple[Agent, socket.socket]) -> None:
    agent, peer = udp_agent
    clients: list[usm.Client] = []

    def connect(target: Target) -> Any:
        manager = usm.connect(target, user())

        class Recorded:
            async def __aenter__(self) -> usm.Client:
                clients.append(await manager.__aenter__())
                return clients[-1]

            async def __aexit__(self, *error: Any) -> bool | None:
                return await manager.__aexit__(*error)

        return Recorded()

    async def run() -> Found:
        held = asyncio.Event()

        def answer(packet: bytes) -> list[bytes]:
            if len(agent.requests) == 4 and not held.is_set():
                held.set()
                return []
            return agent.answer(packet)

        serving = asyncio.create_task(serve(peer, answer))
        try:
            reading = asyncio.ensure_future(read_switch(peer, connect))
            await held.wait()
            reading.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reading
            assert clients[0]._peer.fileno() == -1 and recorded() == (3, 1000)
            return await read_switch(peer)
        finally:
            await stop(serving)

    assert len(asyncio.run(run()).ports) == 2
    assert agent.reports == [sim.TIME_WINDOWS]


def test_decoder_fails_closed() -> None:
    who, sent = user(), {42}
    pdu = sim.response_pdu(REQUEST_ID, [(NAME, "synthetic")])
    packets = [
        sim.reply(ACCOUNT, 42, pdu), sim.reply(ACCOUNT, 42, sim.report_pdu(0, [sim.TIME_WINDOWS]), level=SIGNED),
    ]
    for packet in packets:
        assert usm.open_reply(who, packet, sent).boots == 3
        for length in range(len(packet)):
            with pytest.raises(DecodeError):
                usm.open_reply(who, packet[:length], sent)
    rng = random.Random(42)
    for attempt in range(20_000):
        base = bytearray(packets[attempt % 2])
        base[rng.randrange(len(base))] ^= rng.randrange(1, 256)
        with pytest.raises(DecodeError):
            usm.open_reply(who, bytes(base) if attempt % 3 else rng.randbytes(rng.randrange(200)), sent)
    opened = 0
    for attempt in range(4000):
        inner = bytearray(sim.report_pdu(0, [sim.TIME_WINDOWS]) if attempt % 2 else pdu)
        for _ in range(rng.randrange(1, 4)):
            inner[rng.randrange(2, len(inner))] = rng.randrange(256)
        level = SIGNED if attempt % 2 else SIGNED | PRIVATE
        try:
            reply = usm.open_reply(who, sim.reply(ACCOUNT, 42, bytes(inner), level=level), sent)
            opened += 1
            usm.is_time_report(reply, REQUEST_ID)
            snmp.decode_pdu(ber.Cursor(reply.pdu))
        except DecodeError:
            continue
    assert opened > 1000
    assert usm.ENGINES == {}
