import asyncio
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager, closing, nullcontext, suppress
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from unittest.mock import patch

import uvicorn

from hub import backup as recovery
from hub.app import create_app
from hub.auth.store import create_account
from hub.db import connect, initialize, transaction
from hub.demo import fixture_import, fixture_initialize, fixture_open
from hub.live import LiveVolume, load_site
from hub.readers import store
from hub.readers.claims import SourceClaims
from hub.readers.device import Found, Target
from hub.readers.egress import Address, production_policy
from hub.readers.fixture import Reply, Source, packaged_transport
from hub.readers.refresh import Refresh, live_plan
from hub.readers.sentry import st4UnitProductSN
from hub.readers.vault import Vault
from hub.tests.bmc import AUTHORIZATION
from hub.tests.sentry import COLLIDING_SERIAL
from hub.tests.sim.ipmi import Peer as IpmiPeer
from hub.tests.sim.nut import NutSimulator
from hub.tests.sim.redfish import Certificate, Peer
from hub.tests.sim.snmp import FIXTURES as SNMP_FIXTURES
from hub.tests.sim.snmp import Simulator, load_walk
from hub.tests.sim.usm import Account, Agent, Server
from hub.tests.support import CAPTURED, cli, shard_name
from hub.tests.support import seeded as seeded_fixture

FIXTURE_ACCOUNTS: dict[str, tuple[str, Literal["viewer", "editor"], int]] = {
    "viewer": (shard_name("viewer", 0), "viewer", 0),
    "editor": (shard_name("editor", 1), "editor", 1),
    "otherEditor": (shard_name("other-editor", 2), "editor", 2),
}


SNMPV3_ENGINE = "800000000473796e74683536"
SNMPV3_CREDENTIAL = {
    "username": "synth-browser-v3-user", "authentication_passphrase": "synth browser auth 56",
    "privacy_passphrase": "synth browser priv 56",
}


def write_key(path: Path) -> None:
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.unlink(missing_ok=True)
    path.write_text("5a" * 32 + "\n")
    path.chmod(0o400)


def restore_copy(database: Path, volume: LiveVolume, now: datetime) -> Path:
    # The operator commands check a Linux mount. The Compose case covers that check.
    unmounted = nullcontext() if sys.platform == "linux" else patch.object(recovery, "require_local_directory")
    backups, target = (database.parent.with_name(f"{database.parent.name}-{name}") for name in ("backups", "restored"))
    backups.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    with unmounted:
        artifact = recovery.backup(database, backups, volume.site.site_id, volume.profile)
        recovery.restore(target / database.name, artifact, volume.site.site_id, volume.profile, "browser-fixture", now)
    return target / database.name


class BrowserServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, ready: asyncio.Event) -> None:
        super().__init__(config)
        self.ready = ready

    async def startup(self, sockets: Any = None) -> None:
        await super().startup(sockets)
        if self.started:
            self.ready.set()


def insert_mixed_audit_fixture(database: Path) -> None:
    with closing(connect(database)) as conn, transaction(conn, write=True):
        seed = conn.execute(
            "SELECT actor_id, actor_label, occurred_at FROM audit_events WHERE action = 'seed'",
        ).fetchone()
        assert seed is not None and seed["actor_id"] is not None
        # One marker follows 24 supported rows on the first page. The real seed stays on page two.
        rows = [("synthetic-browser-incompatible", "{synthetic-mixed-canary")]
        rows.extend(("asset.update", json.dumps({
            "kind": "switch", "name": f"Synthetic mixed switch {index}",
            "has_management_address": False, "retired": False, "outside_schema": "synthetic-mixed-canary",
        })) for index in range(1, 25))
        for action, after in rows:
            event_id = conn.execute(
                """INSERT INTO audit_events (
                    actor_kind, actor_id, actor_label, occurred_at, action, subject_kind, subject_id, after_json
                ) VALUES ('host', ?, ?, ?, ?, 'asset', 'fabric', ?)""",
                (seed["actor_id"], seed["actor_label"], seed["occurred_at"], action, after),
            ).lastrowid
            conn.execute("INSERT INTO audit_event_assets VALUES (?, 'fabric')", (event_id,))


async def serve_case(run_dir: Path, profile: str, web_export: bool, manual_bmc: bool, mixed_audit: bool) -> None:
    database = run_dir / "inventory.db"
    site = Path("fixtures/generic/site.json") if profile == "live" else None
    if site is not None:
        volume = LiveVolume(load_site(site))
        initialize(database, volume.site.site_id, volume.site.name, volume.profile)
    else:
        fixture_initialize(database, "dual")
        if profile == "seeded" or mixed_audit:
            fixture_import(database, "dual", "browser-fixture")
        if mixed_audit:
            insert_mixed_audit_fixture(database)
    snmpv3_key = run_dir / "snmpv3" / "key"
    write_key(snmpv3_key)
    export_file = None
    if web_export:
        source = seeded_fixture(run_dir / "export-source")
        export_file = run_dir / "inventory-export.json"
        result = cli(source, "export", "--for-web", "--file", str(export_file), "--operator", "browser-fixture")
        if result.returncode != 0:
            raise RuntimeError(f"Browser fixture export failed: {result.stderr}")

    control = run_dir / "conditions.json"
    control.write_text('{"seconds": 1, "lost": []}')
    offset = 0
    bmc_timeout = ups_timeout = ups_mismatch = False

    def conditions() -> dict[str, Any]:
        result: dict[str, Any] = json.loads(control.read_text())
        return result

    def clock() -> datetime:
        return CAPTURED + timedelta(seconds=conditions()["seconds"] + offset)

    def loopback(address: Address) -> bool:
        return str(address) == "127.0.0.1"

    async def transport(source: Source) -> Reply:
        if source.kind == "ups" and ups_timeout:
            raise TimeoutError
        if source.id in conditions()["lost"]:
            raise OSError("Synthetic transport loss")
        reply = await packaged_transport(source)
        if source.kind == "ups" and ups_mismatch:
            return reply.model_copy(update={"identity": "Synthetic replacement UPS"})
        return reply

    async def bmc_read(target: Target, identity: str | None) -> Found:
        if bmc_timeout:
            raise TimeoutError
        return await store.READERS["bmc"](target, identity)

    readers = {**store.READERS, "bmc": bmc_read}

    async def tick(claims: SourceClaims) -> None:
        if site is None:
            refresh = Refresh(database, fixture_open(database, "dual"), claims=claims, clock=clock, transport=transport)
        else:
            live = LiveVolume(load_site(site))
            refresh = Refresh(database, live, claims=claims, clock=clock, plan=live_plan(database, live, readers, Vault()))
        refresh.tick()
        await refresh.drain()

    @asynccontextmanager
    async def running(listener: socket.socket, origin: str) -> AsyncIterator[SourceClaims]:
        app = create_app(
            database=database, fixture="" if site else "dual", site=site, origin=origin, clock=clock,
            transport=transport, egress=loopback if site else production_policy,
            schedule=not manual_bmc, readers=readers, snmpv3_key=snmpv3_key,
            static=Path(os.environ["PORTSNPLUGS_BROWSER_STATIC"]),
            # Stdout carries the harness protocol; the harness creates its accounts directly.
            announce=lambda _line: None,
        )
        ready = asyncio.Event()
        server = BrowserServer(uvicorn.Config(app, log_level="warning", proxy_headers=False), ready)
        with listener.dup() as connection:
            task = asyncio.create_task(server.serve(sockets=[connection]))
            started = asyncio.create_task(ready.wait())
            try:
                await asyncio.wait((task, started), return_when=asyncio.FIRST_COMPLETED)
                if not server.started:
                    raise RuntimeError("Browser server did not start")
                claims = app.state._source_claims
                assert isinstance(claims, SourceClaims)
                yield claims
            finally:
                started.cancel()
                await asyncio.gather(started, return_exceptions=True)
                server.should_exit = True
                await task

    async with AsyncExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        simulator = NutSimulator() if site else None
        if simulator is not None:
            await stack.enter_async_context(await simulator.serve("127.0.0.1", 0))
        pdu = None
        switch = None
        switch_v3 = None
        bmc = None
        ipmi = None
        other_leaf = None
        if site is not None:
            walk = load_walk(SNMP_FIXTURES / "sentry4.walk")
            walk[(*st4UnitProductSN, 3)] = COLLIDING_SERIAL
            pdu = Simulator(walk).start()
            stack.callback(pdu.close)
            switch = Simulator(load_walk(SNMP_FIXTURES / "switch.walk")).start()
            stack.callback(switch.close)
            account = Account(
                bytes.fromhex(SNMPV3_ENGINE), SNMPV3_CREDENTIAL["username"].encode(),
                SNMPV3_CREDENTIAL["authentication_passphrase"], SNMPV3_CREDENTIAL["privacy_passphrase"],
            )
            switch_v3 = Server(Agent(account, load_walk(SNMP_FIXTURES / "switch.walk")))
            stack.callback(switch_v3.close)
            if manual_bmc:
                bmc = Peer(Certificate.make(run_dir / "bmc-leaf"), authorization=AUTHORIZATION)
                stack.callback(bmc.close)
                ipmi = IpmiPeer()
                stack.callback(ipmi.close)
                other_leaf = Certificate.make(run_dir / "bmc-other-leaf")
        async with running(listener, origin) as claims:
            accounts = {}
            identities = ["viewer"] if profile == "seeded" else list(FIXTURE_ACCOUNTS)
            for identity in identities:
                username, role, _ = FIXTURE_ACCOUNTS[identity]
                password = secrets.token_urlsafe(24)
                create_account(database, username, role, password, "browser-fixture", clock())
                accounts[identity] = {"username": username, "password": password}
            print(json.dumps({
                "origin": origin, "control": str(control), "accounts": accounts,
                "nutPort": simulator.port if simulator else None,
                "snmpPort": pdu.port if pdu else None,
                "switchPort": switch.port if switch else None,
                "snmpv3": {
                    "port": switch_v3.port, "engineId": SNMPV3_ENGINE, "credential": SNMPV3_CREDENTIAL,
                } if switch_v3 else None,
                "bmcPort": bmc.port if bmc else None,
                "bmcFingerprint": bmc.leaf.fingerprint if bmc else None,
                "bmcIpmiPort": ipmi.port if ipmi else None,
                "exportFile": str(export_file) if export_file else None,
            }), flush=True)
            commands = {
                "mismatch\n", "restore-identity\n", "poll\n", "bmc-mismatch\n",
                "bmc-timeout\n", "bmc-uncertain\n", "ups-mismatch\n", "ups-timeout\n",
            }
            while (command := await asyncio.to_thread(sys.stdin.readline)) in commands:
                if command in {"mismatch\n", "restore-identity\n"}:
                    if simulator is None:
                        raise ValueError("This browser case has no NUT simulator")
                    simulator.mode = "wrong-identity" if command == "mismatch\n" else "ok"
                    offset += 600
                else:
                    if not manual_bmc:
                        raise ValueError("Manual poll requires the BMC browser fixture")
                    if command == "bmc-mismatch\n":
                        assert bmc is not None and other_leaf is not None
                        bmc.leaf = other_leaf
                    bmc_timeout = command in {"bmc-timeout\n", "bmc-uncertain\n"}
                    ups_mismatch = command == "ups-mismatch\n"
                    ups_timeout = command == "ups-timeout\n"
                    offset += -120 if command == "bmc-uncertain\n" else 60
                    await tick(claims)
                print("ready", flush=True)

        while command in {"restart\n", "remove-key\n", "restore-backup\n"}:
            if command == "remove-key\n":
                snmpv3_key.unlink()
            elif command == "restore-backup\n":
                assert site is not None
                write_key(snmpv3_key)
                database = restore_copy(database, LiveVolume(load_site(site)), clock())
            async with running(listener, origin):
                print("ready", flush=True)
                command = await asyncio.to_thread(sys.stdin.readline)
        if command:
            raise ValueError("Unknown browser harness command")


def group_exists(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def end_grace() -> None:
    time.sleep(5)


def run_suite(
    command: list[str], env: dict[str, str], limit: float, *,
    clock: Callable[[], float] = time.monotonic, grace: Callable[[], None] = end_grace,
) -> int:
    if sys.platform == "darwin":
        command = ["caffeinate", "-d", "-i", *command]
    received: list[int] = []
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda number, _frame: received.append(number))
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if received:
        print(f"Browser suite stopped by signal {received[0]}", flush=True)
        return 128 + received[0]
    process = subprocess.Popen(command, cwd="web", env=env, start_new_session=True)
    end = clock() + limit
    observe = os.WEXITED | os.WNOWAIT | os.WNOHANG
    exited = None
    while not received and not (exited := os.waitid(os.P_PID, process.pid, observe)) and clock() < end:
        time.sleep(0.1)
    stopped_by = received[0] if received else None
    if not exited:
        with suppress(PermissionError):
            os.killpg(process.pid, signal.SIGTERM)
        grace()
    with suppress(PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    confirm = time.monotonic() + 5
    while (left := process.poll() is None or group_exists(process.pid)) and time.monotonic() < confirm:
        time.sleep(0.05)
    note = "; some of its processes may still be running" if left else ""
    if stopped_by:
        print(f"Browser suite stopped by signal {stopped_by}{note}", flush=True)
        return 128 + stopped_by
    if exited:
        if left:
            print(f"Browser suite exited{note}", flush=True)
        return process.returncode or int(left)
    print(f"Browser suite timed out after {limit:g} seconds{note}", flush=True)
    return 124


def run(
    run_dir: Path, extra: list[str], *, limit: float | None = None,
    clock: Callable[[], float] = time.monotonic, grace: Callable[[], None] = end_grace,
) -> int:
    # The Playwright fixture overrides the config URL with its own bound origin.
    env = dict(
        os.environ, PORTSNPLUGS_BROWSER_URL="http://127.0.0.1",
        PORTSNPLUGS_BROWSER_RUN=str(run_dir.resolve()), PORTSNPLUGS_BROWSER_PYTHON=sys.executable,
    )
    command = ["npm", "run", "test:e2e", "--", *extra]
    return run_suite(command, env, limit or (120 if extra else 600), clock=clock, grace=grace)


if __name__ == "__main__":
    if sys.argv[1] == "--serve":
        asyncio.run(serve_case(
            Path(sys.argv[2]), sys.argv[3], "--web-export" in sys.argv[4:], "--manual-bmc" in sys.argv[4:],
            "--mixed-audit" in sys.argv[4:],
        ))
    else:
        raise SystemExit(run(Path(sys.argv[1]), sys.argv[2:]))
