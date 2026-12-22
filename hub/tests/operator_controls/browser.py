import asyncio
import json
import os
import socket
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from pathlib import Path

import uvicorn

from hub.app import create_app
from hub.models import stamp
from hub.serve import openssl_pair
from hub.tests.browser import BrowserServer
from hub.tests.operator_controls import journal
from hub.tests.operator_controls.custody import Custody
from hub.tests.operator_controls.harness import Harness
from hub.tests.operator_controls.peer import OUTLET, PORT, Peer, Timeline
from hub.tests.support import TestClock, provision, seeded


async def serve(directory: Path, static: Path) -> None:
    database, clock = seeded(directory), TestClock()
    editor, other = provision(database, "editor"), provision(database, "editor")
    peer = Peer(Timeline(), lambda: 0, lambda: stamp(clock()))
    custody = Custody(peer, frozenset((PORT, OUTLET)))
    tls = directory / "tls"
    tls.mkdir()
    openssl_pair(tls, "IP:127.0.0.1")
    copied = directory / "copy.db"

    @asynccontextmanager
    async def running(listener: socket.socket, origin: str, candidate: str | None) -> AsyncIterator[Harness]:
        app = create_app(
            database=database, fixture="dual", origin=origin, clock=clock, schedule=False, static=static,
            announce=lambda _line: None, machine_enabled=True,
        )
        harness = Harness(app, origin, custody, fresh=candidate is None, candidate=candidate)
        ready = asyncio.Event()
        server = BrowserServer(uvicorn.Config(
            app, log_level="warning", access_log=False, proxy_headers=False, timeout_keep_alive=0,
            timeout_graceful_shutdown=10, headers=[("Connection", "close")],
            ssl_certfile=str(tls / "cert.pem"), ssl_keyfile=str(tls / "key.pem"),
        ), ready)
        with listener.dup() as connection:
            serving = asyncio.create_task(server.serve(sockets=[connection]))
            started = asyncio.create_task(ready.wait())
            try:
                await asyncio.wait((serving, started), return_when=asyncio.FIRST_COMPLETED)
                if not server.started:
                    raise ValueError("Synthetic TLS fixture failed to start")
                yield harness
            finally:
                started.cancel()
                await asyncio.gather(started, return_exceptions=True)
                server.should_exit = True
                await serving

    async def commands(harness: Harness) -> bool:
        while line := await asyncio.to_thread(sys.stdin.readline):
            command = json.loads(line)
            match command["action"]:
                case "arm":
                    token = command["token"]
                    approval = await asyncio.to_thread(harness.attest, token, OUTLET, "off")
                    await asyncio.to_thread(harness.authorize_arm, token, approval)
                case "arm-port":
                    token = command["token"]
                    await asyncio.to_thread(harness.stop)
                    approval = await asyncio.to_thread(harness.attest, token, PORT, "disabled")
                    await asyncio.to_thread(harness.authorize_arm, token, approval)
                case "defer":
                    peer.auto_effect = False
                case "poll":
                    assert await asyncio.to_thread(harness.observations.poll, OUTLET)
                case "poll-port":
                    assert await asyncio.to_thread(harness.observations.poll, PORT)
                case "settle":
                    peer.settle(peer.handoffs[-1], apply=True)
                    await asyncio.to_thread(harness.attest, command["token"], OUTLET, "off")
                case "stop":
                    await asyncio.to_thread(harness.stop)
                case "snapshot":
                    await asyncio.to_thread(journal.snapshot, database, copied)
                case "rollback":
                    return True
                case "recover":
                    peer.settle(peer.handoffs[-1], apply=True)
                    await asyncio.to_thread(harness.recover, custody.commissioned)
                case _:
                    raise ValueError("Unknown synthetic fixture command")
            print(json.dumps({"handoffs": len(peer.handoffs), "effects": len(peer.effects)}), flush=True)
        return False

    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
        async with running(listener, origin, None) as harness:
            password = await asyncio.to_thread(harness.enroll, editor.username)
            other_password = await asyncio.to_thread(harness.enroll, other.username)
            assert await asyncio.to_thread(harness.observations.poll, OUTLET)
            print(json.dumps({
                "origin": origin, "operator": {"username": editor.username, "password": password},
                "other": {"username": other.username, "password": other_password},
            }), flush=True)
            rollback = await commands(harness)
        if rollback:
            custody.retire(harness.owner)
            copied.replace(database)
            async with running(listener, origin, harness.context[0]) as replacement:
                password = await asyncio.to_thread(replacement.enroll, editor.username)
                print(json.dumps({
                    "password": password, "handoffs": len(peer.handoffs), "effects": len(peer.effects),
                }), flush=True)
                if await commands(replacement):
                    raise ValueError("Second synthetic rollback refused")


async def run(directory: Path, static: Path) -> int:
    runner = ["npm", "run", "test:e2e", "--", "--config=e2e/operator-controls/playwright.config.ts"]
    if sys.platform == "darwin":
        runner = ["caffeinate", "-d", "-i", *runner]
    env = dict(
        os.environ, PORTSNPLUGS_BROWSER_URL="https://127.0.0.1",
        PORTSNPLUGS_CONTROLS_STATIC=str(static), PORTSNPLUGS_CONTROLS_RUN=str(directory),
        PORTSNPLUGS_BROWSER_PYTHON=sys.executable,
    )
    process = await asyncio.create_subprocess_exec(*runner, cwd="web", env=env)
    try:
        async with asyncio.timeout(110):
            return await process.wait()
    finally:
        if process.returncode is None:
            process.terminate()
            await process.wait()


if __name__ == "__main__":
    if sys.argv[1] == "--serve":
        asyncio.run(serve(Path(sys.argv[2]), Path(sys.argv[3])))
    else:
        raise SystemExit(asyncio.run(run(Path(sys.argv[1]), Path(sys.argv[2]))))
