"""Wait for and verify decoded IPMI events from the packaged synthetic peer."""

import asyncio
import json
import sys
from pathlib import Path

from hub.tests.sim.ipmi_trace import assert_read_exchange


async def wait_for_close(compose: list[str]) -> None:
    logs = await asyncio.create_subprocess_exec(
        *compose, "logs", "--follow", "--no-color", "--no-log-prefix", "ipmi",
        stdout=asyncio.subprocess.PIPE,
    )
    assert logs.stdout is not None
    try:
        async with asyncio.timeout(20):
            count = 0
            async for line in logs.stdout:
                event = json.loads(line)
                if event.get("event") == "command" and event.get("command") == 0x3C:
                    count += 1
                    if count == 3:
                        return
        raise AssertionError("Missing IPMI Close Session events")
    finally:
        if logs.returncode is None:
            logs.terminate()
        await logs.wait()


def check(directory: Path) -> None:
    ipmi = [json.loads(line) for line in (directory / "ipmi-events.jsonl").read_text().splitlines()]
    dual = [json.loads(line) for line in (directory / "dual-ipmi-events.jsonl").read_text().splitlines()]
    assert len(dual) == 1 and dual[0]["event"] == "ready", "Auto sent UDP to the dual peer"
    exchanges: list[list[dict[str, object]]] = []
    for event in ipmi:
        if event["event"] == "ready":
            continue
        if event.get("direction") == "request" and event.get("kind") == "legacy":
            exchanges.append([])
        assert exchanges, "Missing IPMI capabilities event"
        exchanges[-1].append(event)
    assert len(exchanges) == 3, "Expected Discover, Enable and scheduler exchanges"
    for index, exchange in enumerate(exchanges):
        assert_read_exchange(exchange, chassis=index != 0)
    print("Records verified for 3 suite-17/User exchanges and zero UDP at the dual peer")


if __name__ == "__main__":
    if sys.argv[1] == "wait":
        asyncio.run(wait_for_close(sys.argv[2:]))
    elif sys.argv[1] == "check":
        check(Path(sys.argv[2]))
    else:
        raise SystemExit("Expected wait or check")
