"""Qualify the fixed client against a pinned synthetic peer on loopback."""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from hub.readers import ipmi
from hub.tests.sim.ipmi_trace import assert_read_exchange


async def qualify(binary: Path) -> None:
    peer = await asyncio.create_subprocess_exec(str(binary), stdout=asyncio.subprocess.PIPE)
    assert peer.stdout is not None
    events: list[dict[str, Any]] = []
    try:
        async with asyncio.timeout(30):
            ready = json.loads(await peer.stdout.readline())
            assert ready["event"] == "ready"
            identity = "ipmi:0102030405060708090a0b0c0d0e0f10"
            pair = ipmi.IpmiCredential(username="fixture-reader", password="synthetic-ipmi-17")
            try:
                async with asyncio.timeout(5) as budget:
                    deadline = budget.when()
                    assert deadline is not None
                    found = await ipmi.read("127.0.0.1", ready["port"], pair, identity, deadline=deadline)
            finally:
                # Close causes the last decoded command event. On failure, stop the peer
                # before collecting the partial trace so a missing event cannot hide it.
                if sys.exc_info()[0] is not None:
                    peer.terminate()
                async for line in peer.stdout:
                    event = json.loads(line)
                    events.append(event)
                    if event.get("command") == 0x3C:
                        break
            assert found.identities == (identity,)
            assert found.provenance == "IPMI 2.0"
            assert found.sample is not None and found.sample.kind == "bmc"
            assert found.sample.power == "off" and found.sample.health == "ok"
            assert_read_exchange(events)
    finally:
        if peer.returncode is None:
            peer.kill()
        await peer.wait()
        for event in events:
            print(json.dumps(event, sort_keys=True), flush=True)


if __name__ == "__main__":
    asyncio.run(qualify(Path(sys.argv[1])))
    print("Suite 17/User qualification passed (1 chassis read)")
