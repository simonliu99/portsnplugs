"""Read the packaged SNMPv3 agents with the staged image's client.

Usage: python usm-driver.py sequence | fresh
"""

import asyncio
import json
import socket
import sys
from functools import partial

from hub.readers import ber, switch, usm
from hub.readers.device import Found, ReaderFailure, Target
from hub.readers.sentry import SentryOptions

ENGINE = bytes.fromhex("800000000473796e74683033")
AUTHENTICATION, PRIVACY = b"synth-v3-auth-phrase", b"synth-v3-priv-phrase"
SNMP_ENGINE_BOOTS = (1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0)
IDENTITY = "02:15:00:00:00:01"


def user(authentication: bytes = AUTHENTICATION, privacy: bytes = PRIVACY) -> usm.User:
    return usm.User(
        ENGINE, b"synth-v3-reader", usm.localize(authentication, ENGINE), usm.localize(privacy, ENGINE)[:16],
    )


def target(boots: int, community: str | None = None) -> Target:
    host = socket.gethostbyname(f"switch-v3-boots-{boots}")
    return Target(host, 1161, SentryOptions(), community)


async def read(boots: int, who: usm.User) -> Found:
    return await switch.read(target(boots), IDENTITY, partial(usm.connect, user=who))


async def failure(boots: int, who: usm.User) -> str:
    try:
        await read(boots, who)
    except ReaderFailure as error:
        return error.code
    raise AssertionError(f"The read of the agent with boot count {boots} succeeded")


async def reported_boots(boots: int) -> int:
    async with usm.connect(target(boots), user()) as client:
        row, = await client.get((SNMP_ENGINE_BOOTS,))
    return ber.signed_integer(row.value)


async def sequence() -> None:
    assert usm.ENGINES == {}
    assert await reported_boots(7) == usm.ENGINES[ENGINE].boots == 7
    clear = await switch.read(target(7, "SYNTH-RO-COMMUNITY-42"), IDENTITY)
    assert await read(7, user()) == clear and len(clear.ports) == 2, clear
    wrong = [
        await failure(7, user(authentication=b"wrong-auth-phrase")),
        await failure(7, user(privacy=b"wrong-priv-phrase")),
    ]
    assert wrong == ["timeout", "timeout"], wrong
    assert await read(8, user()) == clear and usm.ENGINES[ENGINE].boots == 8
    lower = await failure(3, user())
    assert lower == "engine_time" and usm.ENGINES[ENGINE].boots == 8, lower
    print(json.dumps({"ports": len(clear.ports), "wrong_passphrases": wrong, "higher_boots": "read", "lower_boots": lower}))


async def fresh() -> None:
    assert usm.ENGINES == {}
    found = await read(3, user())
    assert len(found.ports) == 2 and usm.ENGINES[ENGINE].boots == 3
    print(json.dumps({"new_process_boots": 3, "ports": len(found.ports)}))


if __name__ == "__main__":
    asyncio.run({"sequence": sequence, "fresh": fresh}[sys.argv[1]]())
