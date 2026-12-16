"""Assertions over decoded event records from the independent IPMI peer."""

from typing import Any


def assert_read_exchange(events: list[dict[str, Any]], *, chassis: bool = True) -> None:
    requests = [event for event in events if event.get("direction") == "request"]
    replies = [event for event in events if event.get("direction") == "response"]
    assert [event["kind"] for event in requests] == [0x10, 0x12, 0x14] + [0] * (3 if chassis else 2), "request envelopes"
    assert [event["kind"] for event in replies[:3]] == [0x11, 0x13, 0x15], "negotiation replies"
    offered, role, proof = requests[:3]
    accepted, challenge, verified = replies[:3]
    assert offered["maximum"] == accepted["maximum"] == 2, "Open Session User ceiling"
    assert offered["algorithms"] == accepted["algorithms"] == [3, 4, 1], "suite 17"
    assert role["role"] == 0x12, "RAKP1 User role"
    managed, console = accepted["managed"], accepted["console"]
    assert managed and managed == role["managed"] == proof["managed"], "managed session"
    assert console and console == offered["console"] == challenge["console"] == verified["console"], "console session"
    assert challenge["status"] == verified["status"] == 0, "peer authenticated RAKP"
    assert all(
        event["encrypted"] and event["authenticated"] and event["session"] == managed
        for event in requests[3:]
    ), "application envelope protection and session"
    commands = [event for event in events if event.get("event") == "command"]
    assert [(event["netfn"], event["command"], event["data_length"]) for event in commands] == (
        [(6, 0x38, 2), (6, 0x3B, 1)] + ([(0, 1, 0)] if chassis else []) + [(6, 0x3C, 4)]
    ), "decoded read-only commands"
    assert all(event["completion"] == 0 for event in commands), "command completion"
    assert commands[1]["requested"] == 2 and all(
        event["effective"] == 2 and event["session"] == managed for event in commands[1:]
    ), "effective User privilege"
    assert commands[-1]["closed"] == managed, "Close Session managed ID"
