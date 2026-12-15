"""Inspect a running one-off's Linux network namespace without sending traffic."""

import ctypes
import errno
import json
import os
import socket
import sys
from pathlib import Path

IFF_UP = 0x1
IFF_LOOPBACK = 0x8


class InterfaceAddress(ctypes.Structure):
    pass


InterfaceAddress._fields_ = [
    ("next", ctypes.POINTER(InterfaceAddress)),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("address", ctypes.POINTER(ctypes.c_ushort)),  # sockaddr begins with sa_family_t.
    ("netmask", ctypes.c_void_p),
    ("peer", ctypes.c_void_p),
    ("data", ctypes.c_void_p),
]


def interface_state():
    libc = ctypes.CDLL(None, use_errno=True)
    first = ctypes.POINTER(InterfaceAddress)()
    if libc.getifaddrs(ctypes.byref(first)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    loopback, active, addressed = set(), set(), set()
    try:
        node = first
        while node:
            entry = node.contents
            name = entry.name.decode("ascii")
            if entry.flags & IFF_LOOPBACK:
                loopback.add(name)
            else:
                if entry.flags & IFF_UP:
                    active.add(name)
                if entry.address and entry.address[0] in (socket.AF_INET, socket.AF_INET6):
                    addressed.add(name)
            node = entry.next
    finally:
        libc.freeifaddrs(first)
    assert loopback, "The namespace probe did not observe loopback"
    return loopback, active, addressed


def isolation_failures():
    loopback, active, addressed = interface_state()
    failures = {}
    if active:
        failures["interface-down"] = sorted(active)
    if addressed:
        failures["interface-addresses"] = sorted(addressed)

    ipv4 = {line.split()[0] for line in Path("/proc/net/route").read_text().splitlines()[1:]}
    ipv6 = {line.split()[-1] for line in Path("/proc/net/ipv6_route").read_text().splitlines()}
    for family, routes in (("IPv4", ipv4), ("IPv6", ipv6)):
        if routes - loopback:
            failures[f"{family}-routes"] = sorted(routes - loopback)

    # UDP connect selects a local route and destination. This probe never sends a datagram.
    for family, address, label in (
        (socket.AF_INET, "192.0.2.1", "IPv4"),
        (socket.AF_INET6, "2001:db8::1", "IPv6"),
    ):
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            result = probe.connect_ex((address, 9))
            if result != errno.ENETUNREACH:
                failures[f"{label}-UDP-connect"] = errno.errorcode.get(result, result)
    return failures


if __name__ == "__main__":
    mount, readonly = sys.argv[1:]
    assert (os.geteuid(), os.getegid()) == (10001, 10001), "Wrong effective maintenance UID/GID"
    assert bool(os.statvfs(mount).f_flag & os.ST_RDONLY) is (readonly == "True"), "Wrong maintenance bind mode"
    assert not list(Path("/data").iterdir()), "Maintenance help or preflight initialized the fresh data volume"
    print(json.dumps(isolation_failures()))
