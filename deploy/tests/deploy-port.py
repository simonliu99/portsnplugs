"""Host port 8443 checks for the deploy case.

check [--wait <seconds>]: exit 0 when 8443 is free on every host address, else 1.
control: hold [::]:8443 in this process and require port_free() to report the port in use.
"""

import socket
import sys
import time

PORT = 8443


def has_ipv6() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


def port_free(port: int = PORT) -> bool:
    targets = [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET, "127.0.0.1")]
    if has_ipv6():
        targets += [(socket.AF_INET6, "::"), (socket.AF_INET6, "::1")]
    for family, host in targets:
        with socket.socket(family, socket.SOCK_STREAM) as candidate:
            # Without SO_REUSEADDR a wildcard bind reports a recently closed connection's port as in use.
            candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                candidate.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                candidate.bind((host, port))
            except OSError:
                return False
    return True


def control() -> int:
    family, host = (socket.AF_INET6, "::") if has_ipv6() else (socket.AF_INET, "127.0.0.1")
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        if family == socket.AF_INET6:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, PORT))
        listener.listen()
        try:
            socket.create_connection(("::1" if family == socket.AF_INET6 else host, PORT), timeout=10).close()
        except OSError:
            print("deploy: occupied-port control is not listening")
            return 1
        if port_free():
            print("deploy: occupied-port control was not refused")
            return 1
    print("occupied-port control: refused")
    return 0


def check(wait: float) -> int:
    deadline = time.monotonic() + wait
    while not port_free():
        if time.monotonic() >= deadline:
            print("deploy: host port 8443 is in use")
            return 1
        time.sleep(0.5)
    print("port 8443: free")
    return 0


def main() -> int:
    match sys.argv[1:]:
        case ["control"]:
            return control()
        case ["check"]:
            return check(0)
        case ["check", "--wait", seconds]:
            return check(float(seconds))
    raise SystemExit("usage: deploy-port.py check [--wait <seconds>] | control")


if __name__ == "__main__":
    raise SystemExit(main())
