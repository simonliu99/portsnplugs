"""Host port 8443 checks for the deploy case.

check [--wait <seconds>]: exit 0 when 8443 is free on every host address, else 1.
control: hold [::]:8443 in this process, require port_free() to report the port in use, and require a
    child's hold of the held port to be refused in one line.
hold: hold [::]:8443 and release it; exit 1 with one line when another process holds it.
"""

import errno
import socket
import subprocess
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
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                return False
    return True


IN_USE = f"deploy: host port {PORT} is in use"


def listen() -> tuple[socket.socket, int, str] | None:
    family, host = (socket.AF_INET6, "::") if has_ipv6() else (socket.AF_INET, "127.0.0.1")
    listener = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, PORT))
        listener.listen()
    except OSError:
        listener.close()
        print(IN_USE)
        return None
    return listener, family, host


def hold() -> int:
    held = listen()
    if held is None:
        return 1
    held[0].close()
    return 0


def control() -> int:
    held = listen()
    if held is None:
        return 1
    listener, family, host = held
    with listener:
        try:
            socket.create_connection(("::1" if family == socket.AF_INET6 else host, PORT), timeout=10).close()
        except OSError:
            print("deploy: occupied-port control is not listening")
            return 1
        if port_free():
            print("deploy: occupied-port control was not refused")
            return 1
        child = subprocess.run([sys.executable, __file__, "hold"], capture_output=True, text=True, timeout=30,
                               check=False)
        if (child.returncode, child.stdout, child.stderr) != (1, IN_USE + "\n", ""):
            print(f"deploy: a held port's refusal was not one line: exit {child.returncode}, "
                  f"stdout {child.stdout!r}, stderr {child.stderr!r}")
            return 1
    print("occupied-port control: refused, held port refused in one line")
    return 0


def check(wait: float) -> int:
    deadline = time.monotonic() + wait
    while not port_free():
        if time.monotonic() >= deadline:
            print(f"{IN_USE}. The cause may be a test container left by a forced stop, a real deployment or "
                  "another program. To list the running containers on this host: docker container ls")
            return 1
        time.sleep(0.5)
    print("port 8443: free")
    return 0


def main() -> int:
    match sys.argv[1:]:
        case ["control"]:
            return control()
        case ["hold"]:
            return hold()
        case ["check"]:
            return check(0)
        case ["check", "--wait", seconds]:
            return check(float(seconds))
    raise SystemExit("usage: deploy-port.py check [--wait <seconds>] | control | hold")


if __name__ == "__main__":
    raise SystemExit(main())
