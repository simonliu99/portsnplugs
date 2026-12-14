"""A synthetic NUT server for reader tests.

It imports nothing from `hub`: the Docker case mounts this file into a container and runs
`python nut.py --listen <address> --mode <mode>`. In-process tests start it on a thread with
its own event loop, so an application under `TestClient` can read it during a request.
"""

import argparse
import asyncio
import threading

DEFAULT_SERIAL = "SYNTH-UPS-0001"
OTHER_SERIAL = "SYNTH-UPS-9999"
VARIABLES = {
    "battery.charge": "96",
    "battery.runtime": "1800",
    "device.mfr": "Synthetic Power",
    "ups.load": "23",
    "ups.status": "OL CHRG",
}
MODES = (
    "ok", "wrong-identity", "no-serial", "unterminated", "no-end", "non-utf8", "long-line", "many-lines",
    "large", "stall", "close",
)
ERRORS = (
    "ACCESS-DENIED", "USERNAME-REQUIRED", "PASSWORD-REQUIRED", "UNKNOWN-UPS", "VAR-NOT-SUPPORTED",
    "DATA-STALE", "DRIVER-NOT-CONNECTED",
)


def escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


class NutSimulator:
    def __init__(self, *, ups: str = "ups", mode: str = "ok", serial: str = DEFAULT_SERIAL) -> None:
        self.ups = ups
        self.mode = mode
        self.serial = serial
        self.variables = dict(VARIABLES)
        self.lines: list[str] = []
        # Each finished connection's lines, in order, appended when the connection closes.
        self.transcripts: list[list[str]] = []
        self._finished = threading.Condition()
        self.peers: list[tuple[str, int]] = []
        self.connections = 0
        # In stall mode, the connection numbers to hold (None holds every connection).
        self.hold: set[int] | None = None
        self.received = threading.Event()
        self.port = 0
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._release: asyncio.Event | None = None
        self._server: asyncio.Server | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._thread: threading.Thread | None = None

    def verbs(self) -> set[str]:
        with self._lock:
            return {line.split(" ", 1)[0] for line in self.lines}

    def finished(self, count: int, timeout: float = 10) -> list[list[str]]:
        """The first `count` finished connections' lines, waiting up to `timeout` for them."""
        with self._finished:
            if not self._finished.wait_for(lambda: len(self.transcripts) >= count, timeout):
                raise TimeoutError(f"{len(self.transcripts)} of {count} NUT connections finished")
            return [list(lines) for lines in self.transcripts[:count]]

    def peer_count(self) -> int:
        with self._lock:
            return len(self.peers)

    def held(self, number: int) -> bool:
        return self.mode == "stall" and (self.hold is None or number in self.hold)

    def reply(self, ups: str) -> bytes:
        mode = self.mode
        if ups != self.ups:
            return b"ERR UNKNOWN-UPS\n"
        if mode.startswith("error:"):
            return f"ERR {mode[6:]}\n".encode()
        variables = dict(self.variables)
        if mode == "wrong-identity":
            variables["ups.serial"] = OTHER_SERIAL
        elif mode != "no-serial":
            variables["ups.serial"] = self.serial
        lines = [f"BEGIN LIST VAR {ups}".encode()]
        lines.extend(f'VAR {ups} {name} "{escape(value)}"'.encode() for name, value in sorted(variables.items()))
        if mode == "unterminated":
            lines.append(f'VAR {ups} ups.test.result "unterminated'.encode())
        elif mode == "non-utf8":
            lines.append(f'VAR {ups} device.model "'.encode() + b"\xff\xfe" + b'"')
        elif mode == "long-line":
            lines.append(f'VAR {ups} device.model "{"x" * 2000}"'.encode())
        elif mode == "many-lines":
            lines.extend(f'VAR {ups} synthetic.v{index} "1"'.encode() for index in range(2100))
        elif mode == "large":
            lines.extend(f'VAR {ups} synthetic.v{index} "{"y" * 960}"'.encode() for index in range(300))
        if mode == "no-end":
            lines.append(b"OK Goodbye")
        else:
            lines.append(f"END LIST VAR {ups}".encode())
        return b"\n".join(lines) + b"\n"

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with self._lock:
            self.connections += 1
            number = self.connections
            self.peers.append(writer.get_extra_info("peername")[:2])
        self._writers.add(writer)
        transcript: list[str] = []
        try:
            while raw := await reader.readline():
                line = raw.decode("utf-8", "replace").rstrip("\n")
                transcript.append(line)
                with self._lock:
                    self.lines.append(line)
                if self.mode == "close":
                    break
                if line == "LOGOUT":
                    writer.write(b"OK Goodbye\n")
                    await writer.drain()
                    break
                if line.startswith("LIST VAR "):
                    if self.held(number):
                        self.received.set()
                        assert self._release is not None
                        await self._release.wait()
                    writer.write(self.reply(line[len("LIST VAR "):]))
                else:
                    writer.write(b"ERR UNKNOWN-COMMAND\n")
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            self._writers.discard(writer)
            writer.close()
            with self._finished:
                self.transcripts.append(transcript)
                self._finished.notify_all()

    async def serve(self, host: str, port: int) -> asyncio.Server:
        self._release = asyncio.Event()
        self._server = await asyncio.start_server(self.handle, host, port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self._server

    def release(self) -> None:
        loop, release = self._loop, self._release
        assert loop is not None and release is not None
        loop.call_soon_threadsafe(release.set)

    def start(self, host: str = "127.0.0.1", port: int = 0) -> "NutSimulator":
        ready = threading.Event()
        failure: list[BaseException] = []

        def run() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop
            try:
                loop.run_until_complete(self.serve(host, port))
            except BaseException as exc:
                failure.append(exc)
                ready.set()
                loop.close()
                return
            ready.set()
            loop.run_forever()
            loop.run_until_complete(self._shutdown())
            loop.close()

        self._thread = threading.Thread(target=run, name=f"nut-simulator-{id(self)}", daemon=True)
        self._thread.start()
        if not ready.wait(10) or failure:
            raise RuntimeError("NUT simulator did not start")
        return self

    async def _shutdown(self) -> None:
        assert self._server is not None and self._release is not None
        self._release.set()
        self._server.close()
        for writer in list(self._writers):
            writer.transport.abort()
        await asyncio.sleep(0)
        await self._server.wait_closed()

    def close(self) -> None:
        if self._loop is not None and self._thread is not None and self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(10)

    @property
    def serving(self) -> bool:
        return self._thread is not None and self._thread.is_alive()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=3493)
    parser.add_argument("--mode", choices=MODES, default="ok")
    parser.add_argument("--ups", default="ups")
    parser.add_argument("--serial", default=DEFAULT_SERIAL)
    args = parser.parse_args()
    simulator = NutSimulator(ups=args.ups, mode=args.mode, serial=args.serial)

    async def serve() -> None:
        server = await simulator.serve(args.listen, args.port)
        print(f"NUT simulator listening on {args.listen}:{simulator.port}", flush=True)
        async with server:
            await server.serve_forever()

    asyncio.run(serve())


if __name__ == "__main__":
    main()
