"""Test-only byte relay from published loopback to the staff Unix socket."""

import asyncio
import sys
from contextlib import suppress

socket_path, = sys.argv[1:]


async def copy(reader, writer) -> None:
    while chunk := await reader.read(64 * 1024):
        writer.write(chunk)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def bridge(browser_reader, browser_writer) -> None:
    staff_writer = None
    try:
        staff_reader, staff_writer = await asyncio.open_unix_connection(socket_path)
        async with asyncio.TaskGroup() as group:
            group.create_task(copy(browser_reader, staff_writer))
            group.create_task(copy(staff_reader, browser_writer))
    except* (ConnectionError, FileNotFoundError):
        # The browser can close a keep-alive connection during staff restart.
        pass
    finally:
        for writer in (browser_writer, staff_writer):
            if writer is not None:
                writer.close()
                with suppress(ConnectionError):
                    await writer.wait_closed()


async def main() -> None:
    async with await asyncio.start_server(bridge, "0.0.0.0", 8000) as server:
        await server.serve_forever()


asyncio.run(main())
