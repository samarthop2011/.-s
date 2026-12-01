from __future__ import annotations

import asyncio
import itertools


class TorControl:
    """Raw control-port client: NEWNYM + reachability probe. No stem dependency."""

    def __init__(self, endpoints: list[str], password: str = "") -> None:
        self._cycle = itertools.cycle(endpoints)
        self.password = password

    async def _cmd(self, reader, writer, line: str) -> str:
        writer.write((line + "\r\n").encode())
        await writer.drain()
        return (await asyncio.wait_for(reader.readuntil(b"\r\n"), 10)).decode(errors="replace").strip()

    async def newnym(self) -> bool:
        endpoint = next(self._cycle)
        host, _, port = endpoint.partition(":")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, int(port or 9051)), 10
            )
        except (OSError, asyncio.TimeoutError, ValueError):
            return False
        try:
            auth = f'AUTHENTICATE "{self.password}"' if self.password else "AUTHENTICATE"
            if not (await self._cmd(reader, writer, auth)).startswith("250"):
                return False
            await self._cmd(reader, writer, "SIGNAL NEWNYM")
            await self._cmd(reader, writer, "QUIT")
            return True
        except (OSError, asyncio.TimeoutError):
            return False
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, RuntimeError):
                pass
