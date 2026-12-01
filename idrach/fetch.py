from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field

import aiohttp
from aiohttp_socks import ProxyConnector

from .config import USER_AGENTS, Config
from .tor import TorControl


@dataclass(slots=True)
class Reply:
    ok: bool = False
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    text: str = ""
    url: str = ""
    error: str = ""
    elapsed: float = 0.0


def _decode(raw: bytes, charset: str | None) -> str:
    for enc in (charset, "utf-8", "latin-1"):
        if not enc:
            continue
        try:
            return raw.decode(enc, errors="replace")
        except (LookupError, UnicodeDecodeError):
            continue
    return ""


class Fetcher:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.direct: aiohttp.ClientSession | None = None
        self.tor: aiohttp.ClientSession | None = None
        self.control = TorControl(cfg.tor_control, cfg.tor_password)
        self.sem = asyncio.Semaphore(cfg.http_concurrency)
        self.tor_sem = asyncio.Semaphore(cfg.tor_concurrency)
        self._idx = 0
        self._count = 0
        self._lock = asyncio.Lock()

    async def open(self) -> None:
        timeout = aiohttp.ClientTimeout(total=self.cfg.http_timeout, sock_connect=self.cfg.http_timeout)
        self.direct = aiohttp.ClientSession(timeout=timeout, trust_env=True)
        if self.cfg.tor:
            await self._new_tor()

    async def close(self) -> None:
        for sess in (self.direct, self.tor):
            if sess:
                await sess.close()
        self.direct = self.tor = None

    async def _new_tor(self) -> None:
        if self.tor:
            await self.tor.close()
        socks = self.cfg.tor_socks[self._idx % len(self.cfg.tor_socks)].strip()
        self._idx += 1
        connector = ProxyConnector.from_url(f"socks5://{socks}", rdns=True)
        timeout = aiohttp.ClientTimeout(total=self.cfg.http_timeout, sock_connect=self.cfg.http_timeout)
        self.tor = aiohttp.ClientSession(connector=connector, timeout=timeout)

    async def rotate(self) -> None:
        async with self._lock:
            await self.control.newnym()
            await asyncio.sleep(self.cfg.newnym_pause)
            await self._new_tor()

    async def get(self, url: str, *, via: str = "direct", ssl: bool | None = None,
                  allow_redirects: bool = True, tries: int | None = None,
                  max_bytes: int | None = None, headers: dict | None = None,
                  method: str = "GET", data: bytes | None = None) -> Reply:
        sess = self.tor if via == "tor" else self.direct
        if sess is None:
            raise RuntimeError("fetcher not opened")
        sem = self.tor_sem if via == "tor" else self.sem
        tries = tries or self.cfg.retries
        err = ""
        for attempt in range(1, tries + 1):
            async with sem:
                self._count += 1
                hdrs = {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "en-US,en;q=0.8"}
                hdrs.update(headers or {})
                started = time.perf_counter()
                try:
                    async with sess.request(
                        method, url, ssl=ssl, allow_redirects=allow_redirects,
                        headers=hdrs, data=data, max_redirects=5,
                    ) as resp:
                        raw = await resp.content.read(max_bytes or self.cfg.max_body)
                        return Reply(
                            ok=200 <= resp.status < 400, status=resp.status,
                            headers={k.lower(): v for k, v in resp.headers.items()},
                            body=raw, text=_decode(raw, resp.charset),
                            url=str(resp.url), elapsed=time.perf_counter() - started,
                        )
                except (asyncio.TimeoutError, aiohttp.ClientError, OSError) as exc:
                    err = f"{type(exc).__name__}: {exc}"
            if attempt < tries:
                await asyncio.sleep(min(2 ** attempt, 20) * (0.6 + random.random() * 0.8))
                if via == "tor" and self.cfg.tor and self._count % self.cfg.rotate_every == 0:
                    await self.rotate()
        return Reply(error=err, url=url)
