from __future__ import annotations

import asyncio
import random
import signal

from rich.console import Console

from .config import Config
from .db import Store
from .export import write_feed
from .fetch import Fetcher
from .sources import build
from .verify import verify

console = Console()


class Runner:
    def __init__(self, cfg: Config, store: Store, fetcher: Fetcher, only: set[str] | None = None) -> None:
        self.cfg = cfg
        self.store = store
        self.fetcher = fetcher
        self.sources = build(cfg, only)
        self.stop = asyncio.Event()
        self.sem = asyncio.Semaphore(cfg.verify_concurrency)
        self.source_sem = asyncio.Semaphore(cfg.source_concurrency)
        self.harvested = 0
        self.verified = 0
        self.confirmed = 0

    def shutdown(self, *_: object) -> None:
        self.stop.set()

    async def _source_loop(self, source) -> None:
        delay = source.interval
        while not self.stop.is_set():
            async with self.source_sem:
                got = 0
                batch = []
                try:
                    async for cand in source.harvest(self.fetcher):
                        batch.append(cand)
                        got += 1
                        if len(batch) >= 50:
                            self.harvested += await self.store.upsert(batch)
                            batch = []
                        if self.stop.is_set():
                            break
                    if batch:
                        self.harvested += await self.store.upsert(batch)
                    await self.store.record_run(source.name, True, got)
                    delay = source.interval
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    await self.store.record_run(source.name, False, got, repr(exc)[:300])
                    delay = min(delay * 2, source.interval * 8)
            console.print(f"[dim]{source.name}: +{got} (next in {delay:.0f}s)[/dim]")
            try:
                await asyncio.wait_for(self.stop.wait(), delay * (1 + random.random() * self.cfg.jitter))
            except asyncio.TimeoutError:
                pass

    async def _verify_loop(self) -> None:
        while not self.stop.is_set():
            pending = await self.store.pick_pending(
                self.cfg.verify_batch, self.cfg.ttl_hours, self.cfg.confirm_ttl_hours
            )
            if not pending:
                try:
                    await asyncio.wait_for(self.stop.wait(), 5)
                except asyncio.TimeoutError:
                    pass
                continue
            tasks = [asyncio.create_task(verify(self.store, self.fetcher, self.cfg, host, self.sem))
                     for host in pending]
            for done in asyncio.as_completed(tasks):
                await done
                self.verified += 1
            await asyncio.sleep(1)

    async def _feed_loop(self) -> None:
        while not self.stop.is_set():
            counts = await write_feed(self.store, self.cfg)
            stats = await self.store.stats()
            self.confirmed = int(stats.get("confirmed", 0))
            console.print(
                f"[cyan]feed[/cyan] confirmed={counts['confirmed']} likely={counts['likely']} "
                f"harvested={self.harvested} verified={self.verified}"
            )
            try:
                await asyncio.wait_for(self.stop.wait(), self.cfg.feed_interval)
            except asyncio.TimeoutError:
                pass

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.shutdown)
            except NotImplementedError:
                pass
        console.print(f"[bold green]running[/bold green] {len(self.sources)} sources")
        tasks = [asyncio.create_task(self._source_loop(s)) for s in self.sources]
        tasks += [asyncio.create_task(self._verify_loop()), asyncio.create_task(self._feed_loop())]
        await self.stop.wait()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await write_feed(self.store, self.cfg)
        console.print("[bold]stopped[/bold]")
