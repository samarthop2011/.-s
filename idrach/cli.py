from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from aiohttp import web
from rich.console import Console
from rich.table import Table

from .config import Config
from .dashboard import build_app
from .db import Store
from .export import write_feed
from .fetch import Fetcher
from .models import Status
from .net import expand_targets
from .scheduler import Runner
from .sources import build
from .verify import verify

console = Console()


async def _context(cfg: Config):
    store = Store(cfg.db_path)
    await store.open()
    fetcher = Fetcher(cfg)
    await fetcher.open()
    return store, fetcher


async def cmd_run(cfg: Config, args) -> int:
    store, fetcher = await _context(cfg)
    try:
        await Runner(cfg, store, fetcher, set(args.only) if args.only else None).run()
    finally:
        await fetcher.close()
        await store.close()
    return 0


async def cmd_harvest(cfg: Config, args) -> int:
    store, fetcher = await _context(cfg)
    total = 0
    try:
        for source in build(cfg, set(args.only) if args.only else None):
            got = 0
            batch = []
            try:
                async for cand in source.harvest(fetcher):
                    batch.append(cand)
                    got += 1
                    if len(batch) >= 50:
                        total += await store.upsert(batch)
                        batch = []
                if batch:
                    total += await store.upsert(batch)
                console.print(f"[green]{source.name}[/green]: {got}")
            except Exception as exc:  # noqa: BLE001
                console.print(f"[red]{source.name}[/red]: {exc!r}")
    finally:
        await fetcher.close()
        await store.close()
    console.print(f"stored {total} candidates")
    return 0


async def cmd_verify(cfg: Config, args) -> int:
    store, fetcher = await _context(cfg)
    sem = asyncio.Semaphore(cfg.verify_concurrency)
    try:
        pending = await store.pick_pending(args.limit, 0, 0)
        if not pending:
            console.print("nothing pending")
            return 0
        await asyncio.gather(*(verify(store, fetcher, cfg, h, sem) for h in pending))
        await write_feed(store, cfg)
    finally:
        await fetcher.close()
        await store.close()
    return 0


async def cmd_add(cfg: Config, args) -> int:
    raw: list[str] = []
    if args.file:
        raw += Path(args.file).read_text().split()
    if not sys.stdin.isatty():
        raw += sys.stdin.read().split()
    raw += args.targets
    store = Store(cfg.db_path)
    await store.open()
    try:
        cands = expand_targets(raw)
        n = await store.upsert(cands)
        console.print(f"queued {n} targets")
        if args.verify and cands:
            fetcher = Fetcher(cfg)
            await fetcher.open()
            sem = asyncio.Semaphore(cfg.verify_concurrency)
            pending = await store.pick_pending(len(cands), 0, 0)
            await asyncio.gather(*(verify(store, fetcher, cfg, h, sem) for h in pending))
            await fetcher.close()
            await write_feed(store, cfg)
    finally:
        await store.close()
    return 0


async def cmd_export(cfg: Config, args) -> int:
    store = Store(cfg.db_path)
    await store.open()
    try:
        counts = await write_feed(store, cfg)
        console.print(f"wrote feed: {counts}")
    finally:
        await store.close()
    return 0


async def cmd_stats(cfg: Config, args) -> int:
    store = Store(cfg.db_path)
    await store.open()
    try:
        data = await store.stats()
        table = Table(title="status")
        table.add_column("status")
        table.add_column("count", justify="right")
        for status in Status:
            table.add_row(status.value, str(data.get(status.value, 0)))
        console.print(table)
        src = Table(title="sources")
        for col in ("source", "last_ok", "errors", "yields"):
            src.add_column(col)
        for row in data.get("sources", []):
            src.add_row(row["source"], str(row["last_ok"]), str(row["errors"]), str(row["yields"]))
        console.print(src)
    finally:
        await store.close()
    return 0


async def cmd_serve(cfg: Config, args) -> int:
    store = Store(cfg.db_path)
    await store.open()
    host, _, port = cfg.dashboard.partition(":")
    runner = web.AppRunner(build_app(store))
    await runner.setup()
    site = web.TCPSite(runner, host, int(port or 8787))
    await site.start()
    console.print(f"dashboard on http://{host}:{port}")
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
        await store.close()
    return 0


async def cmd_doctor(cfg: Config, args) -> int:
    ok = True
    console.print(f"data dir: {cfg.data_dir} writable={cfg.data_dir.is_dir()}")
    store = Store(cfg.db_path)
    try:
        await store.open()
        console.print("sqlite: ok")
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]sqlite: {exc}[/red]")
        ok = False
    finally:
        await store.close()
    if cfg.tor:
        fetcher = Fetcher(cfg)
        await fetcher.open()
        try:
            reply = await fetcher.get("https://check.torproject.org/api/ip", via="tor", tries=2)
            console.print(f"tor exit: {reply.text[:120] if reply.ok else reply.error}")
            ok = ok and reply.ok
        finally:
            await fetcher.close()
    console.print("[green]ok[/green]" if ok else "[red]problems above[/red]")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="idrach", description="iDRAC CVE-2018-1207 hunter")
    parser.add_argument("--root", default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="harvest + verify continuously")
    p.add_argument("--only", nargs="*")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("harvest", help="one-shot source sweep")
    p.add_argument("--only", nargs="*")
    p.set_defaults(func=cmd_harvest)

    p = sub.add_parser("verify", help="verify pending hosts")
    p.add_argument("--limit", type=int, default=500)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("add", help="add targets manually / from file / stdin")
    p.add_argument("targets", nargs="*")
    p.add_argument("--file")
    p.add_argument("--verify", action="store_true")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("export", help="regenerate feed files")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("stats", help="show counters")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("serve", help="local dashboard")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("doctor", help="self-check tor/sqlite/permissions")
    p.set_defaults(func=cmd_doctor)

    args = parser.parse_args(argv)
    cfg = Config()
    if args.root:
        cfg.root = Path(args.root).resolve()
    try:
        return asyncio.run(args.func(cfg, args))
    except KeyboardInterrupt:
        return 130
