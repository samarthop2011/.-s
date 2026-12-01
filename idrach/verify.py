from __future__ import annotations

import asyncio
import json

from .classify import decide, extract, favicon_hash
from .config import Config
from .db import Store
from .fetch import Fetcher
from .models import Host, Status
from .net import tcp_open


def _base(scheme: str, ip: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{ip}"
    return f"{scheme}://{ip}:{port}"


async def _enrich(ip: str, fetcher: Fetcher) -> tuple[bool, bool]:
    """Free Shodan InternetDB: CPE + known CVE list, no key."""
    reply = await fetcher.get(f"https://internetdb.shodan.io/{ip}", tries=1)
    if not reply.ok or not reply.text:
        return False, False
    try:
        data = json.loads(reply.text)
    except json.JSONDecodeError:
        return False, False
    cpe = any("idrac" in str(c).lower() or "dell" in str(c).lower() for c in data.get("cpes", []))
    vuln = any("2018-1207" in str(v) for v in data.get("vulns", []))
    return cpe, vuln


async def verify(store: Store, fetcher: Fetcher, cfg: Config, host: Host,
                 sem: asyncio.Semaphore) -> None:
    async with sem:
        await store.touch_verified(host.ip, host.port, host.scheme)

        open_ports = [p for p in cfg.probe_ports if await tcp_open(host.ip, p, cfg.tcp_timeout, sem)]
        if not open_ports:
            await store.judge(host.ip, host.port, host.scheme, Status.DEAD.value, 0, "no port open")
            return
        await store.judge(host.ip, host.port, host.scheme, Status.PORT_OPEN.value, 5,
                          f"open: {','.join(map(str, open_ports))}")

        cpe, idb_vuln = await _enrich(host.ip, fetcher)

        best: tuple[int, Status, int, str, dict] | None = None
        for port in open_ports:
            for scheme in ("https", "http"):
                base = _base(scheme, host.ip, port)
                root = await fetcher.get(base + "/", ssl=False, tries=1)
                if not root.status:
                    continue
                login = await fetcher.get(base + "/cgi-bin/login", ssl=False, tries=1)
                body = (root.text or "") + "\n" + (login.text or "")
                tls_names: list[str] = []
                if scheme == "https":
                    tls_names = [base]
                sig = extract(body, {**root.headers, **login.headers}, tls_names)

                fav = None
                if sig.markers:
                    icon = await fetcher.get(base + "/favicon.ico", ssl=False, tries=1, max_bytes=32768)
                    if icon.ok and icon.body:
                        fav = favicon_hash(icon.body)

                status, score, reason = decide(sig, cpe=cpe, internetdb_vuln=idb_vuln)
                if idb_vuln and status is Status.LIKELY:
                    score = max(score, 80)
                    reason += " + InternetDB CVE hit"

                fields = {
                    "model": sig.model, "firmware": sig.firmware, "score": score,
                    "server": sig.server, "title": sig.title, "favicon": fav,
                    "evidence": reason,
                }
                if best is None or score > best[0]:
                    best = (score, status, score, reason, fields)

                if status is Status.CONFIRMED:
                    break
            if best and best[1] is Status.CONFIRMED:
                break

        if best is None:
            await store.judge(host.ip, host.port, host.scheme, Status.NEGATIVE.value, 0, "no HTTP response")
            return

        _, status, score, reason, fields = best
        await store.judge(host.ip, host.port, host.scheme, status.value, score, reason, **fields)
