from __future__ import annotations

import asyncio
import ipaddress

from .models import Candidate


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_private(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


async def tcp_open(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return False
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, RuntimeError):
            pass
        return True


def expand_targets(raw: list[str]) -> list[Candidate]:
    """Accept 1.2.3.4, 1.2.3.4:8443, https://1.2.3.4, CIDR."""
    out: list[Candidate] = []
    for item in raw:
        item = item.strip()
        if not item:
            continue
        scheme, port = "https", 443
        if "://" in item:
            scheme, item = item.split("://", 1)
            scheme = "http" if scheme.startswith("http") and scheme != "https" else scheme
        if "/" in item:
            try:
                for ip in ipaddress.ip_network(item, strict=False).hosts():
                    out.append(Candidate(ip=str(ip), port=port, scheme=scheme, source="manual"))
            except ValueError:
                pass
            continue
        if item.count(":") == 1:
            item, _, p = item.partition(":")
            if p.isdigit():
                port = int(p)
                scheme = "https" if port == 443 else "http" if port == 80 else scheme
        if is_ip(item):
            out.append(Candidate(ip=item, port=port, scheme=scheme, source="manual"))
    return out
