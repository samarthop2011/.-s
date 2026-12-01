from __future__ import annotations

import ipaddress
import re
from typing import AsyncIterator

from ..config import Config
from ..fetch import Fetcher
from ..models import Candidate

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?::(\d{1,5}))?")


class Source:
    name = "base"
    kind = "clearnet"
    interval = 3600.0

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        raise NotImplementedError

    def parse(self, text: str, *, require_marker: bool = False, evidence: str = "") -> list[Candidate]:
        if require_marker:
            low = text.lower()
            if "idrac" not in low and "dell" not in low:
                return []
            blocks = []
            for m in re.finditer(r"idrac|dell", low):
                blocks.append(text[max(0, m.start() - 1500): m.start() + 2500])
            text = "\n".join(blocks)

        out: list[Candidate] = []
        seen: set[str] = set()
        for m in IP_RE.finditer(text):
            ip = m.group(0).split(":")[0]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not self.cfg.include_private and addr.is_private:
                continue
            port = int(m.group(1)) if m.group(1) and int(m.group(1)) <= 65535 else 443
            scheme = "https" if port in (443, 8443) else "http"
            key = f"{ip}:{port}"
            if key in seen:
                continue
            seen.add(key)
            out.append(Candidate(ip=ip, port=port, scheme=scheme, source=self.name, evidence=evidence))
        return out
