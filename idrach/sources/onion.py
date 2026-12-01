from __future__ import annotations

import urllib.parse
from typing import AsyncIterator

from ..fetch import Fetcher
from ..models import Candidate
from .base import Source

SEARCH_ENGINES = [
    # Ahmia
    "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=",
    # Torch
    "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/search?query=",
    # DuckDuckGo onion
    "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/html/?q=",
    # OnionLand
    "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q=",
]
QUERIES = ["iDRAC", "iDRAC8", "iDRAC7", "CVE-2018-1207"]


class OnionSearch(Source):
    name = "onion_search"
    kind = "onion"
    interval = 3600.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        endpoints = self.cfg.onion_search + SEARCH_ENGINES
        for endpoint in endpoints:
            if not endpoint.strip():
                continue
            for query in QUERIES:
                reply = await fetcher.get(endpoint.strip() + urllib.parse.quote(query), via="tor", tries=2)
                if not reply.ok:
                    continue
                for cand in self.parse(reply.text, require_marker=True,
                                       evidence=f"onion:{endpoint.split('//')[1].split('/')[0][:16]}"):
                    yield cand


class OnionTargets(Source):
    """User-supplied .onion pages (paste dumps, shop listings) from IH_EXTRA_ONION."""
    name = "onion_targets"
    kind = "onion"
    interval = 1800.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        for url in self.cfg.extra_onion:
            reply = await fetcher.get(url.strip(), via="tor", tries=2)
            if not reply.ok:
                continue
            for cand in self.parse(reply.text, require_marker=True, evidence="onion:target"):
                yield cand
