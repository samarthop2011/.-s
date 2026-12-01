from __future__ import annotations

import json
import re
import urllib.parse
from typing import AsyncIterator

from ..fetch import Fetcher
from ..models import Candidate
from .base import Source

SHODAN_QUERIES = [
    'product:"iDRAC"',
    'http.title:"iDRAC"',
    '"iDRAC8"',
    '"iDRAC7"',
]
DDG_QUERIES = [
    '"iDRAC8" "Firmware Version"',
    '"iDRAC7" "Firmware Version"',
    '"iDRAC8" inurl:cgi-bin/login',
]
HOST_LINK = re.compile(r'href="/host/(\d+\.\d+\.\d+\.\d+)"')


class ShodanHTML(Source):
    name = "shodan_html"
    interval = 5400.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        for query in SHODAN_QUERIES:
            url = "https://www.shodan.io/search?query=" + urllib.parse.quote(query)
            reply = await fetcher.get(url, via="tor" if self.cfg.tor else "direct")
            if not reply.ok:
                continue
            for ip in set(HOST_LINK.findall(reply.text)):
                for cand in self.parse(ip, evidence=f"shodan:{query}"):
                    yield cand


class DuckDuckGoHTML(Source):
    name = "ddg_html"
    interval = 3600.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        for query in DDG_QUERIES:
            url = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(query)
            reply = await fetcher.get(url, via="tor" if self.cfg.tor else "direct")
            if not reply.ok:
                continue
            for cand in self.parse(reply.text, evidence=f"ddg:{query}"):
                yield cand


class GrepApp(Source):
    """grep.app JSON API - keyless code search across public repos."""
    name = "grep_app"
    interval = 7200.0
    QUERIES = ["iDRAC8", "iDRAC7", "idrac_firmware"]

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        for query in self.QUERIES:
            reply = await fetcher.get(
                "https://grep.app/api/search?q=" + urllib.parse.quote(query), tries=2
            )
            if not reply.ok:
                continue
            try:
                data = json.loads(reply.text)
            except json.JSONDecodeError:
                continue
            for hit in (data.get("hits", {}).get("hits") or [])[:25]:
                repo = hit.get("repo", {}).get("raw")
                path = hit.get("path", {}).get("raw")
                if not repo or not path:
                    continue
                raw = f"https://raw.githubusercontent.com/{repo}/HEAD/{path}"
                doc = await fetcher.get(raw, tries=1)
                if doc.ok:
                    for cand in self.parse(doc.text, require_marker=True, evidence=f"grep:{repo}/{path}"):
                        yield cand


class TelegramPreview(Source):
    name = "telegram"
    interval = 1800.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        for channel in self.cfg.telegram_channels:
            reply = await fetcher.get(f"https://t.me/s/{channel.strip()}", tries=2)
            if not reply.ok:
                continue
            for cand in self.parse(reply.text, require_marker=True, evidence=f"tg:{channel}"):
                yield cand


class PastebinArchive(Source):
    name = "pastebin"
    interval = 1200.0

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        listing = await fetcher.get("https://pastebin.com/archive")
        if not listing.ok:
            return
        ids = list(dict.fromkeys(re.findall(r'href="/([A-Za-z0-9]{8})"', listing.text)))[:40]
        for pid in ids:
            reply = await fetcher.get(f"https://pastebin.com/raw/{pid}", tries=1)
            if not reply.ok:
                continue
            for cand in self.parse(reply.text, require_marker=True, evidence=f"pastebin:{pid}"):
                yield cand


class Ransomwatch(Source):
    """Leak-site index (clearnet) -> crawl onion leak blogs for pasted iDRAC lists."""
    name = "ransomwatch"
    interval = 21600.0
    INDEX = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"

    async def harvest(self, fetcher: Fetcher) -> AsyncIterator[Candidate]:
        reply = await fetcher.get(self.INDEX, tries=2)
        if not reply.ok:
            return
        try:
            posts = json.loads(reply.text)
        except json.JSONDecodeError:
            return
        seen: set[str] = set()
        for post in posts[-60:]:
            site = post.get("post_url") or ""
            if ".onion" not in site:
                continue
            root = "/".join(site.split("/")[:3])
            if root in seen:
                continue
            seen.add(root)
            page = await fetcher.get(root, via="tor", tries=1)
            if not page.ok:
                continue
            for cand in self.parse(page.text, require_marker=True, evidence=f"leak:{post.get('group_name')}"):
                yield cand
