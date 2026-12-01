from __future__ import annotations

from ..config import Config
from .base import Source
from .clearnet import DuckDuckGoHTML, GrepApp, PastebinArchive, Ransomwatch, ShodanHTML, TelegramPreview
from .onion import OnionSearch, OnionTargets

ALL: list[type[Source]] = [
    ShodanHTML, DuckDuckGoHTML, GrepApp, TelegramPreview,
    PastebinArchive, OnionSearch, OnionTargets, Ransomwatch,
]


def build(cfg: Config, only: set[str] | None = None) -> list[Source]:
    out = []
    for cls in ALL:
        if only and cls.name not in only:
            continue
        if cls.kind == "onion" and not cfg.tor:
            continue
        if cls is OnionTargets and not cfg.extra_onion:
            continue
        out.append(cls(cfg))
    return out
