from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum


class Status(StrEnum):
    NEW = "new"
    PORT_OPEN = "port_open"
    FINGERPRINTED = "fingerprinted"
    LIKELY = "likely"
    CONFIRMED = "confirmed"
    PATCHED = "patched"
    NEGATIVE = "negative"
    DEAD = "dead"


@dataclass(slots=True)
class Candidate:
    ip: str
    port: int = 443
    scheme: str = "https"
    source: str = ""
    evidence: str = ""
    seen_at: float = field(default_factory=time.time)


@dataclass(slots=True)
class Host:
    ip: str
    port: int
    scheme: str
    status: str = Status.NEW.value
    model: str | None = None
    firmware: str | None = None
    score: int = 0
    server: str | None = None
    title: str | None = None
    favicon: str | None = None
    tls: str | None = None
    sources: str = ""
    evidence: str = ""
    verify_count: int = 0
    last_error: str | None = None
