from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _s(name: str, default: str) -> str:
    return os.getenv(name, default)


def _i(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _f(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]


@dataclass(slots=True)
class Config:
    root: Path = field(default_factory=lambda: Path(_s("IH_ROOT", ".")).resolve())

    # Tor
    tor: bool = _s("IH_TOR", "1") == "1"
    tor_socks: list[str] = field(default_factory=lambda: _s("IH_TOR_SOCKS", "127.0.0.1:9050").split(","))
    tor_control: list[str] = field(default_factory=lambda: _s("IH_TOR_CONTROL", "127.0.0.1:9051").split(","))
    tor_password: str = _s("IH_TOR_PASSWORD", "")
    tor_concurrency: int = _i("IH_TOR_CONCURRENCY", 4)
    rotate_every: int = _i("IH_ROTATE_EVERY", 40)
    newnym_pause: float = _f("IH_NEWNYM_PAUSE", 6.0)

    # Network
    http_concurrency: int = _i("IH_HTTP_CONCURRENCY", 24)
    http_timeout: float = _f("IH_HTTP_TIMEOUT", 12.0)
    tcp_timeout: float = _f("IH_TCP_TIMEOUT", 4.0)
    max_body: int = _i("IH_MAX_BODY", 262144)
    retries: int = _i("IH_RETRIES", 3)
    probe_ports: tuple[int, ...] = (443, 80, 8443)

    # Verify loop
    verify_concurrency: int = _i("IH_VERIFY_CONCURRENCY", 64)
    verify_batch: int = _i("IH_VERIFY_BATCH", 200)
    ttl_hours: float = _f("IH_TTL_HOURS", 24.0)
    confirm_ttl_hours: float = _f("IH_CONFIRM_TTL_HOURS", 72.0)
    active_probe: bool = _s("IH_ACTIVE", "0") == "1"

    # Sources
    source_concurrency: int = _i("IH_SOURCE_CONCURRENCY", 3)
    jitter: float = _f("IH_JITTER", 0.35)
    include_private: bool = _s("IH_PRIVATE", "1") == "1"
    telegram_channels: list[str] = field(
        default_factory=lambda: _s("IH_TELEGRAM", "pwnhub,vxunderground,hackgit,cybersecurityforyou").split(",")
    )
    onion_search: list[str] = field(
        default_factory=lambda: _s(
            "IH_ONION_SEARCH",
            "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q=",
        ).split(",")
    )
    extra_onion: list[str] = field(default_factory=lambda: [u for u in _s("IH_EXTRA_ONION", "").split(",") if u])

    # Storage / UI
    data_dir: Path = field(default_factory=lambda: Path(_s("IH_DATA", "data")).resolve())
    dashboard: str = _s("IH_DASHBOARD", "127.0.0.1:8787")
    feed_interval: float = _f("IH_FEED_INTERVAL", 120.0)

    def __post_init__(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "feed").mkdir(exist_ok=True)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "idrac.db"
