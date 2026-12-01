from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .models import Status

# iDRAC7 fixed in 2.30.30.30, iDRAC8 fixed in 2.40.40.40 (CVE-2018-1207)
FIXED = {"idrac7": (2, 30, 30, 30), "idrac8": (2, 40, 40, 40)}

MODEL_RE = [
    ("idrac9", re.compile(r"idrac\s*9|remote access controller 9", re.I)),
    ("idrac8", re.compile(r"idrac\s*8|remote access controller 8", re.I)),
    ("idrac7", re.compile(r"idrac\s*7|remote access controller 7", re.I)),
]

FW_LABEL_RE = re.compile(
    r"(?:firmware\s*version|fw\s*version|\bversion\b)[^0-9a-z]{0,24}(\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,2})", re.I
)
FW_BARE_RE = re.compile(r"\b(\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,2})\b")

MARKERS = (
    "idrac", "integrated dell remote access controller", "/cgi-bin/login",
    "session?username=", "dell inc", "dell.com", "avctalert",
)


@dataclass(slots=True)
class Signals:
    model: str | None = None
    firmware: str | None = None
    markers: int = 0
    tls_hit: bool = False
    favicon: str | None = None
    title: str | None = None
    server: str | None = None


def version_tuple(value: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in value.split("."))
    except ValueError:
        return (999,)


def extract(body: str, headers: dict, tls_names: list[str]) -> Signals:
    sig = Signals()
    low = body.lower()
    sig.markers = sum(1 for m in MARKERS if m in low)
    for name, pattern in MODEL_RE:
        if pattern.search(body):
            sig.model = name
            break
    label = FW_LABEL_RE.search(body)
    if label:
        sig.firmware = label.group(1)
    elif sig.model:
        near = re.search(
            rf"{sig.model}[^0-9]{{0,400}}?{FW_BARE_RE.pattern}", body, re.I | re.S
        )
        if near:
            sig.firmware = near.group(1)
        else:
            bare = FW_BARE_RE.search(body)
            if bare and int(bare.group(1).split(".")[0]) <= 9:
                sig.firmware = bare.group(1)
    sig.tls_hit = any("idrac" in n.lower() or "dell" in n.lower() for n in tls_names)
    sig.server = headers.get("server")
    title = re.search(r"<title[^>]*>(.{0,120}?)</title>", body, re.I | re.S)
    sig.title = title.group(1).strip() if title else None
    return sig


def favicon_hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


def decide(sig: Signals, *, cpe: bool = False, internetdb_vuln: bool = False) -> tuple[Status, int, str]:
    if sig.model == "idrac9":
        return Status.PATCHED, 35, "iDRAC9 - not affected by CVE-2018-1207"

    if sig.model in FIXED and sig.firmware:
        if version_tuple(sig.firmware) < FIXED[sig.model]:
            score = 92
            if sig.markers >= 2:
                score += 4
            if internetdb_vuln:
                score += 4
            return Status.CONFIRMED, min(score, 100), f"{sig.model} firmware {sig.firmware} < {'.'.join(map(str, FIXED[sig.model]))}"

        score = 55 + (10 if cpe else 0)
        return Status.PATCHED, score, f"{sig.model} firmware {sig.firmware} >= fixed build"

    if sig.model:
        score = 45 + sig.markers * 4 + (15 if sig.tls_hit else 0) + (10 if cpe else 0)
        return Status.LIKELY, min(score, 89), f"{sig.model} fingerprint, firmware unreadable"

    if sig.markers >= 2 or (sig.markers >= 1 and sig.tls_hit) or cpe:
        return Status.LIKELY, min(35 + sig.markers * 6 + (10 if cpe else 0), 70), "iDRAC-ish markers, model unconfirmed"

    return Status.NEGATIVE, 10 + sig.markers * 5, "no iDRAC markers"
