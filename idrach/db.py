from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import aiosqlite

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=8000;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS hosts(
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  scheme TEXT NOT NULL,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  last_verified REAL,
  status TEXT NOT NULL DEFAULT 'new',
  model TEXT, firmware TEXT, score INTEGER NOT NULL DEFAULT 0,
  server TEXT, title TEXT, favicon TEXT, tls TEXT,
  sources TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  verify_count INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  PRIMARY KEY(ip, port, scheme)
);
CREATE INDEX IF NOT EXISTS idx_status ON hosts(status, last_verified);
CREATE INDEX IF NOT EXISTS idx_score ON hosts(score DESC);

CREATE TABLE IF NOT EXISTS sightings(
  ip TEXT NOT NULL, port INTEGER NOT NULL, scheme TEXT NOT NULL,
  source TEXT NOT NULL, evidence TEXT, seen_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sight_ip ON sightings(ip);

CREATE TABLE IF NOT EXISTS runs(
  source TEXT PRIMARY KEY, last_run REAL, last_ok REAL,
  errors INTEGER NOT NULL DEFAULT 0, yields INTEGER NOT NULL DEFAULT 0, last_error TEXT
);

CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT, port INTEGER, scheme TEXT,
  status TEXT, score INTEGER, reason TEXT, at REAL
);
"""


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.db: aiosqlite.Connection | None = None

    async def open(self) -> None:
        self.db = await aiosqlite.connect(self.path)
        self.db.row_factory = sqlite3.Row
        await self.db.executescript(SCHEMA)
        await self.db.commit()

    async def close(self) -> None:
        if self.db:
            await self.db.close()
            self.db = None

    # ---- ingest -----------------------------------------------------------
    async def upsert(self, cands: list[Candidate]) -> int:
        if not cands or not self.db:
            return 0
        now = time.time()
        rows = [(c.ip, c.port, c.scheme, now, now, c.source, c.evidence[:400]) for c in cands]
        await self.db.executemany(
            """
            INSERT INTO hosts(ip, port, scheme, first_seen, last_seen, sources, evidence)
            VALUES(?,?,?,?,?,?,?)
            ON CONFLICT(ip, port, scheme) DO UPDATE SET
              last_seen = excluded.last_seen,
              sources = CASE WHEN instr(','||hosts.sources||',', ','||excluded.sources||',') > 0
                             THEN hosts.sources ELSE hosts.sources || ',' || excluded.sources END,
              evidence = substr(hosts.evidence || ' | ' || excluded.evidence, 1, 1500)
            """,
            rows,
        )
        await self.db.executemany(
            "INSERT INTO sightings(ip, port, scheme, source, evidence, seen_at) VALUES(?,?,?,?,?,?)",
            [(c.ip, c.port, c.scheme, c.source, c.evidence[:400], c.seen_at) for c in cands],
        )
        await self.db.commit()
        return len(rows)

    # ---- work queue -------------------------------------------------------
    async def pick_pending(self, limit: int, ttl_hours: float, confirm_ttl_hours: float) -> list[Host]:
        if not self.db:
            return []
        now = time.time()
        cur = await self.db.execute(
            """
            SELECT * FROM hosts
            WHERE (status IN ('new','port_open','fingerprinted','likely')
                   AND (last_verified IS NULL OR last_verified < ?))
               OR (status = 'confirmed' AND (last_verified IS NULL OR last_verified < ?))
            ORDER BY score DESC, last_seen DESC
            LIMIT ?
            """,
            (now - ttl_hours * 3600, now - confirm_ttl_hours * 3600, limit),
        )
        rows = await cur.fetchall()
        return [Host(**{k: r[k] for k in r.keys() if k in Host.__slots__}) for r in rows]

    async def touch_verified(self, ip: str, port: int, scheme: str) -> None:
        if not self.db:
            return
        await self.db.execute(
            "UPDATE hosts SET last_verified=?, verify_count=verify_count+1 WHERE ip=? AND port=? AND scheme=?",
            (time.time(), ip, port, scheme),
        )
        await self.db.commit()

    async def judge(self, ip: str, port: int, scheme: str, status: str, score: int,
                    reason: str, **fields: object) -> None:
        if not self.db:
            return
        sets = ["status=?", "score=?", "last_verified=?"]
        vals: list[object] = [status, score, time.time()]
        for key, val in fields.items():
            if key in Host.__slots__ and val is not None:
                sets.append(f"{key}=?")
                vals.append(val)
        vals += [ip, port, scheme]
        await self.db.execute(f"UPDATE hosts SET {', '.join(sets)} WHERE ip=? AND port=? AND scheme=?", vals)
        await self.db.execute(
            "INSERT INTO verdicts(ip, port, scheme, status, score, reason, at) VALUES(?,?,?,?,?,?,?)",
            (ip, port, scheme, status, score, reason[:500], time.time()),
        )
        await self.db.commit()

    # ---- runs / stats -----------------------------------------------------
    async def record_run(self, source: str, ok: bool, yields: int, err: str | None = None) -> None:
        if not self.db:
            return
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO runs(source, last_run, last_ok, errors, yields, last_error)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(source) DO UPDATE SET
              last_run=excluded.last_run,
              last_ok=CASE WHEN excluded.errors=0 THEN excluded.last_run ELSE runs.last_ok END,
              errors=CASE WHEN excluded.errors=0 THEN 0 ELSE runs.errors+1 END,
              yields=runs.yields+excluded.yields,
              last_error=excluded.last_error
            """,
            (source, now, now if ok else None, 0 if ok else 1, yields, err),
        )
        await self.db.commit()

    async def stats(self) -> dict:
        if not self.db:
            return {}
        out: dict[str, object] = {}
        for row in await (await self.db.execute(
            "SELECT status, COUNT(*) n FROM hosts GROUP BY status"
        )).fetchall():
            out[row["status"]] = row["n"]
        out["total"] = sum(int(v) for v in out.values())
        out["sources"] = [
            dict(r) for r in await (await self.db.execute(
                "SELECT source, last_run, last_ok, errors, yields FROM runs ORDER BY source"
            )).fetchall()
        ]
        return out

    async def export_rows(self, statuses: tuple[str, ...], limit: int = 5000) -> list[sqlite3.Row]:
        if not self.db:
            return []
        marks = ",".join("?" * len(statuses))
        cur = await self.db.execute(
            f"SELECT * FROM hosts WHERE status IN ({marks}) ORDER BY score DESC, last_verified DESC LIMIT ?",
            (*statuses, limit),
        )
        return await cur.fetchall()
