from __future__ import annotations

import csv
import io
import json

from .db import Store
from .models import Status


async def write_feed(store: Store, cfg: Config) -> dict[str, int]:
    feed = cfg.data_dir / "feed"
    feed.mkdir(parents=True, exist_ok=True)
    confirmed = await store.export_rows((Status.CONFIRMED.value,), 20000)
    likely = await store.export_rows((Status.LIKELY.value,), 20000)

    (feed / "confirmed.txt").write_text("\n".join(r["ip"] for r in confirmed) + "\n")
    (feed / "likely.txt").write_text("\n".join(r["ip"] for r in likely) + "\n")

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "port", "scheme", "model", "firmware", "score",
                     "sources", "first_seen", "last_verified", "evidence"])
    for row in confirmed:
        writer.writerow([row["ip"], row["port"], row["scheme"], row["model"], row["firmware"],
                         row["score"], row["sources"], row["first_seen"], row["last_verified"],
                         row["evidence"]])
    (feed / "confirmed.csv").write_text(buf.getvalue())

    with (feed / "confirmed.jsonl").open("w") as fh:
        for row in confirmed:
            fh.write(json.dumps({k: row[k] for k in row.keys()}) + "\n")

    return {"confirmed": len(confirmed), "likely": len(likely)}
