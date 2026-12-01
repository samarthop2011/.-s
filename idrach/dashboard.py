from __future__ import annotations

from aiohttp import web

from .db import Store
from .models import Status

PAGE = """<!doctype html><meta charset=utf-8><title>iDRAC Hunter</title>
<style>
 body{background:#0d1117;color:#c9d1d9;font:14px/1.5 ui-monospace,monospace;margin:0;padding:24px}
 h1{font-size:18px;color:#58a6ff;margin:0 0 12px}
 .grid{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
 .k{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:10px 14px;min-width:110px}
 .k b{display:block;font-size:22px;color:#3fb950}
 table{border-collapse:collapse;width:100%;font-size:12px}
 th,td{border-bottom:1px solid #21262d;padding:6px 8px;text-align:left}
 th{color:#8b949e;font-weight:500}
 .c{color:#3fb950}.l{color:#d29922}.p{color:#8b949e}.d{color:#484f58}
 a{color:#58a6ff}
</style>
<h1>iDRAC / CVE-2018-1207 hunter</h1>
<div class=grid id=stats></div>
<p><a href="/api/stats">stats.json</a> &middot; <a href="/api/confirmed.csv">confirmed.csv</a>
 &middot; <a href="/api/confirmed.jsonl">confirmed.jsonl</a></p>
<table id=t><thead><tr><th>ip</th><th>port</th><th>model</th><th>fw</th><th>score</th>
<th>status</th><th>last verified</th><th>evidence</th></tr></thead><tbody></tbody></table>
<script>
async function tick(){
  const s = await (await fetch('/api/stats')).json();
  document.getElementById('stats').innerHTML = Object.entries(s.counts)
    .map(([k,v])=>`<div class=k>${k}<b>${v}</b></div>`).join('');
  const rows = await (await fetch('/api/hosts?limit=200')).json();
  document.querySelector('#t tbody').innerHTML = rows.map(r=>`<tr>
    <td>${r.ip}</td><td>${r.port}</td><td>${r.model||''}</td><td>${r.firmware||''}</td>
    <td>${r.score}</td><td class=${r.status[0]}>${r.status}</td>
    <td>${r.last_verified?new Date(r.last_verified*1000).toISOString().slice(0,16):''}</td>
    <td>${(r.evidence||'').slice(0,90)}</td></tr>`).join('');
}
tick(); setInterval(tick, 15000);
</script>"""


def build_app(store: Store) -> web.Application:
    app = web.Application()

    async def index(_: web.Request) -> web.Response:
        return web.Response(text=PAGE, content_type="text/html")

    async def stats(_: web.Request) -> web.Response:
        data = await store.stats()
        counts = {k: v for k, v in data.items() if k not in ("total", "sources")}
        return web.json_response({"counts": counts, "sources": data.get("sources", [])})

    async def hosts(_: web.Request) -> web.Response:
        rows = await store.export_rows(tuple(s.value for s in Status), 500)
        return web.json_response([dict(r) for r in rows])

    async def confirmed_csv(_: web.Request) -> web.Response:
        path = store.path.parent / "feed" / "confirmed.csv"
        return web.FileResponse(path) if path.exists() else web.Response(text="not generated yet")

    async def confirmed_jsonl(_: web.Request) -> web.Response:
        path = store.path.parent / "feed" / "confirmed.jsonl"
        return web.FileResponse(path) if path.exists() else web.Response(text="not generated yet")

    app.router.add_get("/", index)
    app.router.add_get("/api/stats", stats)
    app.router.add_get("/api/hosts", hosts)
    app.router.add_get("/api/confirmed.csv", confirmed_csv)
    app.router.add_get("/api/confirmed.jsonl", confirmed_jsonl)
    return app
