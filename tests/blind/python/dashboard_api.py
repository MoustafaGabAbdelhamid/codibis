from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
import asyncpg
import html

app = FastAPI()
WIDGETS = ["cpu", "memory", "disk", "network"]


@app.get("/widget/{index}")
def widget(index: int):
    return {"name": WIDGETS[index]}


@app.get("/widget-checked")
def widget_checked(index: int = Query(0, ge=0, le=3)):
    return {"name": WIDGETS[index]}


@app.get("/history")
def history(days: int = 7):
    return {"days": [d for d in range(days)]}


@app.get("/metrics")
async def metrics(host: str):
    conn = await asyncpg.connect()
    rows = await conn.fetch(f"SELECT * FROM metrics WHERE host = '{host}'")
    return [dict(r) for r in rows]


@app.get("/metrics2")
async def metrics_bound(host: str):
    conn = await asyncpg.connect()
    rows = await conn.fetch("SELECT * FROM metrics WHERE host = $1", host)
    return [dict(r) for r in rows]


@app.get("/hello")
def hello(request: Request):
    agent = request.headers.get("user-agent", "")
    return HTMLResponse(content="<small>" + agent + "</small>")


@app.get("/hello-json")
def hello_json(name: str = ""):
    return JSONResponse({"greeting": f"<b>{name}</b>"})


@app.get("/title", response_class=HTMLResponse)
def title(t: str = "Dashboard"):
    safe = html.escape(t)
    return f"<title>{safe}</title>"
