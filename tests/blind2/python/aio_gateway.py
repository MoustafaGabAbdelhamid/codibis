import asyncio
import html
import os
from pathlib import Path

from aiohttp import web

routes = web.RouteTableDef()
MEDIA = Path("/data/media")


@routes.get("/whois")
async def whois(request: web.Request):
    domain = request.query.get("domain", "")
    proc = await asyncio.create_subprocess_shell(f"whois {domain}", stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    return web.Response(text=out.decode())


@routes.get("/dig")
async def dig(request: web.Request):
    domain = request.query.get("domain", "")
    proc = await asyncio.create_subprocess_exec("dig", "+short", "--", domain, stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    return web.Response(body=out)


@routes.get("/clip/{name}")
async def clip(request: web.Request):
    name = request.match_info["name"]
    return web.FileResponse(MEDIA / name)


@routes.get("/poster/{name}")
async def poster(request: web.Request):
    name = Path(request.match_info["name"]).name
    return web.FileResponse(MEDIA / "posters" / name)


@routes.post("/comment")
async def comment(request: web.Request):
    form = await request.post()
    author = form.get("author", "")
    body = html.escape(form.get("body", ""))
    markup = f"<article><h4>{author}</h4><p>{body}</p></article>"
    return web.Response(text=markup, content_type="text/html")


@routes.get("/uptime")
async def uptime(_request):
    stream = os.popen("uptime -p")
    return web.json_response({"uptime": stream.read()})
