import json
import os
import urllib.request

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

app = FastAPI()
SERVICES = {"shop": "http://shop.internal/health", "mail": "http://mail.internal/health"}
GATEWAY = os.environ.get("GATEWAY", "http://gateway.internal")


@app.get("/check")
def check(service: str):
    if service not in SERVICES:
        raise HTTPException(404)
    with urllib.request.urlopen(SERVICES[service], timeout=3) as reply:
        return {"code": reply.status}


@app.get("/probe")
def probe(url: str):
    with urllib.request.urlopen(url, timeout=3) as reply:
        return {"code": reply.status}


@app.get("/fetch")
async def fetch(url: str):
    async with httpx.AsyncClient() as client:
        reply = await client.get(url)
    return {"text": reply.text}


@app.get("/user/{user_id}")
def user(user_id: str):
    reply = httpx.get(GATEWAY + "/users/" + user_id)
    return json.loads(reply.text)


@app.get("/jump")
def jump(to: str):
    return RedirectResponse(to)


@app.get("/docs-page")
def docs_page(topic: str):
    return RedirectResponse(url=f"/docs/{topic}")


def main():
    target = os.environ["MONITOR_URL"]
    print(httpx.get(target).status_code)
