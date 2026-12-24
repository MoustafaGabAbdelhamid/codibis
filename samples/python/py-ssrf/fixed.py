"""Link preview service. Only known servers are asked."""

import urllib.request
from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED_HOSTS = {"news.example", "images.example"}


def check_address(address):
    parts = urlparse(address)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("this server is not allowed")


@app.route("/preview")
def preview():
    url = request.args["url"]
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    page = requests.get(url, timeout=5, allow_redirects=False)
    return {"length": len(page.content)}


@app.route("/status")
def status():
    host = request.args["host"]
    if host not in ALLOWED_HOSTS:
        abort(400)
    with urllib.request.urlopen(f"https://{host}/status") as answer:
        return {"code": answer.status}


@app.route("/size")
def size():
    address = request.args["file"]
    check_address(address)
    client = requests.Session()
    return {"size": len(client.get(address, timeout=5, allow_redirects=False).content)}
