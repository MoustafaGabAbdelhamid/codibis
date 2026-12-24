"""Link preview service. The visitor decides which server is asked."""

import urllib.request

import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    page = requests.get(request.args["url"], timeout=5)
    return {"length": len(page.content)}


@app.route("/status")
def status():
    host = request.args["host"]
    with urllib.request.urlopen(f"https://{host}/status") as answer:
        return {"code": answer.status}


def download(address):
    client = requests.Session()
    return client.get(address, timeout=5).content


@app.route("/size")
def size():
    return {"size": len(download(request.args["file"]))}
