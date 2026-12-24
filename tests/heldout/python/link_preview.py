import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
API = "https://api.linkcards.example"
PARTNERS = {"news.example", "blog.example"}


def fetch_title(address):
    page = requests.get(address, timeout=5)
    start = page.text.find("<title>")
    return page.text[start + 7:page.text.find("</title>")]


@app.get("/preview")
def preview():
    link = request.args.get("link", "")
    return jsonify(title=fetch_title(link))


@app.get("/partner")
def partner():
    link = request.args.get("link", "")
    host = urlparse(link).hostname
    if host not in PARTNERS:
        abort(400)
    return jsonify(size=len(requests.get(link, timeout=5).content))


@app.get("/card/<card_id>")
def card(card_id):
    answer = requests.get(f"{API}/cards/{card_id}", timeout=5)
    return jsonify(answer.json())


@app.post("/webhook")
def webhook():
    body = request.get_json()
    requests.post(body["callback"], json={"ok": True}, timeout=5)
    return "", 204


@app.get("/region")
def region():
    zone = request.args.get("zone", "eu")
    reply = requests.get("https://" + zone + ".linkcards.example/status")
    return reply.text, 200, {"Content-Type": "text/plain"}
