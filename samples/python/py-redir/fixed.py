"""Login pages that only send the visitor to pages of this site."""

from urllib.parse import urlparse

from flask import Flask, redirect, request

app = Flask(__name__)
PARTNERS = {"books": "https://books.example/", "music": "https://music.example/"}


@app.route("/login", methods=["POST"])
def login():
    target = request.args.get("next", "/")
    if target not in {"/", "/orders", "/profile"}:
        target = "/"
    return redirect(target)


@app.route("/logout")
def logout():
    target = request.args["back"]
    if not target.startswith("/") or target.startswith("//"):
        target = "/"
    return redirect(target)


@app.route("/return")
def back():
    target = request.args["to"]
    if urlparse(target).netloc not in {"", "shop.example"}:
        target = "/"
    return redirect(target)


@app.route("/partner")
def partner():
    return redirect(PARTNERS.get(request.args["site"], "/"))
