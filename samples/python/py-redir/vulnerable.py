"""Login pages that send the visitor to an address taken from the link."""

from flask import Flask, redirect, request
from werkzeug.utils import redirect as send_to

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    return redirect(request.args.get("next", "/"))


@app.route("/logout")
def logout():
    target = request.args["back"]
    if not target.startswith("/"):
        target = "/"
    return send_to(target)


def leave(address):
    return redirect("https://" + address)


@app.route("/partner")
def partner():
    return leave(request.args["site"])
