"""File names from the visitor that cannot leave the folder."""

import os
import re
import uuid

from flask import Flask, abort, request, send_from_directory

app = Flask(__name__)
UPLOADS = "/srv/shop/uploads"


@app.route("/avatar")
def avatar():
    name = os.path.basename(request.args["name"])
    with open(os.path.join(UPLOADS, name), "rb") as handle:
        return {"size": len(handle.read())}


@app.route("/invoice")
def invoice():
    number = request.args["number"]
    if not re.fullmatch(r"[A-Z]{2}-\d{4,8}", number):
        abort(400)
    with open(f"/srv/shop/invoices/{number}.txt") as handle:
        return {"text": handle.read()}


@app.route("/export")
def export():
    job = uuid.UUID(request.args["job"])
    with open(f"/srv/shop/exports/{job}.csv") as handle:
        return {"text": handle.read()}


@app.route("/public")
def public():
    return send_from_directory(UPLOADS, request.args["name"])


def load_settings(folder):
    with open(os.path.join(folder, "settings.ini")) as handle:
        return handle.read()
