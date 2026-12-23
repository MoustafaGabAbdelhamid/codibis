"""Document download. Every path is resolved and checked against its folder."""

import os
from pathlib import Path

from flask import Flask, abort, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)
DOCUMENTS = "/srv/shop/documents"
NOTES = Path("/srv/shop/notes")


def safe_join(base, name):
    """Join name to base and refuse any path that leaves base."""
    root = os.path.realpath(base)
    target = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, target]) != root:
        raise ValueError("path leaves the base folder")
    return target


@app.route("/read")
def read():
    name = request.args["name"]
    with open(safe_join("uploads", name)) as handle:
        return {"text": handle.read()}


@app.route("/download")
def download():
    return send_file(safe_join(DOCUMENTS, request.args["file"]))


@app.route("/note")
def note():
    target = (NOTES / request.args["id"]).resolve()
    if not target.is_relative_to(NOTES):
        abort(404)
    return {"text": target.read_text()}


@app.route("/upload", methods=["POST"])
def upload():
    sent = request.files["document"]
    sent.save(os.path.join(DOCUMENTS, secure_filename(sent.filename)))
    return "stored"
