"""Document download. The file name can climb out of the folder with ../"""

import os
from pathlib import Path

from flask import Flask, request, send_file

app = Flask(__name__)
DOCUMENTS = "/srv/shop/documents"
NOTES = Path("/srv/shop/notes")


@app.route("/read")
def read():
    name = request.args["name"]
    with open("uploads/" + name) as handle:
        return {"text": handle.read()}


@app.route("/download")
def download():
    path = os.path.join(DOCUMENTS, request.args["file"])
    return send_file(path)


@app.route("/note")
def note():
    target = NOTES / request.args["id"]
    return {"text": target.read_text()}


@app.route("/upload", methods=["POST"])
def upload():
    sent = request.files["document"]
    sent.save(os.path.join(DOCUMENTS, sent.filename))
    return "stored"
