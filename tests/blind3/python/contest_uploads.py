import os
import uuid

from flask import Flask, abort, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
ENTRIES = "entries"


def destination(category, filename):
    return os.path.join(ENTRIES, category, filename)


@app.post("/submit")
def submit():
    photo = request.files["photo"]
    category = request.form.get("category", "open")
    path = destination(category, secure_filename(photo.filename))
    photo.save(path)
    return "ok"


@app.post("/submit-random")
def submit_random():
    photo = request.files["photo"]
    photo.save(os.path.join(ENTRIES, uuid.uuid4().hex + ".jpg"))
    return "ok"


@app.get("/entry")
def entry():
    name = request.args.get("name", "")
    name = name.replace("../", "")
    return send_file(os.path.join(ENTRIES, name))


@app.get("/thumb/<path:name>")
def thumb(name):
    return send_from_directory("thumbs", name)


@app.get("/vote-card")
def vote_card():
    number = request.args.get("n", "1")
    if not number.isdigit():
        abort(400)
    with open(os.path.join(ENTRIES, "card" + number + ".txt")) as handle:
        return handle.read(), 200, {"Content-Type": "text/plain"}


@app.get("/stars")
def stars():
    count = int(request.args.get("count", 0))
    if count > 5:
        abort(400)
    return "*" * count
