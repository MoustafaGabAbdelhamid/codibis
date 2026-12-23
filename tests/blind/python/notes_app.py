import os
import sqlite3

from flask import Flask, request, redirect, send_file, send_from_directory, abort
from markupsafe import Markup, escape
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOADS = "uploads"


def db():
    return sqlite3.connect("notes.db")


@app.route("/note/<int:note_id>")
def note(note_id):
    row = db().execute("SELECT title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        abort(404)
    title, body = row
    return f"<h1>{escape(title)}</h1><p>{escape(body)}</p>"


@app.route("/preview", methods=["POST"])
def preview():
    body = request.form.get("body", "")
    rendered = body.replace("\n", "<br>")
    return Markup(rendered)


@app.route("/attach", methods=["POST"])
def attach():
    upload = request.files["file"]
    upload.save(os.path.join(UPLOADS, upload.filename))
    return redirect("/")


@app.route("/attach2", methods=["POST"])
def attach2():
    upload = request.files["file"]
    filename = secure_filename(upload.filename)
    upload.save(os.path.join(UPLOADS, filename))
    return redirect("/")


@app.route("/attachment")
def attachment():
    wanted = request.args.get("f")
    return send_file("uploads/" + wanted)


@app.route("/attachment2")
def attachment2():
    return send_from_directory(UPLOADS, request.args.get("f", ""))


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT title FROM notes WHERE title LIKE ?", (f"%{q}%",)).fetchall()
    items = "".join("<li>%s</li>" % escape(r[0]) for r in rows)
    return "<p>Results for %s</p><ul>%s</ul>" % (q, items)
