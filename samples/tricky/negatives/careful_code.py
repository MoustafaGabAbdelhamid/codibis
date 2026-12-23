"""Input that is checked in many different ways before it is used."""

import os
import re
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
FILES = Path("/srv/shop/files").resolve()
NAME = re.compile(r"[a-z0-9_-]+")
UNITS = ("kg", "g", "lb")


def database():
    return sqlite3.connect("shop.db")


@app.route("/a")
def digits_only():
    uid = request.args["id"]
    if not uid.isdigit():
        abort(400)
    return {"rows": database().execute("SELECT name FROM users WHERE id = " + uid).fetchall()}


@app.route("/b")
def compiled_pattern():
    table = request.args["table"]
    if NAME.fullmatch(table) is None:
        abort(400)
    if not NAME.fullmatch(table):
        abort(400)
    return {"rows": database().execute(f"SELECT * FROM {table}").fetchall()}


@app.route("/c")
def two_allowed_values():
    order = request.args["order"]
    if order == "asc" or order == "desc":
        return {"rows": database().execute("SELECT name FROM users ORDER BY name " + order).fetchall()}
    abort(400)


@app.route("/d")
def filtered_characters():
    name = re.sub(r"[^A-Za-z0-9]", "", request.args["name"])
    subprocess.run(f"id {name} | cat", shell=True, check=True)
    return "done"


@app.route("/e")
def resolved_path():
    target = (FILES / request.args["name"]).resolve()
    if FILES not in target.parents:
        abort(403)
    return {"text": target.read_text()}


@app.route("/f")
def unit():
    match request.args["unit"]:
        case "kg" | "g" as chosen:
            os.system("convert-units " + chosen)
        case _:
            abort(400)
    return "done"


@app.route("/g/<int:uid>")
def converter(uid):
    return {"rows": database().execute(f"SELECT name FROM users WHERE id = {uid}").fetchall()}


@app.route("/h")
def position():
    unit_text = request.args["unit"]
    if unit_text in UNITS:
        os.system("convert-units " + unit_text)
    return "done"
