"""Dangerous functions reached through aliases, helpers and odd syntax."""

import os as operating_system
import re
from subprocess import run as start

from flask import Flask, request

app = Flask(__name__)
execute = operating_system.system


@app.route("/a")
def alias():
    execute("ls " + request.args["folder"])
    return "done"


@app.route("/b")
def imported_as():
    folder = request.args["folder"] or "/srv"
    start("du -sh {}".format(folder), shell=True)
    return "done"


@app.route("/c")
def walrus():
    if (folder := request.args.get("folder")) is not None:
        operating_system.system(f"ls {folder}")
    return "done"


@app.route("/d")
def unanchored_pattern():
    folder = request.args["folder"]
    if not re.match(r"[a-z]+", folder):
        return "bad folder"
    operating_system.system("ls " + folder)
    return "done"


@app.route("/e")
def only_one_branch_is_safe():
    folder = request.args["folder"]
    if request.args.get("strict"):
        folder = operating_system.path.basename(folder)
    with open("/srv/files/" + folder) as handle:
        return {"text": handle.read()}


@app.route("/f")
def prefix_without_resolving():
    path = operating_system.path.join("/srv/files", request.args["name"])
    if not path.startswith("/srv/files"):
        return "bad path"
    with open(path) as handle:
        return {"text": handle.read()}
