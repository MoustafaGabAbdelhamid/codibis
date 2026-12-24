import os

from flask import Flask, abort, request

app = Flask(__name__)
ALBUMS = os.path.realpath("albums")


def inside(base, path):
    full = os.path.realpath(path)
    return full.startswith(base + os.sep)


def resolve(name):
    full = os.path.realpath(os.path.join(ALBUMS, name))
    if not full.startswith(ALBUMS + os.sep):
        raise ValueError("outside the album folder")
    return full


def raw_path(name):
    return os.path.join(ALBUMS, name)


def load(path):
    with open(path, "rb") as handle:
        return handle.read()


@app.get("/photo")
def photo():
    path = raw_path(request.args["name"])
    with open(path, "rb") as handle:
        return handle.read(), 200, {"Content-Type": "image/jpeg"}


@app.get("/photo-safe")
def photo_safe():
    path = resolve(request.args["name"])
    with open(path, "rb") as handle:
        return handle.read(), 200, {"Content-Type": "image/jpeg"}


@app.get("/logo")
def logo():
    return load("static/logo.png"), 200, {"Content-Type": "image/png"}


def remove_album(name):
    target = os.path.join(ALBUMS, name, "index.json")
    os.remove(target)


@app.post("/remove")
def remove():
    remove_album(request.form["album"])
    return "", 204
