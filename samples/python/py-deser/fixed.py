"""Session and settings import with formats that hold only data."""

import base64
import json

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/session")
def session():
    raw = base64.b64decode(request.cookies["session"])
    data = json.loads(raw)
    return {"user": data["user"]}


@app.route("/settings", methods=["POST"])
def settings():
    config = yaml.safe_load(request.data)
    return {"keys": list(config)}


def restore(blob):
    return json.loads(blob)
