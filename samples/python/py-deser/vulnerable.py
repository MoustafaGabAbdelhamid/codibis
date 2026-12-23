"""Session and settings import. Loading the data can already run code."""

import base64
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/session")
def session():
    raw = base64.b64decode(request.cookies["session"])
    data = pickle.loads(raw)
    return {"user": data["user"]}


@app.route("/settings", methods=["POST"])
def settings():
    config = yaml.load(request.data, Loader=yaml.Loader)
    return {"keys": list(config)}


def restore(blob):
    return pickle.loads(blob)
