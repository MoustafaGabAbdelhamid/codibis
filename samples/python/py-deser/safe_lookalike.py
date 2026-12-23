"""The same modules, used in ways that cannot run hidden code."""

import json
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)
DEFAULTS = yaml.load("theme: light\nlanguage: en\n", Loader=yaml.SafeLoader)


class StrictLoader(yaml.SafeLoader):
    """SafeLoader with our own small extension."""


@app.route("/settings", methods=["POST"])
def settings():
    config = yaml.load(request.data, Loader=yaml.SafeLoader)
    return {"keys": list(config)}


@app.route("/strict", methods=["POST"])
def strict():
    config = yaml.load(request.data, StrictLoader)
    return {"keys": list(config)}


def deep_copy(order):
    return pickle.loads(pickle.dumps(order))


def save(order, path):
    path.write_text(json.dumps(order))
